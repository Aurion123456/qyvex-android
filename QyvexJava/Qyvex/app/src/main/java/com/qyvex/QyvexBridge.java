package com.qyvex;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.view.View;

import org.json.JSONObject;

import java.util.ArrayDeque;
import java.util.ArrayList;

public class QyvexBridge
{
    private static final String TAG = "QyvexJava";
    private static final String PREFS = "qyvex_webview";
    private static final int MAX_SCRIPT_CHARS = 1024 * 1024;
    private static final int MAX_PENDING_JS = 200;

    private static volatile QyvexBridge active;

    private final Activity activity;
    private final WebView webView;
    private final Main.OverlayContainer container;
    private final ArrayDeque<String> pendingJs = new ArrayDeque<String>();

    QyvexBridge(Activity activity, WebView webView, Main.OverlayContainer container)
    {
        this.activity = activity;
        this.webView = webView;
        this.container = container;
        active = this;
        container.attachBridge(this);
    }

    static void detach()
    {
        active = null;
    }

    void dispose()
    {
        if (active == this)
            active = null;
        synchronized (pendingJs)
        {
            pendingJs.clear();
        }
    }

    /**
     * Called from native Lua execution threads to surface print output, results
     * and errors in the Logs page. Safe from any thread: the WebView update is
     * posted to the UI looper.
     */
    public static void pushNativeLog(String message, boolean robloxTab)
    {
        QyvexBridge bridge = active;
        if (bridge == null || message == null || message.isEmpty())
            return;
        bridge.appendLog(message, robloxTab);
    }

    private void evaluate(final String js)
    {
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run()
            {
                // A GONE WebView is not composited, but Chromium drops or
                // coalesces evaluateJavascript calls in that state. Hold the
                // pending log updates and flush them once it is visible again.
                if (webView.getVisibility() != View.VISIBLE) {
                    synchronized (pendingJs) {
                        if (pendingJs.size() >= MAX_PENDING_JS)
                            pendingJs.removeFirst();
                        pendingJs.addLast(js);
                    }
                    return;
                }
                evaluateNow(js);
            }
        });
    }

    void flushPending()
    {
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run()
            {
                ArrayList<String> batch;
                synchronized (pendingJs) {
                    if (pendingJs.isEmpty())
                        return;
                    batch = new ArrayList<String>(pendingJs);
                    pendingJs.clear();
                }
                for (String js : batch)
                    evaluateNow(js);
            }
        });
    }

    private void evaluateNow(String js)
    {
        try {
            webView.evaluateJavascript(js, null);
        } catch (Exception e) {
            Log.w(TAG, "evaluateJavascript failed", e);
        }
    }

    private void appendLog(final String message)
    {
        appendLog(message, false);
    }

    private void appendLog(final String message, final boolean robloxTab)
    {
        if (message == null || message.isEmpty())
            return;
        String fn = robloxTab
                ? "window.appendRobloxLog&&window.appendRobloxLog("
                : "window.appendLog&&window.appendLog(";
        evaluate(fn + JSONObject.quote(message) + ")");
    }

    @JavascriptInterface
    public void execute(String script)
    {
        if (script == null || script.trim().isEmpty())
            return;
        if (script.length() > MAX_SCRIPT_CHARS) {
            Log.w(TAG, "script rejected: too large (" + script.length() + ")");
            appendLog("System: Script rejected (too large)");
            return;
        }
        Log.i(TAG, "bridge execute len=" + script.length());
        appendLog("System: Queued script (" + script.trim().length() + " chars)");
        try {
            JniUtils.nativeExecute(script);
        } catch (Throwable t) {
            Log.e(TAG, "nativeExecute failed", t);
            appendLog("System: Execution failed");
        }
    }

    @JavascriptInterface
    public void postMessage(String json)
    {
        try {
            JSONObject obj = new JSONObject(json == null ? "{}" : json);
            String type = obj.optString("type", "");
            switch (type) {
                case "execute":
                    execute(obj.optString("source", ""));
                    break;
                case "readClip":
                    handleReadClip(obj.optInt("id", -1));
                    break;
                case "copyText":
                    handleCopyText(obj.optString("text", ""));
                    break;
                case "logoRect":
                    handleLogoRect(obj);
                    break;
                case "setting":
                    saveSetting(obj.optString("key", ""), String.valueOf(obj.opt("value")));
                    break;
                case "autoexec":
                    saveAutoexec(obj);
                    break;
                case "openUrl":
                    handleOpenUrl(obj.optString("url", ""));
                    break;
                case "setUiMode":
                    Log.i(TAG, "setUiMode html=" + obj.optBoolean("html", true));
                    break;
                default:
                    Log.i(TAG, "bridge message type=" + type);
                    break;
            }
        } catch (Exception e) {
            Log.w(TAG, "bad bridge message", e);
        }
    }

    private void handleReadClip(final int id)
    {
        if (id < 0)
            return;
        final String text = readClipboard();
        evaluate("window.__qyvexResolveClip&&window.__qyvexResolveClip(" + id + "," + JSONObject.quote(text) + ")");
    }

    private void handleCopyText(final String text)
    {
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run()
            {
                try {
                    ClipboardManager clipboard = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (clipboard != null)
                        clipboard.setPrimaryClip(ClipData.newPlainText("Qyvex", text));
                } catch (Exception e) {
                    Log.w(TAG, "clipboard write failed", e);
                }
            }
        });
    }

    private String readClipboard()
    {
        try {
            ClipboardManager clipboard = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
            if (clipboard == null || !clipboard.hasPrimaryClip())
                return "";
            ClipData clip = clipboard.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0)
                return "";
            CharSequence text = clip.getItemAt(0).coerceToText(activity);
            return text == null ? "" : text.toString();
        } catch (Exception e) {
            Log.w(TAG, "clipboard read failed", e);
            return "";
        }
    }

    private void handleLogoRect(JSONObject obj)
    {
        final float density = activity.getResources().getDisplayMetrics().density;
        final float x = (float) obj.optDouble("x", 0) * density;
        final float y = (float) obj.optDouble("y", 0) * density;
        final float w = (float) obj.optDouble("w", 0) * density;
        final float h = (float) obj.optDouble("h", 0) * density;
        final boolean hidden = obj.optBoolean("hidden", true);
        final boolean showLogo = obj.optBoolean("showLogo", false);
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run()
            {
                container.updateLayout(hidden, showLogo, x, y, w, h);
            }
        });
    }

    private void saveSetting(String key, String value)
    {
        if (key == null || key.isEmpty())
            return;
        SharedPreferences prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        prefs.edit().putString("setting_" + key, value).apply();
    }

    private void saveAutoexec(JSONObject obj)
    {
        SharedPreferences prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        prefs.edit()
            .putString("autoexec_name", obj.optString("name", ""))
            .putString("autoexec_code", obj.optString("code", ""))
            .putBoolean("autoexec_on", obj.optBoolean("on", false))
            .apply();
    }

    private void handleOpenUrl(String url)
    {
        if (url == null || url.isEmpty())
            return;
        try {
            Uri uri = Uri.parse(url);
            String scheme = uri.getScheme();
            if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
                return;
            Intent intent = new Intent(Intent.ACTION_VIEW, uri);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(intent);
        } catch (Exception e) {
            Log.w(TAG, "openUrl failed", e);
        }
    }
}
