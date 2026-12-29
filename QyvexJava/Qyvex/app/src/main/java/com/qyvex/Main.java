package com.qyvex;

import android.app.Activity;
import android.app.Application;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.RectF;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewParent;
import android.webkit.ConsoleMessage;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;

public class Main
{
    private static final String TAG = "QyvexJava";
    private static final String ASSET_URL = "file:///android_asset/index.html";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private static boolean libLoaded = false;
    private static boolean callbacksRegistered = false;
    private static Activity attachedActivity = null;
    private static OverlayContainer overlayContainer = null;
    private static boolean storageAsked = false;
    private static boolean devReceiverRegistered = false;
    private static final String DEV_URL_ACTION = "com.qyvex.DEV_EXEC_URL";

    private static void registerDevReceiver(final Context appContext)
    {
        if (devReceiverRegistered)
            return;
        devReceiverRegistered = true;
        try {
            BroadcastReceiver receiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent)
                {
                    final String url = intent.getStringExtra("url");
                    final String devFile = context.getExternalFilesDir(null) == null ? null
                            : new java.io.File(context.getExternalFilesDir(null), "dev.lua").getAbsolutePath();
                    if ((url == null || url.isEmpty()) && devFile == null)
                        return;
                    new Thread(new Runnable() {
                        @Override
                        public void run()
                        {
                            try {
                                String script;
                                java.io.File local = devFile == null ? null : new java.io.File(devFile);
                                if (local != null && local.isFile()) {
                                    java.io.FileInputStream in = new java.io.FileInputStream(local);
                                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                                    byte[] buf = new byte[8192];
                                    int n;
                                    while ((n = in.read(buf)) > 0)
                                        out.write(buf, 0, n);
                                    in.close();
                                    script = new String(out.toByteArray(), "UTF-8");
                                } else {
                                    java.net.HttpURLConnection conn = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
                                    conn.setConnectTimeout(5000);
                                    conn.setReadTimeout(8000);
                                    java.io.InputStream in = conn.getInputStream();
                                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                                    byte[] buf = new byte[8192];
                                    int n;
                                    while ((n = in.read(buf)) > 0)
                                        out.write(buf, 0, n);
                                    in.close();
                                    script = new String(out.toByteArray(), "UTF-8");
                                }
                                Log.i(TAG, "dev exec len=" + script.length());
                                JniUtils.nativeExecute(script);
                            } catch (Throwable t) {
                                Log.e(TAG, "dev exec failed", t);
                            }
                        }
                    }).start();
                }
            };
            IntentFilter filter = new IntentFilter(DEV_URL_ACTION);
            if (Build.VERSION.SDK_INT >= 33)
                appContext.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED);
            else
                appContext.registerReceiver(receiver, filter);
        } catch (Throwable t) {
            Log.e(TAG, "dev receiver register failed", t);
        }
    }

    public static volatile Activity rbx_ctxt;

    private static final Application.ActivityLifecycleCallbacks LIFECYCLE = new Application.ActivityLifecycleCallbacks()
    {
        @Override
        public void onActivityCreated(Activity activity, Bundle savedInstanceState)
        {
            rbx_ctxt = activity;
        }

        @Override
        public void onActivityStarted(Activity activity)
        {
        }

        @Override
        public void onActivityResumed(Activity activity)
        {
            rbx_ctxt = activity;
            attachOverlay(activity);
        }

        @Override
        public void onActivityPaused(Activity activity)
        {
        }

        @Override
        public void onActivityStopped(Activity activity)
        {
        }

        @Override
        public void onActivitySaveInstanceState(Activity activity, Bundle outState)
        {
        }

        @Override
        public void onActivityDestroyed(Activity activity)
        {
            if (attachedActivity == activity)
                cleanupOverlay();
            if (rbx_ctxt == activity)
                rbx_ctxt = null;
        }
    };

    private static void cleanupOverlay()
    {
        final OverlayContainer old = overlayContainer;
        overlayContainer = null;
        attachedActivity = null;
        if (old == null) {
            QyvexBridge.detach();
            return;
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            old.dispose();
        } else {
            MAIN.post(new Runnable() {
                @Override
                public void run()
                {
                    old.dispose();
                }
            });
        }
    }

    public static void Start(final Context context)
    {
        if (context == null) {
            Log.w(TAG, "Start called with null context");
            return;
        }
        Log.i(TAG, "Start context=" + context.getClass().getName());
        synchronized (Main.class) {
            if (!libLoaded) {
                libLoaded = true;
                try {
                    System.loadLibrary("QyvexAndroid");
                } catch (Throwable t) {
                    Log.e(TAG, "loadLibrary QyvexAndroid failed", t);
                }
            }
        }

        final Context appContext = context.getApplicationContext();
        MAIN.post(new Runnable() {
            @Override
            public void run()
            {
                if (appContext instanceof Application && !callbacksRegistered) {
                    try {
                        ((Application) appContext).registerActivityLifecycleCallbacks(LIFECYCLE);
                        callbacksRegistered = true;
                        Log.i(TAG, "activity lifecycle callbacks registered");
                    } catch (Throwable t) {
                        Log.e(TAG, "registerActivityLifecycleCallbacks failed", t);
                    }
                }
                registerDevReceiver(appContext);
                if (context instanceof Activity) {
                    Activity activity = (Activity) context;
                    rbx_ctxt = activity;
                    attachOverlay(activity);
                } else if (attachedActivity == null) {
                    Activity found = findCurrentActivity();
                    if (found != null) {
                        rbx_ctxt = found;
                        attachOverlay(found);
                    }
                }
            }
        });
    }

    private static Activity findCurrentActivity()
    {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method current = at.getMethod("currentActivityThread");
            Object thread = current.invoke(null);
            if (thread == null)
                return null;
            Object record = null;
            String[] fields = new String[] { "mResumedActivity", "mLastResumedActivity" };
            for (String name : fields) {
                try {
                    Field f = at.getDeclaredField(name);
                    f.setAccessible(true);
                    record = f.get(thread);
                    if (record != null)
                        break;
                } catch (Throwable ignored) {
                }
            }
            if (record == null)
                return null;
            Field activityField = record.getClass().getDeclaredField("activity");
            activityField.setAccessible(true);
            Object value = activityField.get(record);
            return value instanceof Activity ? (Activity) value : null;
        } catch (Throwable t) {
            Log.i(TAG, "current activity lookup unavailable: " + t.getClass().getSimpleName());
            return null;
        }
    }

    private static void requestStorageIfNeeded(Activity activity)
    {
        if (storageAsked || Build.VERSION.SDK_INT < 23)
            return;
        storageAsked = true;
        try {
            Set<String> declared = new HashSet<String>();
            PackageInfo info = activity.getPackageManager().getPackageInfo(activity.getPackageName(), PackageManager.GET_PERMISSIONS);
            if (info.requestedPermissions != null) {
                for (String p : info.requestedPermissions)
                    declared.add(p);
            }
            ArrayList<String> need = new ArrayList<String>();
            if (declared.contains("android.permission.WRITE_EXTERNAL_STORAGE")
                    && activity.checkSelfPermission("android.permission.WRITE_EXTERNAL_STORAGE") != PackageManager.PERMISSION_GRANTED)
                need.add("android.permission.WRITE_EXTERNAL_STORAGE");
            if (Build.VERSION.SDK_INT <= 32
                    && declared.contains("android.permission.READ_EXTERNAL_STORAGE")
                    && activity.checkSelfPermission("android.permission.READ_EXTERNAL_STORAGE") != PackageManager.PERMISSION_GRANTED)
                need.add("android.permission.READ_EXTERNAL_STORAGE");
            if (!need.isEmpty())
                activity.requestPermissions(need.toArray(new String[0]), 1);
        } catch (Throwable t) {
            Log.w(TAG, "permission check skipped", t);
        }
    }

    private static void attachOverlay(final Activity activity)
    {
        if (activity == null || activity.isFinishing())
            return;
        if (Build.VERSION.SDK_INT >= 17 && activity.isDestroyed())
            return;
        if (attachedActivity == activity && overlayContainer != null)
            return;
        String activityName = activity.getClass().getName();
        if (activityName.endsWith("ActivitySplash")) {
            Log.i(TAG, "skipping transient splash activity " + activityName);
            return;
        }
        if (Looper.myLooper() != Looper.getMainLooper()) {
            MAIN.post(new Runnable() {
                @Override
                public void run()
                {
                    attachOverlay(activity);
                }
            });
            return;
        }
        if (attachedActivity != null && attachedActivity != activity)
            cleanupOverlay();

        OverlayContainer container = null;
        WebView web = null;
        try {
            requestStorageIfNeeded(activity);

            container = new OverlayContainer(activity);
            container.setBackgroundColor(Color.TRANSPARENT);

            web = new WebView(activity);
            web.setBackgroundColor(Color.TRANSPARENT);
            web.setFocusable(true);
            web.setFocusableInTouchMode(true);

            WebSettings ws = web.getSettings();
            ws.setJavaScriptEnabled(true);
            ws.setDomStorageEnabled(true);
            ws.setDatabaseEnabled(true);
            ws.setAllowFileAccess(true);
            ws.setAllowContentAccess(true);
            ws.setSupportZoom(false);
            ws.setBuiltInZoomControls(false);
            ws.setDisplayZoomControls(false);
            ws.setTextZoom(100);
            ws.setMediaPlaybackRequiresUserGesture(true);
            ws.setCacheMode(WebSettings.LOAD_DEFAULT);
            if (Build.VERSION.SDK_INT >= 16) {
                ws.setAllowFileAccessFromFileURLs(false);
                ws.setAllowUniversalAccessFromFileURLs(true);
            }
            if (Build.VERSION.SDK_INT >= 21)
                ws.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);

            web.setWebViewClient(new WebViewClient() {
                @Override
                public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request)
                {
                    Uri uri = request.getUrl();
                    if (uri != null && ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))) {
                        openExternal(activity, uri);
                        return true;
                    }
                    return false;
                }
            });
            web.setWebChromeClient(new WebChromeClient() {
                @Override
                public boolean onConsoleMessage(ConsoleMessage msg)
                {
                    Log.i(TAG, "console[" + msg.messageLevel() + "] " + msg.message());
                    return true;
                }
            });

            web.addJavascriptInterface(new QyvexBridge(activity, web, container), "QyvexBridge");
            container.attachWebView(web);

            container.addView(web, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            activity.addContentView(container, new ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            attachedActivity = activity;
            overlayContainer = container;
            web.loadUrl(ASSET_URL);

            Log.i(TAG, "overlay attached to " + activity.getClass().getName());
            Toast.makeText(activity, "Qyvex Loaded!", Toast.LENGTH_SHORT).show();
        } catch (Throwable t) {
            Log.e(TAG, "overlay attach failed", t);
            if (container != null) {
                container.dispose();
                if (web != null) {
                    try {
                        web.destroy();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
    }

    private static void openExternal(Activity activity, Uri uri)
    {
        try {
            android.content.Intent intent = new android.content.Intent(android.content.Intent.ACTION_VIEW, uri);
            intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(intent);
        } catch (Exception e) {
            Log.w(TAG, "openExternal failed", e);
        }
    }

    /**
     * Full-screen transparent host for the WebView. When the Qyvex UI is expanded
     * every touch goes to the WebView. When the UI is hidden only touches inside
     * the floating logo/edge trigger are forwarded; everything else returns false
     * so the Roblox view underneath receives it.
     */
    public static final class OverlayContainer extends FrameLayout
    {
        private final RectF logoRect = new RectF();
        private final QyvexLogoView logoView;
        private boolean uiHidden = true;
        private boolean logoVisible = false;
        private boolean forwardingGesture = false;
        private WebView webView;
        private QyvexBridge bridge;

        OverlayContainer(Context context)
        {
            super(context);
            setWillNotDraw(true);
            logoView = new QyvexLogoView(context);
            logoView.setVisibility(View.GONE);
            logoView.setClickable(true);
            logoView.setOnClickListener(new OnClickListener() {
                @Override
                public void onClick(View v)
                {
                    openFromLogo();
                }
            });
            addView(logoView, new FrameLayout.LayoutParams(0, 0));
        }

        void attachWebView(WebView web)
        {
            this.webView = web;
        }

        void attachBridge(QyvexBridge bridge)
        {
            this.bridge = bridge;
        }

        void dispose()
        {
            ViewParent parent = getParent();
            if (parent instanceof ViewGroup)
                ((ViewGroup) parent).removeView(this);
            final QyvexBridge oldBridge = bridge;
            bridge = null;
            if (oldBridge != null)
                oldBridge.dispose();
            final WebView oldWeb = webView;
            webView = null;
            if (oldWeb != null) {
                try {
                    oldWeb.stopLoading();
                    oldWeb.removeJavascriptInterface("QyvexBridge");
                    oldWeb.destroy();
                } catch (Throwable t) {
                    Log.w(TAG, "webview dispose failed", t);
                }
            }
        }

        private void openFromLogo()
        {
            if (webView == null)
                return;
            uiHidden = false;
            logoVisible = false;
            logoView.setVisibility(View.GONE);
            webView.setVisibility(View.VISIBLE);
            webView.bringToFront();
            webView.evaluateJavascript("window.__qyvexNativeOpen&&window.__qyvexNativeOpen()", null);
            if (bridge != null)
                bridge.flushPending();
        }

        void updateLayout(boolean hidden, boolean showLogo, float x, float y, float w, float h)
        {
            uiHidden = hidden;
            logoVisible = hidden && showLogo && w > 0f && h > 0f;
            if (logoVisible)
            {
                logoRect.set(x, y, x + w, y + h);
                // Collapsed: hide the full-screen WebView so SurfaceFlinger
                // stops blending a transparent 4-6 MP layer over the game.
                if (webView != null)
                    webView.setVisibility(View.GONE);
                FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) logoView.getLayoutParams();
                lp.width = Math.max(1, Math.round(w));
                lp.height = Math.max(1, Math.round(h));
                lp.leftMargin = Math.round(x);
                lp.topMargin = Math.round(y);
                logoView.setLayoutParams(lp);
                logoView.setVisibility(View.VISIBLE);
                logoView.bringToFront();
            }
            else
            {
                logoRect.setEmpty();
                logoView.setVisibility(View.GONE);
                if (webView != null && webView.getVisibility() != View.VISIBLE)
                {
                    webView.setVisibility(View.VISIBLE);
                    if (bridge != null)
                        bridge.flushPending();
                }
            }
            if (!uiHidden)
                forwardingGesture = false;
        }

        @Override
        public boolean dispatchTouchEvent(MotionEvent ev)
        {
            final int action = ev.getActionMasked();
            if (!uiHidden) {
                forwardingGesture = false;
                return super.dispatchTouchEvent(ev);
            }
            if (action == MotionEvent.ACTION_DOWN) {
                forwardingGesture = logoVisible && logoRect.contains(ev.getX(), ev.getY());
                if (!forwardingGesture)
                    return false;
            } else if (!forwardingGesture) {
                return false;
            }
            final boolean result = super.dispatchTouchEvent(ev);
            if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL)
                forwardingGesture = false;
            return result;
        }
    }
}
