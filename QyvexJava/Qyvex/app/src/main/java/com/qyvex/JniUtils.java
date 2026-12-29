package com.qyvex;

import android.content.ClipDescription;
import android.util.Log;
import com.qyvex.Main;
import android.content.ClipboardManager;
import android.content.ClipData;
import android.app.Activity;
import android.os.Environment;
import android.os.Build;
import java.io.File;
import android.widget.Toast;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import android.provider.Settings;

public class JniUtils
{
    private static String log_tag = "QyvexJava";

    public static native void nativeExecute(String script);
    
    static class ClipRunner implements Runnable {
        final String text;
        
        @Override
        public void run() {
            ClipboardManager clipboard = (ClipboardManager)Main.rbx_ctxt.getSystemService(Main.rbx_ctxt.CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("Qyvex", this.text));
        }
        
        ClipRunner(String str) {
            this.text = str;
        }
    }
    
    static class ClipGetter implements Callable<String> {
        @Override
        public final String call() {
            ClipboardManager clipboard = (ClipboardManager)Main.rbx_ctxt.getSystemService(Main.rbx_ctxt.CLIPBOARD_SERVICE);
            
            if (clipboard.hasPrimaryClip() == false)
            {
                return "";
            }
            
            ClipDescription desc = clipboard.getPrimaryClipDescription();
            if (desc.hasMimeType("text/plain"))
            {
                return clipboard.getPrimaryClip().getItemAt(0).getText().toString();
            }
            
            return "";
        }
    }
    
    public static void set_clipboard_data(String data)
    {
        try {
            Main.rbx_ctxt.runOnUiThread(new ClipRunner(data));
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    public static String get_clipboard_data( )
    {
        FutureTask<String> result = new FutureTask<String>(new ClipGetter());
        
        Main.rbx_ctxt.runOnUiThread(result);
        
        try {
            return result.get();
        } catch (ExecutionException e) {
            Exception ex = e;
            Log.e(log_tag, "Exception thrown during get clipboard data", ex.getCause());
            return "";
        } catch (InterruptedException e2) {
            Exception ex = e2;
            Log.e(log_tag, "Exception thrown during get clipboard data ( Ex Interrupted )", ex.getCause());
            return "";
        }
    }
    
    public static String get_hwid( )
    {
        String android_id = Settings.Secure.getString(Main.rbx_ctxt.getContentResolver(), Settings.Secure.ANDROID_ID);
        return android_id;
    }
    
    public static String get_storage_path( )
    {
        if ( Build.VERSION.SDK_INT >= Build.VERSION_CODES.P )
        {
            File dir = Main.rbx_ctxt.getExternalFilesDir(null);
            
            // might not be created during the first call, try again.
            if ( dir == null )
            {
                dir = Main.rbx_ctxt.getExternalFilesDir(null);
                
                // still null, use internal dirs
                if ( dir == null )
                {
                    Toast.makeText(Main.rbx_ctxt, "Qyvex directories created in internal app dir! ( This means you cant access it without root unfortunately. )", Toast.LENGTH_LONG).show();
                    return Main.rbx_ctxt.getFilesDir().toString();
                }
            }
            
            return dir.toString();
        }
        
        return Environment.getExternalStorageDirectory().getAbsolutePath();
    }
    
    public static String get_data_dir( )
    {
        return Main.rbx_ctxt.getApplicationInfo().dataDir;
    }
}
