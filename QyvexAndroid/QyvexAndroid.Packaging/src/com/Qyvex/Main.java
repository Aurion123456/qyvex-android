package com.Qyvex;

import android.content.Context;
import android.widget.Toast;
import android.app.Activity;
import android.os.Build;
import android.os.Handler;
import android.content.Intent;
import android.provider.Settings;

public class Main
{
    public static Activity rbx_ctxt;
    
    public static void Start(Context context)
    {
        rbx_ctxt = (Activity)context;
        
        rbx_ctxt.requestPermissions(new String[]{"android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.ACCESS_MEDIA_LOCATION", "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.READ_MEDIA_IMAGES"}, 1);
        
        System.loadLibrary("QyvexAndroid");
        
        Toast.makeText(rbx_ctxt, "Qyvex Loaded!", Toast.LENGTH_LONG).show();
    }
}