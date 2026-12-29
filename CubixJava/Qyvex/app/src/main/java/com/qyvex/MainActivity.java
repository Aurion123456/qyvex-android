package com.qyvex;

import android.app.Activity;
import android.os.Bundle;
import android.widget.Toast;
import com.qyvex.Main;

public class MainActivity extends Activity
{
    public boolean has_launched = false;

    /** Called when the activity is first created. */
    @Override
    public void onCreate(Bundle savedInstanceState)
    {
        super.onCreate(savedInstanceState);

        if (!has_launched)
        {
            has_launched = true;
            Main.Start(this);
        }
    }
}
