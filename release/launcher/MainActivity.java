package com.qyvex;

import android.app.Activity;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;

public class MainActivity extends Activity {
    private TextView status;

    private static final String SCRIPT =
            "#!/system/bin/sh\n"
            + "setprop wrap.com.roblox.client 'LD_PRELOAD=/data/local/tmp/libQyvex.so LD_LIBRARY_PATH=/data/local/tmp'\n"
            + "am force-stop com.roblox.client\n"
            + "sleep 1\n"
            + "am start -n com.roblox.client/.startup.LauncherAliasMain\n";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 48, 48, 48);

        TextView title = new TextView(this);
        title.setText("Qyvex");
        title.setTextSize(28f);
        root.addView(title);

        status = new TextView(this);
        status.setText("Requirements: LDPlayer 14 with Root enabled + Roblox 2.750.0.2046 installed.\n"
                + "Tap the button: copies the lib, sets the wrap, starts Roblox with injection.\n"
                + "Crash on first launch = normal (known race), retry 2-3 times.");
        status.setTextSize(15f);
        status.setMovementMethod(new ScrollingMovementMethod());
        root.addView(status);

        Button btn = new Button(this);
        btn.setText("Launch Qyvex on Roblox");
        btn.setTextSize(18f);
        btn.setOnClickListener(v -> launch());
        root.addView(btn);

        setContentView(root);
    }

    private void setStatus(final String s) {
        runOnUiThread(() -> status.setText(s));
    }

    private String runSu(String cmd) throws Exception {
        String[] candidates = {"su", "/system/xbin/su", "/sbin/su", "/system/sbin/su", "/system/bin/su"};
        IOException last = null;
        for (String su : candidates) {
            try {
                ProcessBuilder pb = new ProcessBuilder(su, "-c", cmd);
                pb.redirectErrorStream(true);
                Process p = pb.start();
                StringBuilder out = new StringBuilder();
                try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        out.append(line).append("\n");
                    }
                }
                int rc = p.waitFor();
                if (rc == 0) {
                    return out.toString();
                }
                last = new IOException("su rc=" + rc + " out=" + out);
            } catch (IOException e) {
                last = e;
            }
        }
        throw last != null ? last : new IOException("su introuvable");
    }

    private void launch() {
        new Thread(() -> {
            try {
                setStatus("Copying libQyvex.so...");
                String libDir = getApplicationInfo().nativeLibraryDir;
                String srcLib = libDir + "/libQyvexAndroid.so";
                StringBuilder cmds = new StringBuilder();
                cmds.append("cp ").append(srcLib).append(" /data/local/tmp/libQyvex.so; ");
                cmds.append("chmod 755 /data/local/tmp/libQyvex.so; ");
                File cpp = new File(libDir, "libc++_shared.so");
                if (cpp.exists()) {
                    cmds.append("cp ").append(cpp.getAbsolutePath()).append(" /data/local/tmp/libc++_shared.so; ");
                    cmds.append("chmod 755 /data/local/tmp/libc++_shared.so; ");
                }
                cmds.append("cp /data/app/*com.roblox.client*/lib/x86_64/libc++_shared.so /data/local/tmp/libc++_shared.so 2>/dev/null; ");
                cmds.append("chmod 755 /data/local/tmp/libc++_shared.so 2>/dev/null; ");
                File scriptFile = new File(getCacheDir(), "launch_rbx.sh");
                try (FileOutputStream fos = new FileOutputStream(scriptFile)) {
                    fos.write(SCRIPT.getBytes("UTF-8"));
                }
                cmds.append("cp ").append(scriptFile.getAbsolutePath()).append(" /data/local/tmp/launch_rbx.sh; ");
                cmds.append("chmod 755 /data/local/tmp/launch_rbx.sh");
                String out1 = runSu(cmds.toString());
                setStatus("Launching Roblox...\n" + out1);
                String out2 = runSu("sh /data/local/tmp/launch_rbx.sh");
                setStatus("Roblox launched with Qyvex.\nWait ~30 s in game, the menu appears at the top.\n" + out2);
            } catch (Exception e) {
                setStatus("Error: " + e.getMessage()
                        + "\nCheck: Root enabled in LDPlayer, Roblox 2.750.0.2046 installed, then try again.");
            }
        }).start();
    }
}
