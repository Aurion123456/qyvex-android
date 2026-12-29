Qyvex for LDPlayer (Roblox Android x86_64)
============================================

REQUIREMENTS (mandatory, otherwise it crashes or does nothing)
---------------------------------------------------------------
1. LDPlayer 14 (Android 14, x86_64 instance).
2. Root enabled in LDPlayer: LDPlayer Settings > Other > Root (enable),
   then restart the instance.
3. Roblox version EXACTLY 2.750.0.2046 (module offsets are for this
   precise version). Any other Roblox version = crash or no injection.
   Disable Play Store auto-updates for Roblox if possible.
4. SELinux permissive (LDPlayer root mode normally ensures this).
5. adb reachable (bundled with LDPlayer, or auto-detected).

INSTALLATION (recommended APK method)
-------------------------------------
1. Start your LDPlayer emulator, sign in to Roblox once normally
   (verify you are on 2.750.0.2046 in the Play Store).
2. Install Qyvex.apk on the emulator (drag-and-drop into LDPlayer, or
   adb install Qyvex.apk).
3. Open the Qyvex app from the home screen and tap
   "Launch Qyvex on Roblox" (grant root if prompted).
4. Wait ~30 seconds in Roblox: the Qyvex menu appears in game
   (top bar + console panel).
   A crash on the very first launch is normal (known startup race):
   relaunch the app 2-3 times.

INSTALLATION (adb method, alternative)
--------------------------------------
1. Double-click install.bat (in this folder).
2. Wait ~30 seconds after Roblox launches: the Qyvex menu appears
   in game (top bar + console panel).

USAGE
-----
- </> tab (top center): editor. Paste/type your script, Execute button.
- Console tab (>_): logs of executed scripts + game prints.
- Cloud tab: demo scripts (including the remote UNC loader).
- Gear tab: settings (FPS counter, timestamps, finish toast).
- Round X button next to the logo: hides the UI (Qyvex chip to reopen).
- Remote loaders work: loadstring(game:HttpGet("https://..."))()

TROUBLESHOOTING
---------------
- Crash on launch (Roblox closes by itself at startup):
  relaunch the script/app 2-3 times. Known race at engine startup,
  it eventually passes.
- No menu / no injection: you launched Roblox from its normal icon.
  Injection goes through the script (LD_PRELOAD wrap is consumed at
  every launch). Always relaunch via the APK app / install.bat.
- Menu present but Execute does nothing: open the </> tab first, check
  your script is in the editor, then Execute (bottom-left of the panel).
  Script errors are shown in the Console tab.
- A different Roblox version is installed: uninstall it and install
  2.750.0.2046 (x86_64 APK), then rerun install.

PACKAGE CONTENTS
----------------
- Qyvex.apk        : installer app (recommended)
- libQyvex.so      : injection module (pushed to /data/local/tmp/)
- launch_rbx.sh    : launcher (sets the LD_PRELOAD wrap, starts Roblox)
- install.bat      : one-double-click Windows installer
- README.txt       : this file
