#!/system/bin/sh
# Qyvex launcher: sets the wrap property so Roblox loads libQyvex.so via LD_PRELOAD, then starts Roblox.
setprop wrap.com.roblox.client 'LD_PRELOAD=/data/local/tmp/libQyvex.so LD_LIBRARY_PATH=/data/local/tmp'
getprop wrap.com.roblox.client
am force-stop com.roblox.client
sleep 1
am start -n com.roblox.client/.startup.LauncherAliasMain
echo "Qyvex: Roblox launched with injection. If it crashes on startup, re-run this script (2-3 tries)."
