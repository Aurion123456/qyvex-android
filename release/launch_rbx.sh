#!/system/bin/sh
# Qyvex launcher: sets the wrap property so Roblox loads libQyvex.so via LD_PRELOAD, then starts Roblox.
setprop wrap.com.roblox.client 'LD_PRELOAD=/data/local/tmp/libQyvex.so LD_LIBRARY_PATH=/data/local/tmp'
getprop wrap.com.roblox.client
am force-stop com.roblox.client
sleep 1
am start -n com.roblox.client/.startup.LauncherAliasMain
echo "Qyvex: Roblox lance avec injection. Si crash au demarrage, relance ce script (2-3 essais)."
