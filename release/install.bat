@echo off
setlocal
cd /d %~dp0
echo === Qyvex - installation ===
echo.
set "ADB="
for %%P in ("%ProgramFiles%\LDPlayer\LDPlayer9\adb.exe" "C:\LDPlayer\LDPlayer9\adb.exe" "%ProgramFiles%\LDPlayer\LDPlayer14\adb.exe" "C:\LDPlayer\LDPlayer14\adb.exe") do (
  if exist %%P set "ADB=%%P"
)
if not defined ADB (
  where adb.exe >nul 2>&1 && set "ADB=adb.exe"
)
if not defined ADB (
  echo [ERROR] adb.exe not found. Install LDPlayer or add adb to your PATH.
  pause
  exit /b 1
)
echo Using ADB: %ADB%
%ADB% devices
echo.
echo Pushing libQyvex.so to the emulator...
%ADB% push "%~dp0libQyvex.so" /data/local/tmp/libQyvex.so
if errorlevel 1 (
  echo [ERROR] pushing libQyvex.so failed. Is the emulator connected? adb devices must show an emulator-5554 device.
  pause
  exit /b 1
)
echo Pushing the launcher...
%ADB% push "%~dp0launch_rbx.sh" /data/local/tmp/launch_rbx.sh
%ADB% shell "su -c 'chmod 755 /data/local/tmp/launch_rbx.sh'"
echo.
echo Launching Roblox with Qyvex...
%ADB% shell "su -c 'sh /data/local/tmp/launch_rbx.sh'"
echo.
echo Wait ~30 seconds in Roblox: the Qyvex menu appears in game.
echo Tab ^</^> at the top center = script editor. Console tab = logs.
echo.
echo [IMPORTANT] A crash on the very first launch is normal (known startup race).
echo Re-run this .bat 2-3 times if needed, it eventually works.
echo.
echo [IMPORTANT] Always launch Roblox through this .bat / launch_rbx.sh.
echo Launching Roblox from its normal icon does NOT inject Qyvex.
pause
