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
  echo [ERREUR] adb.exe introuvable. Installe LDPlayer ou ajoute adb a ton PATH.
  pause
  exit /b 1
)
echo ADB utilise : %ADB%
%ADB% devices
echo.
echo Envoi de libQyvex.so sur l'emulateur...
%ADB% push "%~dp0libQyvex.so" /data/local/tmp/libQyvex.so
if errorlevel 1 (
  echo [ERREUR] push libQyvex.so echoue. Emulateur connecte ? adb devices doit montrer emulator-5554 device.
  pause
  exit /b 1
)
echo Envoi du lanceur...
%ADB% push "%~dp0launch_rbx.sh" /data/local/tmp/launch_rbx.sh
%ADB% shell "su -c 'chmod 755 /data/local/tmp/launch_rbx.sh'"
echo.
echo Lancement de Roblox avec Qyvex...
%ADB% shell "su -c 'sh /data/local/tmp/launch_rbx.sh'"
echo.
echo Attends ~30 secondes dans Roblox : le menu Qyvex apparait en jeu.
echo Onglet ^</^> en haut au centre = editeur de scripts. Onglet console = logs.
echo.
echo [IMPORTANT] Crash au tout premier lancement = normal (race connue au demarrage).
echo Relance ce .bat 2-3 fois si besoin, ca finit par passer.
echo.
echo [IMPORTANT] Toujours lancer Roblox via ce .bat / launch_rbx.sh.
echo Lancer Roblox depuis son icone normale n'injecte PAS Qyvex.
pause
