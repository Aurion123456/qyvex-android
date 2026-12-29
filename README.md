# Qyvex

Module natif d'exécution Lua pour **Roblox Android x86_64** (LDPlayer), injecté au
lancement via `LD_PRELOAD`. Il affiche un menu in-game style *liquid glass*
(éditeur de scripts, console, hub, réglages) et exécute des scripts Luau
arbitraires — y compris les loaders distants type
`loadstring(game:HttpGet("https://…"))()` — dans la VM Luau de Roblox.

Score UNC mesuré sur l'émulateur : **72/82 (88 %)** sur le script de test UNC
(scriptblox). Les fonctions sont implémentées réellement côté module natif
(voir « Fonctionnement »), sans valeurs fabriquées pour passer les tests.

> **Version de Roblox verrouillée : `2.750.0.2046` (x86_64).**
> Tous les offsets/RVA du code sont pour ce build précis. Une autre version
> de Roblox = crash ou non-injection. Voir la section *Offsets* pour la
> procédure de mise à jour.

---

## Prérequis (utilisateur final)

| Prérequis | Détail |
|---|---|
| Émulateur | **LDPlayer 14** (Android 14, instance x86_64) |
| Root | Activé dans les paramètres LDPlayer (*Autres → Root*), instance redémarrée |
| Roblox | **2.750.0.2046 x86_64** exactement (désactive les MAJ auto) |
| SELinux | Permissif (le mode root de LDPlayer l'assure en général) |

### Installation via l'APK (recommandé)

1. Installe `Qyvex.apk` sur l'émulateur (glisser-déposer dans LDPlayer, ou
   `adb install Qyvex.apk`).
2. Ouvre l'app **Qyvex**, touche **« Lancer Qyvex sur Roblox »**
   (accorde le root si demandé). L'app copie la lib dans
   `/data/local/tmp/`, pose le wrap `LD_PRELOAD` et démarre Roblox.
3. Attends ~30 s dans le jeu : le menu Qyvex apparaît en haut de l'écran.

### Installation via adb (alternative)

```bat
adb push libQyvex.so /data/local/tmp/libQyvex.so
adb push launch_rbx.sh /data/local/tmp/launch_rbx.sh
adb shell "su -c 'chmod 755 /data/local/tmp/launch_rbx.sh; sh /data/local/tmp/launch_rbx.sh'"
```

> **Toujours lancer Roblox via l'APK/le script.** Le wrap `LD_PRELOAD` est
> consommé à chaque lancement : lancer Roblox depuis son icône normale
> n'injecte **pas** Qyvex.
>
> Crash au tout premier lancement = normal (race connue à l'installation
> des hooks au démarrage du moteur). Relance 2–3 fois, ça finit par passer.

### Utilisation

- Onglet `</>` (haut-centre) : éditeur. Colle/tape ton script → **Execute**.
- Onglet console (`>_`): logs de sortie des scripts + prints du jeu.
- Onglet nuage : scripts de démonstration (dont le loader UNC distant).
- Onglet engrenage : réglages (compteur FPS, horodatages, toast de fin).
- Bouton `×` rond près du logo : masque l'UI (pastille Qyvex pour rouvrir).

---

## Build (développeurs)

### Outils requis

- **Windows** + **Visual Studio 2022/2026** (CMake et Ninja intégrés) —
  ou CMake ≥ 3.20 + Ninja installés séparément.
- **Android SDK** avec :
  - NDK **27.2.12479018** (`sdkmanager "ndk;27.2.12479018"`)
  - plateforme API 33 (`sdkmanager "platforms;android-33"`)
  - build-tools 34.0.0 (`sdkmanager "build-tools;34.0.0"`)
- **JDK 17** (pour l'APK launcher : `javac`, `d8`, `keytool`).
  Build utilisé ici : Microsoft OpenJDK 17.
- PowerShell pour les commandes ci-dessous.

### Compiler le module natif

```powershell
$cmake = "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
& $cmake -S .\QyvexAndroid\QyvexAndroid.NativeActivity `
         -B C:\Android\build\qyvex-x86_64-log -G Ninja `
         -DCMAKE_MAKE_PROGRAM="C:/Program Files/Microsoft Visual Studio/18/Community/Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja/ninja.exe" `
         -DCMAKE_TOOLCHAIN_FILE=C:/Android/sdk/ndk/27.2.12479018/build/cmake/android.toolchain.cmake `
         -DANDROID_ABI=x86_64 `
         -DANDROID_PLATFORM=android-21 `
         -DQYVEX_FORCE_LOGS=ON

& $cmake --build C:\Android\build\qyvex-x86_64-log
# -> libQyvexAndroid.so  (cible = project("QyvexAndroid") dans CMakeLists.txt)
```

Notes :

- Les sources sont listées **explicitement** dans `CMakeLists.txt`
  (`add_library(${CMAKE_PROJECT_NAME} SHARED …)`) : ajoute tout nouveau
  `.cpp` à la liste.
- Crypto++ est **précompilé et vendored** dans
  `QyvexAndroid.NativeActivity/third-party/cryptopp/`
  (`CRYPTOPP_DISABLE_ASM=1` est défini par le CMakeLists).
- Luau (compilateur + VM parts) est vendored dans
  `QyvexAndroid.NativeActivity/luau/`.
- Le chunk Lua embarqué (prelude + UI) est une **raw string dans
  `roblox/api/hooks.cpp`** (cherche `R"QYVEX(`) : c'est là qu'on édite
  l'UI et l'environnement executor Lua. Le canal natif synchrone des
  fonctions (`QYVEXNAT`) est dans le même fichier (`try_exec_marker`).

### Compiler l'APK launcher (`com.qyvex`)

L'APK (`release/Qyvex.apk`) embarque `libQyvexAndroid.so` ; son activity
copie la lib via `su`, pose le wrap et lance Roblox. Squelette de build :

```powershell
$env:JAVA_HOME = "<chemin-jdk17>"
$bt = "<sdk>/build-tools/34.0.0"; $aj = "<sdk>/platforms/android-33/android.jar"

javac -source 17 -target 17 -classpath $aj -d classes src/com/qyvex/MainActivity.java
jar cf classes.jar -C classes .
d8.bat --release --lib $aj --output dex classes.jar
aapt.exe package -f -M AndroidManifest.xml -I $aj -F unsigned.apk
# ajouter classes.dex + lib/x86_64/libQyvexAndroid.so + lib/x86_64/libc++_shared.so
#   (les .so en ZIP_STORED), puis :
zipalign.exe -f 4 packed.apk aligned.apk
keytool -genkeypair -keystore debug.keystore -alias qyvex -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Qyvex,O=Qyvex,C=FR"
apksigner.bat sign --ks debug.keystore --ks-pass pass:android --out Qyvex.apk aligned.apk
```

`libc++_shared.so` x86_64 se trouve dans le NDK :
`<ndk>/toolchains/llvm/prebuilt/windows-x86_64/sysroot/usr/lib/x86_64-linux-android/`.

### Déployer sur l'émulateur

```powershell
adb push libQyvexAndroid.so /data/local/tmp/libQyvex.so
adb push launch_rbx.sh /data/local/tmp/launch_rbx.sh
adb shell "su -c 'chmod 755 /data/local/tmp/launch_rbx.sh; sh /data/local/tmp/launch_rbx.sh'"
```

`launch_rbx.sh` :

```sh
#!/system/bin/sh
setprop wrap.com.roblox.client 'LD_PRELOAD=/data/local/tmp/libQyvex.so LD_LIBRARY_PATH=/data/local/tmp'
am force-stop com.roblox.client
sleep 1
am start -n com.roblox.client/.startup.LauncherAliasMain
```

---

## Offsets

**Source des offsets : [offsets-orpin.vercel.app](https://offsets-orpin.vercel.app/)**
(dump Recart — *Roblox Sober offsets*, Sober 1.8.0, commit
`2525776066e5d34381c2cae2ef6108d98ffdaa700572e0974576ed09d372204b`,
**Roblox 2.750.0.2046**, build `13370089d386084807905b264a71676e09fdd532`,
1060 offsets). Crédits d'origine dans l'en-tête de
`roblox/dump/internal.h`.

Les headers dumpés sont vendored dans
`QyvexAndroid/QyvexAndroid.NativeActivity/roblox/dump/`
(`internal.h`, `offsets.h`, `fflags.h`, `encryption.h`, `types.h`).

> ⚠️ **Ne jamais coller des RVA arm64 dans ce build x86_64.**
> Les fallbacks historiques `android_dump::*` (arm64) de
> `roblox/update.hpp` doivent rester désactivés/zéro pour x86_64 :
> les chemins correspondants échouent fermés (fail-closed), ils ne doivent
> jamais être réactivés tels quels sur l'ABI x86_64.

### Mettre à jour pour une nouvelle version de Roblox

1. Re-dump les offsets sur https://offsets-orpin.vercel.app/ pour la
   nouvelle version et remplace les headers de `roblox/dump/`.
2. Re-vérifie chaque RVA codée en dur dans `roblox/api/hooks.cpp` :
   `luau_load`, validateur bytecode, `luaU_Deserialize`, `luaD_pcall`,
   `luaD_call`, `lua_newthread`, wrapper `print`, provider de capabilités,
   slot global des caps par défaut, `FIntTaskSchedulerTargetFps`.
3. Re-vérifie les layouts utilisés (`internal.h`) : `TValue` (stride 0x10,
   tag +0xC), Closure (proto +0x18, cfunction +0x28), Proto (source +0x08,
   constantes +0x60/`sizek` +0xA8, enfants +0x90/`sizep` +0x9C),
   Table (array +0x18, `sizearray` +0x08, node +0x10),
   `lua_State` (userdata +0x60, gt +0x68, ci +0x30, top +0x38, stack +0x40).
4. Rebuild et teste sur émulateur (boot log + Execute + console).

---

## Fonctionnement

- **Attach** : `LD_PRELOAD` via `wrap.com.roblox.client`. Au premier
  `luau_load`/`luaU_Deserialize`, le module capture le thread, swap les
  caps par défaut du Proto (slot global) en caps exécuteur en permanence,
  et exécute le chunk embarqué (prelude executor + UI) sur un thread
  séparé (`lua_newthread`) via `luaD_pcall`/`luaD_call`.
- **Exécution de scripts** : le bouton Execute imprime un marqueur
  `QYVEXEXEC` intercepté par le hook `print` ; le C++ compile la source
  (compilateur Luau local, encoder `opcode *= 227`) et l'exécute sur un
  coroutine frais avec caps exécuteur et identité forcée à 8
  (extraspace `+0x78`). Les marqueurs émis pendant un run sont mis en
  queue (dédupliquée, drain borné) au lieu d'être perdus.
- **Fonctions natives synchrones** (`QYVEXNAT`) : le Lua envoie de vrais
  pointeurs d'objets GC en arguments du `print` marqueur ; le C++ répond
  par écriture dans une table résultats pré-allouée. Implémentations
  réelles : `hookfunction` (swap de protos entre closures),
  `debug.getconstant/getconstants/setconstant` (constantes du Proto,
  imports fonction → `nil`), `debug.getinfo` (source/nom/ligne depuis le
  Proto), `debug.getproto/getprotos` (closure créée pour le proto enfant),
  `debug.getstack/setstack` (marche des CallInfo), `iscclosure`/
  `isexecutorclosure`/`checkcaller` (validité du Proto + source),
  `loadstring` synchrone (compile + `luau_load` sur le thread appelant),
  `request` (curl natif fork/exec), `setfpscap` (FFlag
  `FIntTaskSchedulerTargetFps`), forwarding des prints vers la console.
- **Environnement Lua** (prelude embarqué) : filesystem virtuel avec
  miroir disque `/data/local/tmp/qyvexfs/`, clipboard, `crypt`
  (base64, MD5/SHA-1/SHA-256/SHA-384/SHA-512/SHA-3 en Lua pur),
  LZ4 (format bloc), Drawing adossé à de vrais GuiObjects, entrée via
  `VirtualInputManager`, `game:HttpGet` proxifié vers le fetch curl natif
  (les loaders distants fonctionnent).

## Limites connues (non maquillées)

- Verrouillé sur **Roblox 2.750.0.2046** (offsets).
- Crash de lancement intermittent (race à l'installation des hooks) :
  relancer 2–3 fois.
- Non implémentés (erreur explicite / absents, pas de faux résultats) :
  `debug.getupvalue/getupvalues/setupvalue` (résolution GCRef des cellules
  d'upvalue en cours), `getconnections` (introspection de signaux),
  `getcallbackvalue` (lecture `OnInvoke` impossible en Luau),
  `getnamecallmethod` (`__namecall` sur metatable Instance gelée),
  `setreadonly` (bit de freeze identifié dans l'en-tête Table, op native
  à brancher), `cache.invalidate` (identité des Instances en Luau pur),
  `getcustomasset` (aucun canal d'enregistrement d'asset),
  transport WebSocket natif (absent côté client).
- `getscriptclosure` échoue sur ce build : le module `Constants` est
  absent de `CoreGui.RobloxGui.Modules.Common` en 2.750 (constaté sur
  l'appareil) — l'accès échoue dans le test lui-même.
- UNC : **72/82 (88 %)** mesurés (script scriptblox complet).

## Arborescence

```
Qyvex/
├── QyvexAndroid/
│   ├── QyvexAndroid.NativeActivity/     # module natif C++ (CMake)
│   │   ├── CMakeLists.txt
│   │   ├── roblox/                       # offsets vendored + hooks + API
│   │   │   ├── dump/                     #   headers du dump (voir Offsets)
│   │   │   └── api/hooks.cpp             #   hooks, canal natif, UI+prelude embarqués
│   │   ├── qyvex/                        # environnement/scheduler/libraries (code historique)
│   │   ├── luau/                         # source Luau vendored
│   │   └── third-party/                  # cryptopp (précompilé), etc.
│   └── QyvexAndroid.Packaging/           # projet packaging VS (historique)
├── QyvexJava/
│   └── Qyvex/                            # app Java historique (com.qyvex)
├── crcsetter/                            # outil packaging APK (zip/CRC)
├── release/                              # install.bat, launch_rbx.sh, README.txt
│   └── (binaires Qyvex.apk / libQyvex.so : voir Releases GitHub)
└── Tovek-LICENSE.txt
```

## Licence

Voir `Tovek-LICENSE.txt` à la racine du dépôt.
