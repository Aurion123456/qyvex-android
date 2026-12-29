# Qyvex

Native Lua execution module for **Roblox Android x86_64** (LDPlayer), injected
at launch via `LD_PRELOAD`. It displays an in-game liquid-glass menu
(script editor, console, hub, settings) and executes arbitrary Luau scripts —
including remote loaders such as
`loadstring(game:HttpGet("https://…"))()` — inside Roblox's Luau VM.

Measured UNC score on the emulator: **72/82 (88%)** on the scriptblox UNC
test script. Functions are implemented for real in the native module
(see *How it works*), with no fabricated values to pass tests.

> **Roblox version locked: `2.750.0.2046` (x86_64).**
> Every offset/RVA in the code is for this exact build. Any other Roblox
> version = crash or no injection. See the *Offsets* section for the
> update procedure.

---

## Requirements (end user)

| Requirement | Detail |
|---|---|
| Emulator | **LDPlayer 14** (Android 14, x86_64 instance) |
| Root | Enabled in LDPlayer settings (*Other → Root*), instance restarted |
| Roblox | **2.750.0.2046 x86_64** exactly (disable Play Store auto-updates) |
| SELinux | Permissive (LDPlayer root mode normally ensures this) |

### Install via the APK (recommended)

1. Start your LDPlayer emulator and sign in to Roblox once normally
   (verify you are on 2.750.0.2046 in the Play Store).
2. Install `Qyvex.apk` on the emulator (drag-and-drop into LDPlayer, or
   `adb install Qyvex.apk`).
3. Open the **Qyvex** app from the home screen and tap
   **"Launch Qyvex on Roblox"** (grant root if prompted).
4. Wait ~30 seconds in Roblox: the Qyvex menu appears in game
   (top bar + console panel).

### Install via ADB (alternative)

```bat
adb push libQyvex.so /data/local/tmp/libQyvex.so
adb push launch_rbx.sh /data/local/tmp/launch_rbx.sh
adb shell "su -c 'chmod 755 /data/local/tmp/launch_rbx.sh; sh /data/local/tmp/launch_rbx.sh'"
```

> **Always launch Roblox through the APK/script.** The `LD_PRELOAD` wrap
> property is consumed at every launch: launching Roblox from its normal
> icon does **not** inject Qyvex.
>
> A crash on the very first launch is normal (known race while installing
> the hooks at engine startup). Relaunch 2–3 times, it eventually passes.

### Usage

- `</>` tab (top center): editor. Paste/type your script → **Execute**.
- Console tab (`>_`): output logs of executed scripts + game prints.
- Cloud tab: demo scripts (including the remote UNC loader).
- Gear tab: settings (FPS counter, timestamps, finish toast).
- Round `×` button next to the logo: hides the UI (Qyvex chip to reopen).

---

## Build (developers)

### Required tools

- **Windows** + **Visual Studio 2022/2026** (bundled CMake + Ninja) —
  or standalone CMake ≥ 3.20 + Ninja.
- **Android SDK** with:
  - NDK **27.2.12479018** (`sdkmanager "ndk;27.2.12479018"`)
  - platform API 33 (`sdkmanager "platforms;android-33"`)
  - build-tools 34.0.0 (`sdkmanager "build-tools;34.0.0"`)
- **JDK 17** (for the launcher APK: `javac`, `d8`, `keytool`).
  Build used here: Microsoft OpenJDK 17.
- PowerShell for the commands below.

### Windows 10 / 11 setup (from scratch)

Works on **Windows 10 22H2** and **Windows 11** (64-bit). Keep ~15 GB of
free disk space (Android SDK + NDK + JDK + build outputs; the module
itself compiles to a ~60 MB `.so`).

Install, in order:

1. **Visual Studio 2022 or 2026** with the workload
   **"Desktop development with C++"**
   (https://visualstudio.microsoft.com/downloads/).
   This provides the CMake + Ninja used in the commands below
   (standalone CMake >= 3.20 and Ninja also work).
2. **Android command-line tools** from
   https://developer.android.com/studio - unzip them so that
   `sdkmanager.bat` lives in
   `%USERPROFILE%\Android\sdk\cmdline-tools\latest\bin\`, then add
   that `bin` folder to your PATH for the session:

   ```powershell
   $env:PATH = "$env:USERPROFILE\Android\sdk\cmdline-tools\latest\bin;$env:PATH"
   sdkmanager "ndk;27.2.12479018" "platforms;android-33" "build-tools;34.0.0"
   sdkmanager --licenses   # accept all licenses
   ```

   (Alternative: install Android Studio and use its SDK Manager GUI.)
3. **JDK 17** - Microsoft Build of OpenJDK 17:
   https://aka.ms/download-jdk/microsoft-jdk-17-windows-x64.zip -
   unzip anywhere (e.g. `C:\jdk17\<folder>`) and point `JAVA_HOME`
   to it in every build shell:

   ```powershell
   $env:JAVA_HOME = "C:\jdk17\jdk-17.0.21.1+2"   # folder containing bin\javac.exe
   javac -version
   ```

4. **Git for Windows** (to clone this repo):
   https://git-scm.com/download/win

Verify everything before building:

```powershell
cmake --version
javac -version
sdkmanager --version
```

Notes:

- Keep the checkout path reasonably short (e.g. `C:\dev\Qyvex`):
  some NDK/CMake generated paths get long, and very long paths can
  break the build on Windows.
- The commands in the next sections use the Visual Studio 2026
  bundled CMake/Ninja paths as examples
  (`C:\Program Files\Microsoft Visual Studio\18\Community\...`).
  With standalone tools, replace them with your `cmake`/`ninja`
  locations (just `cmake` / `ninja` if they are on your PATH).
- `install.bat` / PowerShell scripts in this repo need no execution
  policy change (`.bat` files run as-is; the `.ps1`-style snippets
  above are copy-paste commands, not script files).

### Build the native module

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
# -> libQyvexAndroid.so  (target = project("QyvexAndroid") in CMakeLists.txt)
```

Notes:

- Sources are listed **explicitly** in `CMakeLists.txt`
  (`add_library(${CMAKE_PROJECT_NAME} SHARED …)`): add every new `.cpp`
  to that list.
- Crypto++ is **prebuilt and vendored** in
  `QyvexAndroid.NativeActivity/third-party/cryptopp/`
  (`CRYPTOPP_DISABLE_ASM=1` is defined by the CMakeLists).
- Luau (compiler + VM parts) is vendored in-tree under
  `QyvexAndroid.NativeActivity/luau/`.
- The embedded Lua chunk (prelude + UI) is a **raw string inside
  `roblox/api/hooks.cpp`** (search for `R"QYVEX(`): edit the UI and the
  Lua executor environment there directly. The synchronous native
  function channel (`QYVEXNAT`) lives in the same file
  (`try_exec_marker`).

### Build the launcher APK (`com.qyvex`)

The APK (`release/Qyvex.apk`) embeds `libQyvexAndroid.so`; its activity
copies the library via `su`, sets the wrap property and starts Roblox.
Build sketch:

```powershell
$env:JAVA_HOME = "<jdk17-path>"
$bt = "<sdk>/build-tools/34.0.0"; $aj = "<sdk>/platforms/android-33/android.jar"

javac -source 17 -target 17 -classpath $aj -d classes src/com/qyvex/MainActivity.java
jar cf classes.jar -C classes .
d8.bat --release --lib $aj --output dex classes.jar
aapt.exe package -f -M AndroidManifest.xml -I $aj -F unsigned.apk
# add classes.dex + lib/x86_64/libQyvexAndroid.so + lib/x86_64/libc++_shared.so
#   (.so files ZIP_STORED), then:
zipalign.exe -f 4 packed.apk aligned.apk
keytool -genkeypair -keystore debug.keystore -alias qyvex -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Qyvex,O=Qyvex,C=FR"
apksigner.bat sign --ks debug.keystore --ks-pass pass:android --out Qyvex.apk aligned.apk
```

`libc++_shared.so` (x86_64) lives in the NDK:
`<ndk>/toolchains/llvm/prebuilt/windows-x86_64/sysroot/usr/lib/x86_64-linux-android/`.

### Deploy to the emulator

```powershell
adb push libQyvexAndroid.so /data/local/tmp/libQyvex.so
adb push launch_rbx.sh /data/local/tmp/launch_rbx.sh
adb shell "su -c 'chmod 755 /data/local/tmp/launch_rbx.sh; sh /data/local/tmp/launch_rbx.sh'"
```

`launch_rbx.sh`:

```sh
#!/system/bin/sh
setprop wrap.com.roblox.client 'LD_PRELOAD=/data/local/tmp/libQyvex.so LD_LIBRARY_PATH=/data/local/tmp'
am force-stop com.roblox.client
sleep 1
am start -n com.roblox.client/.startup.LauncherAliasMain
```

---

## Offsets

**Offsets source: [offsets-orpin.vercel.app](https://offsets-orpin.vercel.app/)**
(Recart dump — *Roblox Sober offsets*, Sober 1.8.0, commit
`2525776066e5d34381c2cae2ef6108d98ffdaa69757ed09d372204b`,
**Roblox 2.750.0.2046**, build `13370089d386084807905b264a71676e09fdd532`,
1060 offsets). Original credits are in the header of
`roblox/dump/internal.h`.

Dumped headers are vendored in
`QyvexAndroid/QyvexAndroid.NativeActivity/roblox/dump/`
(`internal.h`, `offsets.h`, `fflags.h`, `encryption.h`, `types.h`).

> ⚠️ **Never paste arm64 RVAs into this x86_64 build.**
> The legacy `android_dump::*` (arm64) fallbacks in `roblox/update.hpp`
> must stay disabled/zero for x86_64: the corresponding paths fail
> closed and must never be re-enabled as-is on the x86_64 ABI.

### Updating for a new Roblox version

1. Re-dump the offsets on https://offsets-orpin.vercel.app/ for the new
   version and replace the headers in `roblox/dump/`.
2. Re-verify every hardcoded RVA in `roblox/api/hooks.cpp`:
   `luau_load`, bytecode validator, `luaU_Deserialize`, `luaD_pcall`,
   `luaD_call`, `lua_newthread`, `print` wrapper, capabilities provider,
   default caps slot, `FIntTaskSchedulerTargetFps`.
3. Re-verify the layouts used (`internal.h`): `TValue` (0x10 stride,
   tag at +0xC), Closure (proto +0x18, cfunction +0x28), Proto
   (source +0x08, constants +0x60 / `sizek` +0xA8, children +0x90 /
   `sizep` +0x9C), Table (array +0x18, `sizearray` +0x08, node +0x10),
   `lua_State` (userdata +0x60, gt +0x68, ci +0x30, top +0x38,
   stack +0x40).
4. Rebuild and test on the emulator (boot log + Execute + console).

---

## How it works

- **Attach**: `LD_PRELOAD` via `wrap.com.roblox.client`. On the first
  `luau_load`/`luaU_Deserialize`, the module captures the thread, swaps
  the default Proto capabilities slot to executor caps permanently, and
  runs the embedded chunk (executor prelude + UI) on a separate thread
  (`lua_newthread`) through `luaD_pcall`/`luaD_call`.
- **Script execution**: the Execute button prints a `QYVEXEXEC` marker
  intercepted by the `print` hook; C++ compiles the source (local Luau
  compiler, encoder `opcode *= 227`) and runs it on a fresh coroutine
  with executor caps and identity raised to 8 (extraspace `+0x78`).
  Markers emitted during a run are queued (deduplicated, bounded drain)
  instead of being dropped.
- **Synchronous native functions** (`QYVEXNAT`): Lua sends real GC object
  pointers as extra `print` arguments; C++ answers by writing results
  into a preallocated results table. Real implementations:
  `hookfunction` (proto swap between closures),
  `debug.getconstant/getconstants/setconstant` (Proto constants,
  function imports mapped to `nil`), `debug.getinfo`
  (source/name/line from the Proto), `debug.getproto/getprotos`
  (closure created for the child proto), `debug.getstack/setstack`
  (CallInfo walk), `iscclosure`/`isexecutorclosure`/`checkcaller`
  (Proto validity + source), synchronous `loadstring`
  (compile + `luau_load` on the calling thread), `request` (native
  curl fork/exec), `setfpscap` (FFlag `FIntTaskSchedulerTargetFps`),
  and print forwarding into the in-game console.
- **Lua environment** (embedded prelude): virtual filesystem with disk
  mirror at `/data/local/tmp/qyvexfs/`, clipboard, `crypt`
  (base64, MD5/SHA-1/SHA-256/SHA-384/SHA-512/SHA-3 in pure Lua),
  LZ4 block format, Drawing backed by real GuiObjects, input via
  `VirtualInputManager`, `game:HttpGet` proxied to the native curl
  fetch (remote loaders work).

## Known limitations (honest, no spoofing)

- Locked to **Roblox 2.750.0.2046** (offsets).
- Intermittent launch crash (hook-installation race at engine startup):
  relaunch 2–3 times.
- Not implemented (explicit error / absent, no fake results):
  `debug.getupvalue/getupvalues/setupvalue` (GCRef upvalue-cell
  resolution in progress), `getconnections` (signal introspection),
  `getcallbackvalue` (`OnInvoke` unreadable from Luau),
  `getnamecallmethod` (`__namecall` on the frozen Instance metatable),
  `setreadonly` (freeze bit identified in the Table header, native op
  still to wire), `cache.invalidate` (Instance identity in pure Luau),
  `getcustomasset` (no asset-registration channel),
  native WebSocket transport (unavailable on the client).
- `getscriptclosure` fails on this build: the `Constants` module is
  absent from `CoreGui.RobloxGui.Modules.Common` in 2.750 (verified on
  device) — the test's own access fails before our code runs.
- UNC: **72/82 (88%)** measured (full scriptblox script).

## Repository layout

```
Qyvex/
├── QyvexAndroid/
│   ├── QyvexAndroid.NativeActivity/     # native C++ module (CMake)
│   │   ├── CMakeLists.txt
│   │   ├── roblox/                       # vendored offsets + hooks + API
│   │   │   ├── dump/                     #   dump headers (see Offsets)
│   │   │   └── api/hooks.cpp             #   hooks, native channel, embedded UI+prelude
│   │   ├── qyvex/                        # environment/scheduler/libraries (historic code)
│   │   ├── luau/                         # vendored Luau source
│   │   └── third-party/                  # prebuilt Crypto++ etc.
│   └── QyvexAndroid.Packaging/           # VS packaging project (historic)
├── QyvexJava/
│   └── Qyvex/                            # historic Java app (com.qyvex)
├── crcsetter/                            # APK packaging tool (zip/CRC)
├── release/                              # install.bat, launch_rbx.sh, README.txt
│   └── (Qyvex.apk / libQyvex.so binaries: see GitHub Releases)
└── Tovek-LICENSE.txt
```

## License

See `Tovek-LICENSE.txt` at the repository root.
