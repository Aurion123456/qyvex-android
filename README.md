# Qyvex

Qyvex is a Roblox Android executor shipped as a **patched Roblox APK** for
**unrooted Android devices** — real phones (`arm64-v8a`) and x86_64 emulators
(LDPlayer / Android 14). The patched Roblox `libroblox.so` loads `libQyvex.so`
at startup; a small Java/JNI bridge and an embedded WebView render the Aetheric
UI (Home, Hub, Executor, Logs, Settings) over the running game and execute
Luau natively inside Roblox's Luau VM.

> **Roblox version locked: `2.750.0.2046` (arm64-v8a + x86_64).**
> Every offset/RVA in the native module targets this exact build. Any other
> Roblox version will fail or crash. See *Offsets* below.

---

## Features

- **Unrooted**: no root, no `LD_PRELOAD`, no separate installer app. Install
  and launch the patched Roblox APK like a normal app.
- **Aetheric UI** in a transparent full-screen WebView: black glass theme,
  starfield, Home / Hub / Executor / Logs / Settings, modals, editor syntax
  highlighting, hub search, autosave, autoexec, tabs, run history, updates.
- **Hidden overlay** does not render the WebView (`View.GONE`) while collapsed;
  a native floating `QyvexLogoView` catches touches only inside the logo rect
  and reopens the UI.
- **Native executor**: scripts execute through
  `QyvexBridge.execute` -> `JniUtils.nativeExecute` ->
  `qyvex_native_enqueue_exec` -> Roblox Luau VM. `print`, `warn`, results and
  errors are logged to the Qyvex Logs tabs.
- **Remote loaders** work through the native HTTP fetch (`game:HttpGet`,
  `request`, `loadstring`).

---

## Install (end user)

Requirements: unrooted Android phone (`arm64-v8a`) or x86_64 emulator
(tested on LDPlayer 14, Android 14, unrooted).

```bat
:: real arm64 phone
adb install -r Roblox-Qyvex-2.750.0.2046-arm64.apk
:: x86_64 emulator
adb install -r Roblox-Qyvex-2.750.0.2046.apk
adb shell am start -n com.roblox.client/.startup.LauncherAliasMain
```

Wait for the game to load; the Qyvex floating logo appears in the corner.
Tap it to open the menu, or use the Executor page to run a script. From Logs,
choose the **Qyvex** or **Roblox** tab to see output.

---

## Build (developers)

### Requirements

- Windows 10/11, Visual Studio 2022/2026 with **Desktop development with C++**
  (CMake + Ninja), or standalone CMake >= 3.20 + Ninja.
- Android SDK with:
  - NDK **27.2.12479018**
  - platform **android-33**
  - build-tools **34.0.0**
- JDK 17 (`JAVA_HOME`, `javac`, `keytool`; tested with Microsoft OpenJDK
  17.0.21.1+2).
- Python 3 (only for building the patched APK).
- `adb` from platform-tools.

Path examples below use `C:\Android\sdk`, `C:\Android\jdk\jdk-17.0.21.1+2`,
and Visual Studio's bundled CMake:

```powershell
$cmake = "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
```

### 1. Build the native module

```powershell
& $cmake -S .\QyvexAndroid\QyvexAndroid.NativeActivity `
         -B C:\Android\build\qyvex-x86_64-log -G Ninja `
         -DCMAKE_MAKE_PROGRAM="C:/Program Files/Microsoft Visual Studio/18/Community/Common7/IDE/CommonExtensions/Microsoft/CMake/Ninja/ninja.exe" `
         -DCMAKE_TOOLCHAIN_FILE=C:/Android/sdk/ndk/27.2.12479018/build/cmake/android.toolchain.cmake `
         -DANDROID_ABI=x86_64 `
         -DANDROID_PLATFORM=android-21 `
         -DQYVEX_FORCE_LOGS=ON

& $cmake --build C:\Android\build\qyvex-x86_64-log --config Debug
# -> C:\Android\build\qyvex-x86_64-log\libQyvexAndroid.so
```

Notes:

- Sources are listed explicitly in `CMakeLists.txt`; add new `.cpp` files there.
- Crypto++ is prebuilt/vendored under `third-party/cryptopp/`; Luau is vendored
  under `luau/`.
- The executor prelude lives inside `roblox/api/hooks.cpp` (search for
  `R"QYVEX(`).

### 2. Build the patched Roblox APK

You need the official Roblox `2.750.0.2046` base APK (with x86_64 split APK)
and the NDK's `libc++_shared.so` for x86_64.

```powershell
python .\release\android\build_patched_roblox.py `
  --base "$env:TEMP\opencode\roblox_android_2.750.2046.apk" `
  --split "$env:TEMP\opencode\rbx_x86_64_unrooted\split_config.x86_64.apk" `
  --native "C:\Android\build\qyvex-x86_64-log\libQyvexAndroid.so" `
  --libcpp "$env:TEMP\opencode\qyvex_unrooted\libc++_shared.so" `
  --keystore ".\release\android\qyvex-release.keystore" `
  --build-tools "C:\Android\sdk\build-tools\34.0.0" `
  --output "$env:TEMP\opencode\qyvex_unrooted\Roblox-Qyvex-2.750.0.2046.apk" `
  --work "$env:TEMP\opencode\qyvex_build_work"
```

For an arm64-v8a phone, pass the arm64 split, arm64 native build, arm64
`libc++_shared.so` and `--abi arm64-v8a`:

```powershell
python .\release\android\build_patched_roblox.py `
  --base "$env:TEMP\opencode\roblox_android_2.750.2046.apk" `
  --split "$env:TEMP\opencode\roblox_android_2.750.2046.arm64.apk" `
  --native "C:\Android\build\qyvex-arm64-log\libQyvexAndroid.so" `
  --libcpp "C:\Android\sdk\ndk\27.2.12479018\toolchains\llvm\prebuilt\windows-x86_64\sysroot\usr\lib\aarch64-linux-android\libc++_shared.so" `
  --abi arm64-v8a `
  --keystore ".\release\android\qyvex-release.keystore" `
  --build-tools "C:\Android\sdk\build-tools\34.0.0" `
  --output "$env:TEMP\opencode\qyvex_unrooted\Roblox-Qyvex-2.750.0.2046-arm64.apk" `
  --work "$env:TEMP\opencode\qyvex_build_work_arm64"
```

`build_patched_roblox.py`:

1. merges the x86_64 split libraries into the base APK;
2. removes `android:requiredSplitTypes` from the binary manifest so the merged
   APK installs as one package;
3. replaces the unused `DT_NEEDED` entry `libOpenMAXAL.so` in `libroblox.so`
   with `libQyvex.so` in place (no virtual-address shift, offsets unchanged);
4. compiles the Java sources in `QyvexJava/Qyvex/app/src/main/java/com/qyvex/`
   to `classesN.dex`, packages `assets/index.html`, adds `libQyvex.so`
   (the built native module with matching `DT_SONAME`) and the tiny
   `libQyvexAndroid.so` JNI stub (`release/android/qyvex_stub.c`);
5. zipaligns and signs with `apksigner`.

The included `release/android/qyvex-release.keystore` uses alias `qyvex` and
password `qyvex123456`; generate your own keystore for a different signature.
`apksigner` requires `JAVA_HOME` to point to JDK 17; the script sets it for the
signing step.

### 3. Deploy

```powershell
adb install -r "$env:TEMP\opencode\qyvex_unrooted\Roblox-Qyvex-2.750.0.2046.apk"
adb shell am start -n com.roblox.client/.startup.LauncherAliasMain
adb logcat -s QyvexJava Qyvex-Native
```

Emulator overlay notes for testing on 3200x1440 LDPlayer: tap the hidden logo
around `(100,360)` to open the UI; Logs / Executor / Back coordinates are in
the sidebar and top bar.

---

## How it works

- **Loader**: `libroblox.so` gets `DT_NEEDED libQyvex.so`. The native module's
  constructor caches the JavaVM/application context; on the first
  `luau_load`/`luaU_Deserialize` it captures the executor thread, swaps the
  default Proto capabilities slot to executor caps, runs the prelude on a
  separate Lua thread, and starts the Java UI.
- **UI**: `com.qyvex.Main.Start(Context)` runs on the main looper, registers
  `ActivityLifecycleCallbacks`, skips `ActivitySplash`, and attaches one
  `OverlayContainer` (a custom full-screen layout) + transparent WebView via
  `addContentView`. Hidden state sets the WebView `GONE` and shows the native
  `QyvexLogoView`; the container forwards touches only inside the logo rect.
- **Bridge**: `QyvexBridge` is the `@JavascriptInterface`. `execute(script)`
  calls `JniUtils.nativeExecute`, which is implemented by the stub
  `libQyvexAndroid.so`; the stub resolves `qyvex_native_enqueue_exec` from
  `libQyvex.so` via `dlopen("libQyvex.so", RTLD_NOW)` and forwards the source.
  Native logs call `QyvexBridge.pushNativeLog(String, boolean)` and are
  buffered/replayed into the WebView Logs.
- **Execution**: the native prelude wraps `print`/`warn` with markers handled
  synchronously by `try_exec_marker`. The pump task (`task.spawn` every
  0.15 s) drains pending `QYVEXEXEC` scripts. C++ compiles source with the
  vendored Luau compiler and runs it on a fresh coroutine with executor caps.
- **Lua environment** (prelude in `hooks.cpp`): Luau implementations of
  `loadstring`, `getgenv`/`getrenv`, `request`/HTTP, virtual filesystem and
  clipboard, `crypt`/base64/LZ4, Drawing backed by GuiObjects, input via
  `VirtualInputManager`, filesystem-backed APIs, and synchronous native ops
  (`QYVEXNAT`) for closure/proto/debug inspection, `setfpscap`, and HTTP.

---

## Offsets

Offsets target **Roblox 2.750.0.2046**. x86_64 values come from the Sober 1.8.0
dump (https://offsets-orpin.vercel.app/, 1060 offsets) under
`QyvexAndroid/QyvexAndroid.NativeActivity/roblox/dump/`. ARM64 RVAs are
selected with `#if defined(__aarch64__)` in `roblox/api/hooks.cpp`,
`roblox/update.hpp`/`update.cpp` and `roblox/android_dump.hpp`; never mix the
two architectures' RVAs.

To update for a new Roblox version:

1. Re-dump the offsets for the new version and replace `roblox/dump/`.
2. Re-verify hardcoded RVAs in `roblox/api/hooks.cpp`: `luau_load`, bytecode
   validator, `luaU_Deserialize`, `luaD_pcall`, `luaD_call`, `lua_newthread`,
   `print` wrapper, capabilities provider, default caps slot,
   `FIntTaskSchedulerTargetFps`.
3. Re-verify `lua_State`/Closure/Proto/Table layouts listed at the top of
   `internal.h`.
4. Rebuild native + patched APK and test on the target emulator.

---

## Known limitations

- Locked to Roblox `2.750.0.2046` (arm64-v8a + x86_64).
- UNC environment check currently scores **76/82 (93%)** on the scriptblox UNC
  test; open items include `debug.getupvalue/getupvalues/setupvalue`,
  `cache.invalidate`, `getscriptclosure` (the `Constants` module is absent on
  this Roblox build), `getconnections`, `getcallbackvalue`,
  `getnamecallmethod`, `setreadonly`, and `getcustomasset` returning an
  `rbxasset://` URL.
- Native WebSocket transport is not implemented.
- Signature is self-signed; Roblox updates replace the app and must be
  repatched.

---

## Repository layout

```
Qyvex/
  QyvexAndroid/QyvexAndroid.NativeActivity/  # native C++ module (CMake)
    roblox/dump/                             # offsets/headers for 2.750.0.2046
    roblox/api/hooks.cpp                     # hooks, QYVEXEXEC/QYVEXNAT, Lua prelude
    helpers/jni/                             # JNI helpers, JavaVM/context, UI logs
    luau/, third-party/                      # vendored Luau + Crypto++
  QyvexJava/Qyvex/app/src/main/
    java/com/qyvex/                          # Main, QyvexBridge, QyvexLogoView, JniUtils
    assets/index.html                        # Aetheric UI
  release/android/
    build_patched_roblox.py                  # merges + patches + signs Roblox APK
    qyvex_stub.c                             # JNI stub forwarding nativeExecute
    qyvex-release.keystore                   # test signing key (alias qyvex)
  QyvexiOS/                                  # unrelated iOS work (not part of Android build)
  crcsetter/                                 # APK zip/CRC helper
  release/                                   # legacy root-only launcher files (historic)
  Tovek-LICENSE.txt
```

## License

See `Tovek-LICENSE.txt` at the repository root.
