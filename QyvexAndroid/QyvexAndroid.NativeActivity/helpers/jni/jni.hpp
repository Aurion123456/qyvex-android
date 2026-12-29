#pragma once

#include <string>
#include <jni.h>

namespace helpers::jni {
    extern JavaVM* vm;

    // Resolves the JavaVM through JNI_GetCreatedJavaVMs when the library is
    // loaded as a DT_NEEDED dependency (no JNI_OnLoad callback in that case)
    // and caches the Roblox Application context.
    auto initialize(JavaVM* provided_vm = nullptr) -> bool;

    JNIEnv* get_env( );

    auto get_storage_path( ) -> std::string;
    auto get_data_dir( ) -> std::string;

    auto set_clipboard_data(const std::string& data) -> void;
    auto get_clipboard_data( ) -> std::string;

    auto get_hwid( ) -> std::string;

    // Forwards one line of console output to the floating UI Logs page. Safe
    // from any thread; silently drops the line while no overlay is attached.
    auto ui_log(const std::string& message, bool roblox_tab = false) -> void;

    // Loads com.qyvex.Main through the cached Application's class loader and
    // invokes Main.Start(Context) so the Java layer can register its Activity
    // lifecycle callbacks and attach the floating WebView once Roblox resumes.
    auto start_ui( ) -> bool;
}
