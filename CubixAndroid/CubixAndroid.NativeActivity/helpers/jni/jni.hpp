#pragma once

#include <string>
#include <jni.h>

namespace helpers::jni {
    extern JavaVM* vm;
    JNIEnv* get_env( );
    
    extern jclass JniUtils_clazz;
    
    auto set_clipboard_data(const std::string& data) -> void;
    auto get_clipboard_data( ) -> std::string;
    
    auto get_hwid( ) -> std::string;
}