#include "jni.hpp"
#include <oxorany/oxorany_include.h>

JavaVM* helpers::jni::vm = nullptr;
JNIEnv* helpers::jni::get_env( )
{
    JNIEnv* env;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK)
        vm->AttachCurrentThread(&env, NULL);
    
    return env;
}

jclass helpers::jni::JniUtils_clazz{ };

auto helpers::jni::set_clipboard_data(const std::string& data) -> void
{
    const auto env = get_env( );
    
    jmethodID func = env->GetStaticMethodID(JniUtils_clazz, PH_O("set_clipboard_data"), PH_O("(Ljava/lang/String;)V"));
    
    jstring jdata = env->NewStringUTF(data.c_str( ));
    
    env->CallStaticVoidMethod(JniUtils_clazz, func, jdata);
    
    env->DeleteLocalRef(jdata);
}

auto helpers::jni::get_clipboard_data( ) -> std::string
{
    const auto env = get_env( );
    
    jmethodID func = env->GetStaticMethodID(JniUtils_clazz, PH_O("get_clipboard_data"), PH_O("()Ljava/lang/String;"));
    
    jstring res = (jstring)env->CallStaticObjectMethod(JniUtils_clazz, func);
    
    jboolean blnIsCopy;
    std::string text = env->GetStringUTFChars(res, &blnIsCopy);
    
    return text;
}

auto helpers::jni::get_hwid( ) -> std::string
{
    const auto env = get_env( );
    
    jmethodID func = env->GetStaticMethodID(JniUtils_clazz, PH_O("get_hwid"), PH_O("()Ljava/lang/String;"));
    
    jstring res = (jstring)env->CallStaticObjectMethod(JniUtils_clazz, func);
    
    jboolean blnIsCopy;
    std::string text = env->GetStringUTFChars(res, &blnIsCopy);
    
    return text;
}