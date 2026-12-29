#include "jni.hpp"

#include <logcat.hpp>

#include <dlfcn.h>
#include <unistd.h>
#include <cstring>
#include <mutex>

JavaVM* helpers::jni::vm = nullptr;

namespace {
    jobject g_app_context = nullptr;
    std::mutex g_ui_mutex;
    jclass g_bridge_class = nullptr;
    jmethodID g_push_log_method = nullptr;

    using get_created_vms_t = jint (*)(JavaVM**, jsize, jsize*);

    get_created_vms_t resolve_get_created_vms()
    {
        static get_created_vms_t fn = []() -> get_created_vms_t {
            void* sym = dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
            if (!sym)
            {
                void* art = dlopen("libart.so", RTLD_NOW | RTLD_NOLOAD);
                if (art)
                    sym = dlsym(art, "JNI_GetCreatedJavaVMs");
            }
            if (!sym)
            {
                void* helper = dlopen("libnativehelper.so", RTLD_NOW | RTLD_NOLOAD);
                if (helper)
                    sym = dlsym(helper, "JNI_GetCreatedJavaVMs");
            }
            return reinterpret_cast<get_created_vms_t>(sym);
        }();
        return fn;
    }

    bool ensure_vm(JavaVM* provided)
    {
        if (provided)
            helpers::jni::vm = provided;
        if (helpers::jni::vm)
            return true;

        const auto fn = resolve_get_created_vms();
        if (!fn)
        {
            LOGE("JNI_GetCreatedJavaVMs not found");
            return false;
        }

        JavaVM* found = nullptr;
        jsize count = 0;
        if (fn(&found, 1, &count) != JNI_OK || count < 1 || !found)
            return false;
        helpers::jni::vm = found;
        return true;
    }

    void clear_exception(JNIEnv* env)
    {
        if (env->ExceptionCheck())
            env->ExceptionClear();
    }

    bool ensure_app_context()
    {
        if (g_app_context)
            return true;

        JNIEnv* env = helpers::jni::get_env();
        if (!env)
            return false;

        jclass at = env->FindClass("android/app/ActivityThread");
        if (!at)
        {
            clear_exception(env);
            LOGE("ActivityThread class not found");
            return false;
        }

        jobject app = nullptr;
        jmethodID current_app = env->GetStaticMethodID(at, "currentApplication", "()Landroid/app/Application;");
        if (current_app)
        {
            app = env->CallStaticObjectMethod(at, current_app);
            if (env->ExceptionCheck())
            {
                env->ExceptionClear();
                app = nullptr;
            }
        }
        else
        {
            clear_exception(env);
        }

        if (!app)
        {
            jmethodID current_thread = env->GetStaticMethodID(at, "currentActivityThread", "()Landroid/app/ActivityThread;");
            if (current_thread)
            {
                jobject thread = env->CallStaticObjectMethod(at, current_thread);
                if (env->ExceptionCheck())
                {
                    env->ExceptionClear();
                    thread = nullptr;
                }
                if (thread)
                {
                    jmethodID get_app = env->GetMethodID(at, "getApplication", "()Landroid/app/Application;");
                    if (get_app)
                    {
                        app = env->CallObjectMethod(thread, get_app);
                        if (env->ExceptionCheck())
                        {
                            env->ExceptionClear();
                            app = nullptr;
                        }
                    }
                    else
                    {
                        clear_exception(env);
                    }
                    env->DeleteLocalRef(thread);
                }
            }
            else
            {
                clear_exception(env);
            }
        }

        env->DeleteLocalRef(at);
        if (!app)
            return false;

        g_app_context = env->NewGlobalRef(app);
        env->DeleteLocalRef(app);
        LOGI("java context bound: %p", g_app_context);
        return g_app_context != nullptr;
    }

    std::string to_string(JNIEnv* env, jstring value)
    {
        if (!value)
            return {};
        const char* chars = env->GetStringUTFChars(value, nullptr);
        if (!chars)
            return {};
        std::string out(chars);
        env->ReleaseStringUTFChars(value, chars);
        return out;
    }

    std::string file_absolute_path(JNIEnv* env, jobject file)
    {
        if (!file)
            return {};
        jclass file_cls = env->FindClass("java/io/File");
        if (!file_cls)
        {
            clear_exception(env);
            return {};
        }
        jmethodID get_abs = env->GetMethodID(file_cls, "getAbsolutePath", "()Ljava/lang/String;");
        jstring path = nullptr;
        if (get_abs)
            path = static_cast<jstring>(env->CallObjectMethod(file, get_abs));
        if (env->ExceptionCheck())
        {
            env->ExceptionClear();
            path = nullptr;
        }
        std::string out = to_string(env, path);
        if (path) env->DeleteLocalRef(path);
        env->DeleteLocalRef(file_cls);
        return out;
    }

    jobject get_context_method(JNIEnv* env, const char* name, const char* signature, jobject arg = nullptr)
    {
        if (!g_app_context)
            return nullptr;
        jclass ctx_cls = env->GetObjectClass(g_app_context);
        if (!ctx_cls)
        {
            clear_exception(env);
            return nullptr;
        }
        jmethodID method = env->GetMethodID(ctx_cls, name, signature);
        jobject result = nullptr;
        if (method)
            result = env->CallObjectMethod(g_app_context, method, arg);
        if (env->ExceptionCheck())
        {
            env->ExceptionClear();
            result = nullptr;
        }
        env->DeleteLocalRef(ctx_cls);
        return result;
    }

    jobject get_clipboard_manager(JNIEnv* env)
    {
        jstring service = env->NewStringUTF("clipboard");
        jobject manager = nullptr;
        if (service)
        {
            manager = get_context_method(env, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;", service);
            env->DeleteLocalRef(service);
        }
        return manager;
    }

    // FindClass only searches the boot class loader on threads attached by
    // native code, so app classes (com.qyvex.*) must go through the cached
    // Application's class loader.
    jclass load_app_class(JNIEnv* env, const char* class_name)
    {
        if (!g_app_context || !class_name)
            return nullptr;
        jclass app_cls = env->GetObjectClass(g_app_context);
        if (!app_cls)
        {
            clear_exception(env);
            return nullptr;
        }
        jmethodID get_loader = env->GetMethodID(app_cls, "getClassLoader", "()Ljava/lang/ClassLoader;");
        jobject loader = get_loader ? env->CallObjectMethod(g_app_context, get_loader) : nullptr;
        if (env->ExceptionCheck())
        {
            clear_exception(env);
            loader = nullptr;
        }
        env->DeleteLocalRef(app_cls);
        if (!loader)
            return nullptr;

        jclass loader_cls = env->FindClass("java/lang/ClassLoader");
        jmethodID load_class = (loader_cls && env->ExceptionCheck() == JNI_FALSE)
            ? env->GetMethodID(loader_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
            : nullptr;
        if (env->ExceptionCheck())
        {
            clear_exception(env);
            load_class = nullptr;
        }
        jstring jname = env->NewStringUTF(class_name);
        jclass out = nullptr;
        if (loader_cls && load_class && jname)
            out = static_cast<jclass>(env->CallObjectMethod(loader, load_class, jname));
        if (env->ExceptionCheck())
        {
            clear_exception(env);
            out = nullptr;
        }
        if (jname) env->DeleteLocalRef(jname);
        if (loader_cls) env->DeleteLocalRef(loader_cls);
        env->DeleteLocalRef(loader);
        return out;
    }
}

JNIEnv* helpers::jni::get_env( )
{
    if (!ensure_vm(nullptr))
        return nullptr;

    JNIEnv* env = nullptr;
    const jint status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
    if (status == JNI_OK)
        return env;

    if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK)
        return nullptr;
    return env;
}

auto helpers::jni::initialize(JavaVM* provided_vm) -> bool
{
    if (!ensure_vm(provided_vm))
        return false;
    return ensure_app_context();
}

auto helpers::jni::get_storage_path( ) -> std::string
{
    JNIEnv* env = get_env();
    if (!env || !g_app_context)
        return {};

    jobject ext = get_context_method(env, "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;");
    if (ext)
    {
        std::string path = file_absolute_path(env, ext);
        env->DeleteLocalRef(ext);
        if (!path.empty())
            return path;
    }

    jobject files = get_context_method(env, "getFilesDir", "()Ljava/io/File;");
    if (files)
    {
        std::string path = file_absolute_path(env, files);
        env->DeleteLocalRef(files);
        if (!path.empty())
            return path;
    }

    return {};
}

auto helpers::jni::get_data_dir( ) -> std::string
{
    JNIEnv* env = get_env();
    if (!env || !g_app_context)
        return {};

    jobject info = get_context_method(env, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
    if (!info)
        return {};

    jclass info_cls = env->GetObjectClass(info);
    jfieldID data_dir_field = info_cls ? env->GetFieldID(info_cls, "dataDir", "Ljava/lang/String;") : nullptr;
    jstring data_dir = nullptr;
    if (data_dir_field)
        data_dir = static_cast<jstring>(env->GetObjectField(info, data_dir_field));
    if (env->ExceptionCheck())
    {
        env->ExceptionClear();
        data_dir = nullptr;
    }
    std::string out = to_string(env, data_dir);
    if (data_dir) env->DeleteLocalRef(data_dir);
    if (info_cls) env->DeleteLocalRef(info_cls);
    env->DeleteLocalRef(info);
    return out;
}

auto helpers::jni::set_clipboard_data(const std::string& data) -> void
{
    JNIEnv* env = get_env();
    if (!env || !g_app_context)
        return;

    jobject manager = get_clipboard_manager(env);
    if (!manager)
        return;

    jclass clip_data_cls = env->FindClass("android/content/ClipData");
    if (!clip_data_cls)
    {
        clear_exception(env);
        env->DeleteLocalRef(manager);
        return;
    }

    jmethodID new_plain = env->GetStaticMethodID(clip_data_cls, "newPlainText", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;");
    jstring label = env->NewStringUTF("Qyvex");
    jstring text = env->NewStringUTF(data.c_str());
    jobject clip = nullptr;
    if (new_plain && label && text)
        clip = env->CallStaticObjectMethod(clip_data_cls, new_plain, label, text);
    if (env->ExceptionCheck())
    {
        env->ExceptionClear();
        clip = nullptr;
    }

    if (clip)
    {
        jclass manager_cls = env->FindClass("android/content/ClipboardManager");
        jmethodID set_clip = manager_cls ? env->GetMethodID(manager_cls, "setPrimaryClip", "(Landroid/content/ClipData;)V") : nullptr;
        if (set_clip)
            env->CallVoidMethod(manager, set_clip, clip);
        if (env->ExceptionCheck())
            env->ExceptionClear();
        if (manager_cls) env->DeleteLocalRef(manager_cls);
        env->DeleteLocalRef(clip);
    }

    if (text) env->DeleteLocalRef(text);
    if (label) env->DeleteLocalRef(label);
    env->DeleteLocalRef(clip_data_cls);
    env->DeleteLocalRef(manager);
}

auto helpers::jni::get_clipboard_data( ) -> std::string
{
    JNIEnv* env = get_env();
    if (!env || !g_app_context)
        return {};

    jobject manager = get_clipboard_manager(env);
    if (!manager)
        return {};

    jclass manager_cls = env->FindClass("android/content/ClipboardManager");
    jmethodID get_clip = manager_cls ? env->GetMethodID(manager_cls, "getPrimaryClip", "()Landroid/content/ClipData;") : nullptr;
    jobject clip = get_clip ? env->CallObjectMethod(manager, get_clip) : nullptr;
    if (env->ExceptionCheck())
    {
        env->ExceptionClear();
        clip = nullptr;
    }

    std::string out;
    if (clip)
    {
        jclass clip_cls = env->FindClass("android/content/ClipData");
        jmethodID get_count = clip_cls ? env->GetMethodID(clip_cls, "getItemCount", "()I") : nullptr;
        const jint count = get_count ? env->CallIntMethod(clip, get_count) : 0;
        if (env->ExceptionCheck())
        {
            env->ExceptionClear();
        }
        if (count > 0)
        {
            jmethodID get_item = env->GetMethodID(clip_cls, "getItemAt", "(I)Landroid/content/ClipData$Item;");
            jobject item = get_item ? env->CallObjectMethod(clip, get_item, 0) : nullptr;
            if (env->ExceptionCheck())
            {
                env->ExceptionClear();
                item = nullptr;
            }
            if (item)
            {
                jclass item_cls = env->FindClass("android/content/ClipData$Item");
                jmethodID get_text = item_cls ? env->GetMethodID(item_cls, "getText", "()Ljava/lang/CharSequence;") : nullptr;
                jobject text = get_text ? env->CallObjectMethod(item, get_text) : nullptr;
                if (env->ExceptionCheck())
                {
                    env->ExceptionClear();
                    text = nullptr;
                }
                if (text)
                {
                    jclass char_seq_cls = env->FindClass("java/lang/CharSequence");
                    jmethodID to_str = char_seq_cls ? env->GetMethodID(char_seq_cls, "toString", "()Ljava/lang/String;") : nullptr;
                    jstring str = to_str ? static_cast<jstring>(env->CallObjectMethod(text, to_str)) : nullptr;
                    if (env->ExceptionCheck())
                    {
                        env->ExceptionClear();
                        str = nullptr;
                    }
                    out = to_string(env, str);
                    if (str) env->DeleteLocalRef(str);
                    if (char_seq_cls) env->DeleteLocalRef(char_seq_cls);
                    env->DeleteLocalRef(text);
                }
                if (item_cls) env->DeleteLocalRef(item_cls);
                env->DeleteLocalRef(item);
            }
        }
        if (clip_cls) env->DeleteLocalRef(clip_cls);
        env->DeleteLocalRef(clip);
    }

    if (manager_cls) env->DeleteLocalRef(manager_cls);
    env->DeleteLocalRef(manager);
    return out;
}

auto helpers::jni::get_hwid( ) -> std::string
{
    JNIEnv* env = get_env();
    if (!env || !g_app_context)
        return {};

    jobject resolver = get_context_method(env, "getContentResolver", "()Landroid/content/ContentResolver;");
    if (!resolver)
        return {};

    jclass secure_cls = env->FindClass("android/provider/Settings$Secure");
    jmethodID get_string = secure_cls ? env->GetStaticMethodID(secure_cls, "getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;") : nullptr;
    jstring key = env->NewStringUTF("android_id");
    jstring value = nullptr;
    if (get_string && key)
        value = static_cast<jstring>(env->CallStaticObjectMethod(secure_cls, get_string, resolver, key));
    if (env->ExceptionCheck())
    {
        env->ExceptionClear();
        value = nullptr;
    }
    std::string out = to_string(env, value);
    if (value) env->DeleteLocalRef(value);
    if (key) env->DeleteLocalRef(key);
    if (secure_cls) env->DeleteLocalRef(secure_cls);
    env->DeleteLocalRef(resolver);
    return out;
}

auto helpers::jni::ui_log(const std::string& message, bool roblox_tab) -> void
{
    if (message.empty())
        return;
    JNIEnv* env = get_env();
    if (!env)
        return;

    jclass bridge_cls = nullptr;
    jmethodID push = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_ui_mutex);
        if (!g_push_log_method)
        {
            jclass local = load_app_class(env, "com.qyvex.QyvexBridge");
            if (!local)
                return;
            jmethodID method = env->GetStaticMethodID(local, "pushNativeLog", "(Ljava/lang/String;Z)V");
            if (!method)
            {
                clear_exception(env);
                env->DeleteLocalRef(local);
                return;
            }
            jclass global = static_cast<jclass>(env->NewGlobalRef(local));
            env->DeleteLocalRef(local);
            if (!global)
                return;
            g_bridge_class = global;
            g_push_log_method = method;
        }
        bridge_cls = g_bridge_class;
        push = g_push_log_method;
    }
    if (!bridge_cls || !push)
        return;

    constexpr size_t kMaxLogBytes = 4000;
    std::string text = message;
    if (text.size() > kMaxLogBytes)
    {
        text.resize(kMaxLogBytes);
        // Never cut through a UTF-8 code point: NewStringUTF expects valid bytes.
        while (!text.empty() && (static_cast<unsigned char>(text.back()) & 0xC0) == 0x80)
            text.pop_back();
        if (!text.empty() && (static_cast<unsigned char>(text.back()) & 0x80) != 0)
            text.pop_back();
        text += "...";
    }
    for (char& c : text)
    {
        if (c == '\0')
            c = ' ';
    }
    jstring jmsg = env->NewStringUTF(text.c_str());
    if (!jmsg)
    {
        clear_exception(env);
        return;
    }
    env->CallStaticVoidMethod(bridge_cls, push, jmsg, roblox_tab ? JNI_TRUE : JNI_FALSE);
    if (env->ExceptionCheck())
        clear_exception(env);
    env->DeleteLocalRef(jmsg);
}

auto helpers::jni::start_ui( ) -> bool
{
    JNIEnv* env = get_env();
    if (!env || !g_app_context)
        return false;

    jclass main_cls = load_app_class(env, "com.qyvex.Main");
    if (!main_cls)
    {
        LOGW("com.qyvex.Main not found in app class loader");
        return false;
    }

    jmethodID start = env->GetStaticMethodID(main_cls, "Start", "(Landroid/content/Context;)V");
    bool ok = false;
    if (start)
    {
        env->CallStaticVoidMethod(main_cls, start, g_app_context);
        if (env->ExceptionCheck())
        {
            clear_exception(env);
            LOGE("Main.Start threw");
        }
        else
        {
            ok = true;
            LOGI("Main.Start invoked");
        }
    }
    else
    {
        clear_exception(env);
    }
    env->DeleteLocalRef(main_cls);
    return ok;
}
