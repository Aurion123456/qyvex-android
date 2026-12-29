#include <jni.h>
#include <dlfcn.h>
#include <stddef.h>

typedef void (*qyvex_enqueue_fn)(const char*);

static qyvex_enqueue_fn resolve_enqueue(void)
{
    static qyvex_enqueue_fn fn = NULL;
    if (fn != NULL)
        return fn;
    void* handle = dlopen("libQyvex.so", RTLD_NOW | RTLD_NOLOAD);
    if (handle == NULL)
        handle = dlopen("libQyvex.so", RTLD_NOW);
    if (handle != NULL)
        fn = (qyvex_enqueue_fn)dlsym(handle, "qyvex_native_enqueue_exec");
    return fn;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved)
{
    (void)vm;
    (void)reserved;
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL Java_com_qyvex_JniUtils_nativeExecute(JNIEnv* env, jclass cls, jstring script)
{
    (void)cls;
    if (env == NULL || script == NULL)
        return;
    qyvex_enqueue_fn fn = resolve_enqueue();
    if (fn == NULL)
        return;
    const char* chars = (*env)->GetStringUTFChars(env, script, NULL);
    if (chars == NULL)
        return;
    fn(chars);
    (*env)->ReleaseStringUTFChars(env, script, chars);
}
