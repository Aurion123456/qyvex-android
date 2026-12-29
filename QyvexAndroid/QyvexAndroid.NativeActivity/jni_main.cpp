#include <jni.h>
#include <logcat.hpp>
#include <string>
#include "helpers/jni/jni.hpp"
#include "managers/files/files.hpp"

extern "C" void qyvex_native_enqueue_exec(const char* script);

extern "C" {
	JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*)
	{
		LOGV("[JNI_OnLoad] JavaVM is %p", vm);
		helpers::jni::initialize(vm);
		managers::files::create_sandbox_dirs();
		return JNI_VERSION_1_6;
	}

	JNIEXPORT void JNI_OnUnload(JavaVM* vm, void*)
	{
		LOGV("[JNI_OnUnload] Cleaned up");
	}

	JNIEXPORT void JNICALL Java_com_qyvex_JniUtils_nativeExecute(JNIEnv* env, jclass, jstring script)
	{
		if (!env || !script)
			return;
		const jsize utf_len = env->GetStringUTFLength(script);
		if (utf_len <= 0 || utf_len > 1024 * 1024)
		{
			LOGI("nativeExecute rejected len=%d", static_cast<int>(utf_len));
			return;
		}
		const char* chars = env->GetStringUTFChars(script, nullptr);
		if (!chars)
			return;
		std::string source(chars, static_cast<size_t>(utf_len));
		env->ReleaseStringUTFChars(script, chars);
		qyvex_native_enqueue_exec(source.c_str());
	}
}
