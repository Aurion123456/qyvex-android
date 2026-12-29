#include <jni.h>
#include <logcat.hpp>
#include "helpers/jni/jni.hpp"
#include <oxorany/oxorany_include.h>
#include "managers/files/files.hpp"

extern "C" {
	JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void*)
	{
		LOGV("[JNI_OnLoad] JavaVM is %p", vm);
		helpers::jni::vm = vm;
		
		const auto env = helpers::jni::get_env();
		jclass jniutils_clazz = env->FindClass(PH_O("com/qyvex/JniUtils"));
        helpers::jni::JniUtils_clazz = static_cast< jclass >( env->NewGlobalRef(jniutils_clazz) );

		LOGD("reference to jniutils is %p", helpers::jni::JniUtils_clazz);

        // ==================================== //
        RLOGD("%s", PH_O("so criminal to us."));
        
        RLOGD("%s", PH_O("so criminal to us."));
        
      //  utilities::memory::wait_for_lib(config::project_lib);
		managers::files::create_sandbox_dirs();
		
		RLOGD("%s", PH_O("so criminal to us."));
		
		return JNI_VERSION_1_6;
	}

	JNIEXPORT void JNI_OnUnload(JavaVM* vm, void*)
	{
		const auto env = helpers::jni::get_env( );
        
        env->DeleteGlobalRef(helpers::jni::JniUtils_clazz);
        
        LOGV("[JNI_OnUnload] Cleaned up");
	}
}