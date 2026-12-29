#pragma once

#include <android/log.h>

// LogCat
#if !defined(NDEBUG) || defined(QYVEX_FORCE_LOGS)
#define TAG "Qyvex-Native"

#define LOGV(...)  __android_log_print(ANDROID_LOG_VERBOSE,    TAG, __VA_ARGS__)
#define LOGD(...) ((void)__android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__))
#define LOGI(...) ((void)__android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__))
#define LOGE(...) ((void)__android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__))
#define LOGW(...) ((void)__android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__))

#define LOG_FUNC_CALL( ) LOGD("%s-%s", __FILE__, __FUNCTION__)
#else
#define TAG( ) ((void)0)

#define LOGV(...) ((void)0)
#define LOGD(...) ((void)0)
#define LOGI(...) ((void)0)
#define LOGE(...) ((void)0)
#define LOGW(...) ((void)0)

#define LOG_FUNC_CALL( ) ((void)0)
#endif

// Non Debug LogCat, used in protections
#define RTAG "Roblox"

#define RLOGV(...)  __android_log_print(ANDROID_LOG_VERBOSE,    RTAG, __VA_ARGS__)
#define RLOGD(...) ((void)__android_log_print(ANDROID_LOG_DEBUG, RTAG, __VA_ARGS__))
#define RLOGI(...) ((void)__android_log_print(ANDROID_LOG_INFO, RTAG, __VA_ARGS__))
#define RLOGE(...) ((void)__android_log_print(ANDROID_LOG_ERROR, RTAG, __VA_ARGS__))
#define RLOGW(...) ((void)__android_log_print(ANDROID_LOG_WARN, RTAG, __VA_ARGS__))
