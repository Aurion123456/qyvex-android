#include <thread>
#include <unistd.h>
#include <logcat.hpp>

#include "roblox/module.hpp"
#include "qyvex/module.hpp"
#include "helpers/jni/jni.hpp"
#include "managers/files/files.hpp"
#include "utilities/memory.hpp"
#include "utilities/crash_handler.hpp"

auto start() -> void
{
    LOG_FUNC_CALL();

#ifndef NDEBUG
    utilities::crash_handler::setup();
#endif

    LOGD("Waiting for roblox...");
    utilities::memory::wait_for_lib(config::roblox_lib);
    //utilities::memory::wait_for_lib(PH_O("libFW.so"));
    //utilities::memory::wait_for_lib(PH_O("libKanami.so"));

    config::roblox_base = utilities::memory::get_lib_base(config::roblox_lib);
    LOGV("Roblox Lib base is 0x%lX, Starting Up!", config::roblox_base);

    // libQyvexAndroid is a DT_NEEDED dependency of libroblox, so this thread
    // runs before Roblox's own constructors spawn worker threads. Hooking now
    // avoids racing a live thread in the middle of a patched prologue.
    bool java_ready = false;
    for (int attempt = 0; attempt < 30; ++attempt)
    {
        if (helpers::jni::initialize())
        {
            java_ready = true;
            break;
        }
        usleep(100 * 1000);
    }
    if (!java_ready)
    {
        LOGW("JavaVM unavailable in this process; skipping injection");
        return;
    }
    managers::files::create_sandbox_dirs();

    if (!helpers::jni::start_ui())
        LOGW("Java UI entry unavailable; continuing without WebView overlay");

    qyvex::g_Qyvex->setup();
    rbx::setup();
    LOGI("Setup Complete!");
}

[[maybe_unused]]__attribute__((constructor))
auto lib_main() -> void
{
    std::thread{ start }.detach();
}
