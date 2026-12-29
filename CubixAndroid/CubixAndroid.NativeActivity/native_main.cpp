#include <thread>
#include <logcat.hpp>

#include "roblox/module.hpp"
#include "qyvex/module.hpp"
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
    
    qyvex::g_Qyvex->setup();
    rbx::setup();
    LOGI("Setup Complete!");
}

[[maybe_unused]]__attribute__((constructor))
auto lib_main() -> void
{
    std::thread{ start }.detach();
}