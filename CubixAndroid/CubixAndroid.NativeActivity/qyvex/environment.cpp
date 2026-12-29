#include "environment.hpp"
#include <logcat.hpp>
#include "../roblox/api/functions.hpp"
#include "../roblox/security/security.hpp"
#include <ltable.h>
#include <lstate.h>
#include <oxorany/oxorany_include.h>
#include <lualib.h>

//< Thread, Thread Lua ref >
auto create_new_thread(lua_State* parent, rbx::security::identities identity) -> std::pair< lua_State*, int >
{
    LOG_FUNC_CALL();

    if (!parent)
        return { nullptr, -1 };

    LOGD("create_new_thread(%p, %i)", parent, identity);

    const auto old_top = lua_gettop(parent);
    const auto old_identity = rbx::security::get_context_identity(parent);
    rbx::security::set_context_identity(parent, identity);

    LOGD("Parent has identity %i, should be 9 if mainvm.", old_identity);

    const auto th = lua_newthread(parent);
    if (!th)
    {
        LOGE("lua_newthread returned nullptr");
        rbx::security::set_context_identity(parent, old_identity);
        lua_settop(parent, old_top);
        return { nullptr, -1 };
    }

    // FILL: lua_ref has no 2.750.0.2046 RVA and returns -1; fail closed rather
    // than run an unreferenced thread or touch the local lua_State layout.
    const auto th_ref = lua_ref(parent, -1);
    lua_pop(parent, 1);
    if (th_ref < 0)
    {
        LOGE("lua_ref unresolved (FILL), refusing to create thread");
        rbx::security::set_context_identity(parent, old_identity);
        lua_settop(parent, old_top);
        return { nullptr, -1 };
    }

    LOGD("new thread is %p", th);
    LOGD("new thread's ref is %i", th_ref);

    // the main vm does not use extraspace for identities
    rbx::security::set_context_identity(parent, old_identity);

    // set the security for our thread
    rbx::security::set_identity(th, identity);
    if (qyvex::g_Environment)
        qyvex::g_Environment->track_thread(th);

    // reset stack for rbx th
    lua_settop(parent, old_top);
    LOGD("Stack reset for parent! old_top was %i", old_top);

    return { th, th_ref };
}

auto qyvex::c_environment::track_thread(lua_State* th) -> void
{
    if (!th) return;
    std::lock_guard<std::mutex> lock(this->tracked_threads_mutex);
    this->tracked_threads.insert(th);
}

auto qyvex::c_environment::untrack_thread(lua_State* th) -> void
{
    if (!th) return;
    std::lock_guard<std::mutex> lock(this->tracked_threads_mutex);
    this->tracked_threads.erase(th);
}

auto qyvex::c_environment::is_qyvex_thread(lua_State* th) -> bool
{
    if (!th) return false;

    // FILL: ExtraSpace weak script field at old +0x50 is not in the
    // 2.750.0.2046 dump. Use the Qyvex-owned thread set instead.
    std::lock_guard<std::mutex> lock(this->tracked_threads_mutex);
    return th == this->sandbox_main || this->tracked_threads.count(th) != 0;
}

auto qyvex::c_environment::start(std::int64_t scriptcontext) -> void
{
    LOG_FUNC_CALL();
    
    this->rbx_main = rbx::api::functions::get_lua_vm(scriptcontext);
    if (!rbx_main)
    {
        LOGE("Failed to get main roblox luau vm!");
        kill();
        return;
    }

    LOGI("rbx_main is %p", rbx_main);
    
    // set Luau flags, there's some cool ones
    for (Luau::FValue<bool>* flag = Luau::FValue<bool>::list; flag; flag = flag->next)
    {
        if (strncmp(flag->name, PH_O("Luau"), 4) == 0)
        {
            // we wanna keep track of what were setting.
            LOGW("Luau Flag: %s", flag->name);
            flag->value = true;
        }
    }
    
    //*rbx::update::addresses::RenderDebugCheckThreading2 = false;
    
    // must newthread from an elevated thread.
    // so we set the identity to the one with the most useful capabilities
    // RCCService/Replicator open a lot of vulns, so we gotta be careful.
    const auto [th, ref] = create_new_thread(rbx_main, rbx::security::Replicator);
    if (!th || ref < 0)
    {
        LOGE("Failed to create sandbox_main thread (lua_ref/FILL)");
        kill();
        return;
    }
    this->sandbox_main = th;
    this->sandbox_main_ref = ref;
    track_thread(sandbox_main);

    // proceed with our thread
    luaL_sandboxthread(sandbox_main);
    
    LOGI("sandboxed thread!");
    
    // new tables for globals
    lua_newtable(sandbox_main);
    lua_setglobal(sandbox_main, PH_O("_G"));
    
    lua_newtable(sandbox_main);
    lua_setglobal(sandbox_main, PH_O("shared"));
    
    LOGI("Made tables!");
    
    // we can use this for identifying our lua threads easily and not fuck something
    this->sandbox_script_u = rbx::reflection::instances::create< std::int64_t >(sandbox_main, PH_O("LocalScript"));
    if (!sandbox_script_u)
    {
        LOGE("Failed to create sandbox LocalScript");
        kill();
        return;
    }
    this->sandbox_script = *reinterpret_cast<rbx::reflection::instances::Instance_t**>(sandbox_script_u);
    LOGD("Set sandbox_script to %p", sandbox_script);

    this->sandbox_script_ref = lua_ref(sandbox_main, -1);
    lua_setglobal(sandbox_main, PH_O("script"));

    LOGD("sandbox_script_ref is %i", sandbox_script_ref);
    if (this->sandbox_script_ref < 0)
    {
        LOGE("Failed to pin sandbox script (lua_ref/FILL)");
        kill();
        return;
    }

    active = true;
    this->on_start();
    
    LOGI("Environment Started!");
}

auto qyvex::c_environment::kill() -> void
{
    LOG_FUNC_CALL();
    
   /* this->rbx_main = nullptr;
    this->sandbox_main = nullptr;
    this->sandbox_script_u = 0;
    this->sandbox_script = nullptr;
    this->sandbox_script_ref = 0;*/
    this->active = false;
    {
        std::lock_guard<std::mutex> lock(this->tracked_threads_mutex);
        this->tracked_threads.clear();
    }

    this->on_death();
    
    LOGI("Environment Killed!");
}