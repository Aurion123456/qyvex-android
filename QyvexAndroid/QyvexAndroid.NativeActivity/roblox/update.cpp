#include "update.hpp"

#include "../utilities/memory.hpp"
#include <cstdlib>
#include <lua.h>
#include <lobject.h>
#include <lgc.h>
#include <ldo.h>
#include <ltable.h>
#include <logcat.hpp>

namespace {
    // FILL: pending values; zero until resolved, setup() skips them.
    constexpr uintptr_t prop_table_addr = 0; // old 0x69FE1A8
}

int64_t* rbx::update::addresses::prop_table = nullptr;
bool* rbx::update::addresses::EnableLoadModule = nullptr;
int* rbx::update::addresses::TaskSchedulerTargetFps = nullptr;

int64_t rbx::update::addresses::ScriptContext_OnServiceProvider = 0; // FILL: old 0x28BDDD8
int64_t rbx::update::addresses::resumeWaitingScripts = 0;            // FILL: old 0x2934808
int64_t rbx::update::addresses::TeleportImpl = 0;                    // FILL: old 0x3F45B80
int64_t rbx::update::addresses::GetMemoryUsageMbForTag = 0;          // FILL: old 0x3F20910
int64_t rbx::update::addresses::GetTotalMemoryUsageMb = 0;           // FILL: old 0x3F20990
int64_t rbx::update::addresses::rbx_runtime_err = 0;                 // FILL: old 0x60B91D4

int64_t rbx::update::addresses::rbx_luaO_nilobject = android_dump::luaO_nilobject_;
int64_t rbx::update::addresses::rbx_dummynode = 0; // FILL: old 0x69FE... absent in 2.750.0.2046 dump

auto rbx::update::setup() -> void
{
    LOG_FUNC_CALL();
    
    using namespace addresses;
    
#if defined(__aarch64__)
    // ARM64 2.750.2046: TaskScheduler FPS clamp reads the int at 0x6a9c4c0
    // (x86_64 equivalent fflag global is fflags::FIntTaskSchedulerTargetFps).
    EnableLoadModule = nullptr;
    TaskSchedulerTargetFps = utilities::memory::get_rbx_obj<int*>(0x6a9c4c0);
#else
    // FFlag globals live at base + fflags::* RVA in 2.750.0.2046.
    EnableLoadModule = utilities::memory::get_rbx_obj<bool*>(fflags::FFlagEnableLoadModule);
    TaskSchedulerTargetFps = utilities::memory::get_rbx_obj<int*>(fflags::FIntTaskSchedulerTargetFps);
#endif

    if (prop_table_addr)
        prop_table = utilities::memory::get_rbx_obj<int64_t*>(prop_table_addr);
    
    if (ScriptContext_OnServiceProvider) ScriptContext_OnServiceProvider = utilities::memory::get_rbx_func(ScriptContext_OnServiceProvider);
    if (resumeWaitingScripts) resumeWaitingScripts = utilities::memory::get_rbx_func(resumeWaitingScripts);
    if (TeleportImpl) TeleportImpl = utilities::memory::get_rbx_func(TeleportImpl);
    if (GetMemoryUsageMbForTag) GetMemoryUsageMbForTag = utilities::memory::get_rbx_func(GetMemoryUsageMbForTag);
    if (GetTotalMemoryUsageMb) GetTotalMemoryUsageMb = utilities::memory::get_rbx_func(GetTotalMemoryUsageMb);
    if (rbx_runtime_err) rbx_runtime_err = utilities::memory::get_rbx_func(rbx_runtime_err);
    
    rbx_luaO_nilobject = utilities::memory::get_rbx_obj<int64_t>(rbx_luaO_nilobject);
    if (rbx_dummynode) rbx_dummynode = utilities::memory::get_rbx_obj<int64_t>(rbx_dummynode);
}

void luau_execute(lua_State* L)
{
    static auto rluau_exec = utilities::memory::get_rbx_func< decltype(luau_execute)* >( rbx::update::addresses::rbx_luau_execute );
    if (!rluau_exec) return;
    return rluau_exec( L );
}

int lua_ref(lua_State * L, int idx)
{
    // FILL: no lua_ref RVA in 2.750.0.2046 dump; returns LUA_REFNIL (-1) until filled.
    (void)L; (void)idx;
    return -1;
}

size_t luaC_step(lua_State* L, bool assist)
{
    static auto rluacvarier = utilities::memory::get_rbx_func< decltype(luaC_step)* >( rbx::update::addresses::rbx_luaC_step );
    if (!rluacvarier) return 0;
    return rluacvarier( L, assist);
}

void luaC_barriertable(lua_State* L, Table* t, GCObject* v)
{
    // FILL: no luaC_barriertable RVA in 2.750.0.2046 dump; no-op until filled.
    (void)L; (void)t; (void)v;
}

int luaD_rawrunprotected(lua_State* L, Pfunc f, void* ud)
{
    static auto rluau_rawrunprot = utilities::memory::get_rbx_func< decltype(luaD_rawrunprotected)* >( rbx::update::addresses::rbx_luaD_rawrunprotected );
    if (!rluau_rawrunprot) return LUA_ERRRUN;
    return rluau_rawrunprot( L, f, ud );
}

l_noret luaD_throw(lua_State* L, int errcode)
{
    static auto rluau_throw = utilities::memory::get_rbx_func< decltype(luaD_throw)* >( rbx::update::addresses::rbx_luaD_throw );
    if (!rluau_throw) abort();
    rluau_throw( L, errcode );
}

int luau_load(lua_State* L, const char* chunkname, const char* data, size_t size, int env)
{
    static auto rluau_load = utilities::memory::get_rbx_func< decltype(luau_load)* >( rbx::update::addresses::rbx_luau_load );
    if (!rluau_load) return LUA_ERRSYNTAX;
    return rluau_load( L, chunkname, data, size, env );
}
