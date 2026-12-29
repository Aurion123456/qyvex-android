#pragma once

#include <cstdint>
#include "android_dump.hpp"

// 2.750.0.2046 / Sober 1.8.0 dump (source of truth where a value is present).
#include "dump/offsets.h"
#include "dump/internal.h"
#include "dump/types.h"
#include "dump/encryption.h"
#include "dump/fflags.h"

// Dont forget the structures and Capabilities!

namespace rbx::update {
    auto setup() -> void;
    
    namespace addresses {
        // --- fallback: android_dump only (not present in 2.750.0.2046 dump) ---
        // FILL: no exact entry in internal.h; old dump RVA kept as fallback.
        constexpr int64_t pushNewObject = android_dump::PushInstance;
        // FILL: no exact entry in internal.h; old dump RVA kept as fallback.
        constexpr int64_t scriptcontext_resume = android_dump::ScriptContextResume;
        // FILL: no exact entry in internal.h; old dump RVA kept as fallback.
        constexpr int64_t clickdtc_mouseclick = android_dump::FireRightMouseClick;
        // FILL: no exact entry in internal.h; old dump RVA kept as fallback.
        constexpr int64_t clickdtc_mousehoverleave = android_dump::FireMouseHoverLeave;
        // FILL: no exact entry in internal.h; old dump RVA kept as fallback.
        constexpr int64_t fire_proximity_prompt = android_dump::FireProximityPrompt;
        // FILL: no exact entry in internal.h; old dump RVA kept as fallback.
        constexpr int64_t fire_touch_interest = android_dump::FireTouchInterest;

        // --- Luau (x86_64 2.750.0.2046 dump / ARM64 2.750.2046 RVAs) ---
#if defined(__aarch64__)
        constexpr int64_t rbx_luau_load = android_dump::LuauLoad;
        constexpr int64_t rbx_luau_execute = android_dump::LuauExecute;
        constexpr int64_t rbx_luaD_throw = android_dump::luaD_throw;
        constexpr int64_t rbx_luaD_rawrunprotected = android_dump::luaD_rawrunprotected;
#else
        constexpr int64_t rbx_luau_load = internal::Luau::luau_load;
        // FILL: bytecodeEntry is the closest match to luau_execute in internal.h.
        constexpr int64_t rbx_luau_execute = internal::Luau::bytecodeEntry;
        constexpr int64_t rbx_luaD_throw = internal::Luau::throw_fn;
        // FILL: pcall_protected is the closest match to luaD_rawrunprotected.
        constexpr int64_t rbx_luaD_rawrunprotected = internal::Luau::pcall_protected;
#endif
        // FILL: no LuaCStep entry in 2.750.0.2046 dump; android_dump fallback.
        constexpr int64_t rbx_luaC_step = android_dump::LuaCStep;

        extern int64_t rbx_luaO_nilobject; // FILL: absent from 2.750.0.2046 dump, android_dump fallback in setup
        extern int64_t rbx_dummynode;      // FILL: no match in 2.750.0.2046 dump

        // --- FILL: no equivalent in 2.750.0.2046 dump, kept 0 so nothing runs stale ---
        extern int64_t* prop_table;        // FILL: old prop_table_addr 0x69FE1A8
        extern bool* EnableLoadModule;     // 2.750.0.2046: fflags::FFlagEnableLoadModule (0x73BD310)
        extern int* TaskSchedulerTargetFps; // 2.750.0.2046: fflags::FIntTaskSchedulerTargetFps (0x7423E30)
        extern int64_t ScriptContext_OnServiceProvider; // FILL: old 0x28BDDD8 (ScriptContext vftable + 0x110)
        extern int64_t resumeWaitingScripts;            // FILL: old 0x2934808
        extern int64_t TeleportImpl;                    // FILL: old 0x3F45B80 ("The previous teleport is in processing")
        extern int64_t GetMemoryUsageMbForTag;          // FILL: old 0x3F20910
        extern int64_t GetTotalMemoryUsageMb;           // FILL: old 0x3F20990
        extern int64_t rbx_runtime_err;                 // FILL: old 0x60B91D4 ("DM Lock Violation")

        constexpr int64_t decrypt_lua_vm = 0;               // FILL: old 0x28BDA34
        constexpr int64_t get_datamodel_from_instance = 0;  // FILL: old 0x3B01BBC
        constexpr int64_t setthreadcontext = 0;             // FILL: old 0x28B899C ("Current identity is %d")
        constexpr int64_t getthreadcontext = 0;             // FILL: old 0x5C60930
        constexpr int64_t sandboxthreadandsetidentity = 0;  // FILL: old 0x2907880
        constexpr int64_t std_out = 0;                      // FILL: old 0x395FF6C; candidate internal::lua_api::print 0x46B614C
        constexpr int64_t getfflag = 0;                     // FILL: old 0x6090A74 (use fflags::FFlag* globals instead)
        constexpr int64_t setfflag = 0;                     // FILL: old 0x60909B0 (use fflags::FFlag* globals instead)
        constexpr int64_t create_proto_capabilities = 0;    // FILL: old 0x28BC4D8
        constexpr int64_t rbx_lua_ref = 0;                  // FILL: old 0x5063744 (local Luau lua_ref stubbed)
        constexpr int64_t rbx_luaC_barriertable = 0;        // FILL: old 0x506E6A0 (no barriertable entry in dump)
    }

    namespace offsets {
        // DataModel layout: direct fields from offsets::DataModel (2.750.0.2046).
        constexpr int placeid = static_cast<int>(::offsets::DataModel::PlaceId); // 0x190
        constexpr int gameid = static_cast<int>(::offsets::DataModel::GameId);   // 0x188
        constexpr int workspace = static_cast<int>(::offsets::DataModel::Workspace); // 0x150

        // FILL: no JobId/NonNetworked fields in 2.750.0.2046 dump; callers fail closed.
        constexpr int jobid = 0;       // FILL
        constexpr int networking = 0;  // FILL
        constexpr int dm_off = 0;      // removed: DataModel fields are read directly

        // FILL: no scriptcontxt instance offset in 2.750.0.2046 dump; callers must guard 0.
        constexpr int scriptctxt_inst = 0; // FILL (old 1400 / 0x578)

        // FILL: Workspace::World (0x3D0) is not confirmed as the primitive world pointer.
        constexpr int world = 0; // FILL (old 464)
        // offsets::BasePart::Primitive (2.750.0.2046)
        constexpr int primitive = static_cast<int>(::offsets::BasePart::Primitive); // 0x168

        // FILL: no module unlock bool in 2.750.0.2046 dump; callers must guard 0.
        constexpr int module_unlock = 0; // FILL (old 384)

        // LuaSourceContainer::ScriptGuid (2.750.0.2046)
        constexpr int script_id = static_cast<int>(::offsets::LuaSourceContainer::ScriptGuid); // 0xB8
        constexpr int cached_remote_source = static_cast<int>(::offsets::LuaSourceContainer::CachedRemoteSource); // 0xA0

        // Source fields (protected_string_t inline at the property offset).
        constexpr int script_source = static_cast<int>(::offsets::Script::Source);             // 0x160
        constexpr int localscript_source = static_cast<int>(::offsets::LocalScript::Source);   // 0x160
        constexpr int modulescript_source = static_cast<int>(::offsets::ModuleScript::Source); // 0x108

        // FILL: no script thread node field in 2.750.0.2046 dump; callers must guard 0.
        constexpr int script_thread_node = 0; // FILL (old 368)
    }
}
