#pragma once

#include <cstdint>
#include <lua.h>
#include <lobject.h>
#include "../update.hpp"
#include "../classes.hpp"

namespace rbx::security {
    typedef enum { 

        Anonymous = 1, // Default identity, no capabilities at all, not even Unassigned
        LocalGUI = 0, // Not sure, name may be incorrect

        LocalScript = 10, // Assigned to LocalScript threads, no capabilities that aren't the default ones ( Like Unassigned or CreateInstances )
        CoreScript = 5, // Assigned to CoreScript threads

        CmdLine = 3, // Assigned to Studio CmdLine threads
        COM = 4, // Unsure
        WebService = 2, // Unsure

        // Most useful capabilities
        RCCService = 6, // Same as Replicator
        Replicator = 7, // Same as RCCService

        GlobalState = 8, // Used by the globalstates in ScriptContext

        Assistant = 9,

        _COUNT = 11 // Doesnt exist, just there to keep count.
    } identities;
    
    using capability_t = std::uint64_t;

    // 2.750.0.2046 static_dump capabilities. The old per-identity bitmask and
    // thread_context_t layout are not valid for this build.
    constexpr capability_t capability_mask = static_dump::AllCapabilities;
    constexpr capability_t executor_capability_mask = static_dump::ExecutorCapabilities;
    constexpr capability_t plugin_capability = static_cast<capability_t>(static_dump::Capability::Plugin);

    auto get_identity_capabilities(identities identity) -> capability_t;
    auto get_identity(lua_State* ls) -> identities;
    auto get_context_identity(lua_State* ls) -> identities;

    auto get_proto_capabilities(Proto* p) -> capability_t;
    auto set_proto_capabilities(int64_t sc, Proto* p, capability_t capabilities) -> void;
    auto set_proto_identity(int64_t sc, Proto* p, identities identity) -> void;

    auto set_identity(lua_State* ls, identities identity) -> void;
    auto set_context_identity(lua_State* ls, identities identity) -> void;
    auto set_capabilities(lua_State* ls, identities identity) -> void;

    auto get_extraspace(lua_State* ls) -> ExtraSpace_t*;
    auto get_extraspace_capabilities(lua_State* ls) -> capability_t;
    auto set_extraspace_capabilities(lua_State* ls, capability_t capabilities) -> bool;

    // FILL: no ScriptContext pointer field is confirmed in ExtraSpace; always 0.
    auto get_script_context(lua_State* ls) -> int64_t;

    // FILL: thread_context_t layout is unverified in 2.750.0.2046; callers must
    // not dereference a getthreadcontext/setthreadcontext result until resolved.
}