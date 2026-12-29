#include "security.hpp"
#include <lstate.h>
#include "../api/functions.hpp"
#include <logcat.hpp>
#include <mutex>
#include <optional>
#include <unordered_map>

namespace {
    std::mutex g_identity_mutex;
    std::unordered_map<lua_State*, rbx::security::identities> g_identity_map;

    auto lookup_identity(lua_State* ls) -> std::optional<rbx::security::identities>
    {
        if (!ls) return std::nullopt;
        std::lock_guard<std::mutex> lock(g_identity_mutex);
        const auto it = g_identity_map.find(ls);
        if (it == g_identity_map.end()) return std::nullopt;
        return it->second;
    }

    auto store_identity(lua_State* ls, rbx::security::identities identity) -> void
    {
        if (!ls) return;
        std::lock_guard<std::mutex> lock(g_identity_mutex);
        g_identity_map[ls] = identity;
    }
}

auto rbx::security::get_identity_capabilities(identities identity) -> capability_t
{
    LOG_FUNC_CALL();

    switch (identity)
    {
    case LocalGUI:
    case CmdLine:
    case COM:
    case WebService:
    case CoreScript:
    case Assistant:
        return plugin_capability;

    case LocalScript:
        return 0;

    case RCCService:
    case Replicator:
    case GlobalState:
        return capability_mask;

    default:
        return 0;
    }
}

auto rbx::security::get_identity(lua_State* ls) -> identities
{
    LOG_FUNC_CALL();

    // FILL: ExtraSpace identity field is not in the 2.750.0.2046 dump.
    // Tracked Qyvex threads resolve here; unknown threads fail closed to the
    // lowest identity instead of reading stale memory.
    if (const auto tracked = lookup_identity(ls))
        return *tracked;

    return LocalGUI;
}

auto rbx::security::get_context_identity(lua_State* ls) -> identities
{
    LOG_FUNC_CALL();

    // FILL: thread_context_t layout is unverified and getthreadcontext is 0.
    if (const auto tracked = lookup_identity(ls))
        return *tracked;

    return LocalGUI;
}

auto rbx::security::get_proto_capabilities(Proto* p) -> capability_t
{
    LOG_FUNC_CALL();

    // FILL: Proto capability storage is absent from the 2.750.0.2046 dump and
    // the local Proto layout is ABI-incompatible. Fail closed.
    (void)p;
    return 0;
}

auto rbx::security::set_proto_capabilities(int64_t sc, Proto* p, capability_t capabilities) -> void
{
    LOG_FUNC_CALL();

    // FILL: create_proto_capabilities is 0 and Proto capability storage is
    // unknown; never write through an unverified Proto layout.
    (void)sc;
    (void)p;
    (void)capabilities;
}

auto rbx::security::set_proto_identity(int64_t sc, Proto* p, identities identity) -> void
{
    LOG_FUNC_CALL();

    const auto capabilities = capability_mask | get_identity_capabilities(identity);
    set_proto_capabilities(sc, p, capabilities);
}

auto rbx::security::set_identity(lua_State* ls, identities identity) -> void
{
    LOG_FUNC_CALL();

    if (!ls) return;

    store_identity(ls, identity);
    set_capabilities(ls, identity);
}

auto rbx::security::set_context_identity(lua_State* ls, identities identity) -> void
{
    LOG_FUNC_CALL();

    if (!ls) return;

    // FILL: setthreadcontext is 0 and thread_context_t is unknown; track the
    // identity locally instead of writing through a stale thread context.
    store_identity(ls, identity);
}

auto rbx::security::set_capabilities(lua_State* ls, identities identity) -> void
{
    LOG_FUNC_CALL();

    if (!ls) return;

    const auto capabilities = capability_mask | get_identity_capabilities(identity);
    set_extraspace_capabilities(ls, capabilities);
}

auto rbx::security::get_extraspace(lua_State* ls) -> rbx::ExtraSpace_t*
{
    if (!ls) return nullptr;

    // 2.750.0.2046 internal::lua_State::userdata = 0x60.
    const auto slot = reinterpret_cast<void* const*>(
        reinterpret_cast<const std::uint8_t*>(ls) + internal::lua_State::userdata);
    if (!slot) return nullptr;

    return reinterpret_cast<ExtraSpace_t*>(*slot);
}

auto rbx::security::get_extraspace_capabilities(lua_State* ls) -> capability_t
{
    const auto extraspace = get_extraspace(ls);
    if (!extraspace) return 0;

    return *reinterpret_cast<const capability_t*>(
        reinterpret_cast<const std::uint8_t*>(extraspace) + internal::ExtraSpace::Capabilities);
}

auto rbx::security::set_extraspace_capabilities(lua_State* ls, capability_t capabilities) -> bool
{
    const auto extraspace = get_extraspace(ls);
    if (!extraspace) return false;

    *reinterpret_cast<capability_t*>(
        reinterpret_cast<std::uint8_t*>(extraspace) + internal::ExtraSpace::Capabilities) = capabilities;
    return true;
}

auto rbx::security::get_script_context(lua_State* ls) -> int64_t
{
    // FILL: ExtraSpace::shared/script_context are stale and no equivalent is
    // confirmed in the 2.750.0.2046 dump. Callers must fail closed on 0.
    (void)ls;
    return 0;
}
