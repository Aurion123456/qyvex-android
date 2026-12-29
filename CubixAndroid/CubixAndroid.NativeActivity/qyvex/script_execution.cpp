#include "script_execution.hpp"
#include <lstate.h>
#include <logcat.hpp>
#include "../roblox/security/security.hpp"
#include "../roblox/api/functions.hpp"
#include "environment.hpp"
#include <lapi.h>
#include "../managers/closures/closures.hpp"

auto qyvex::script_execution::compile_script(const std::string& script) -> std::string
{
    LOG_FUNC_CALL();
    
    static auto encoder = bytecode_encoder_t();
    const auto bytecode = Luau::compile(script, { 1,1,0 }, { }, &encoder);
    
    return bytecode;
}

auto qyvex::script_execution::load_bytecode(lua_State* parent_thread, const std::string& byte_code, std::string_view chunk_name, bool should_run, int env) -> std::tuple<bool, const char*> // <error_raised, error_str>
{
    LOG_FUNC_CALL();

    if (!parent_thread)
    {
        return { true, PH_O("parent_thread was nullptr!") };
    }

    // FILL: 2.750.0.2046 security/thread-context RVAs are unresolved and the
    // local Luau VM layout is ABI-incompatible with the dump. Fail closed before
    // any local VM call touches a Roblox lua_State.
    if (!rbx::api::functions::setthreadcontext || !rbx::api::functions::getthreadcontext ||
        !rbx::api::functions::sandboxthreadandsetidentity || !rbx::api::functions::scriptcontext_resume ||
        !rbx::api::functions::rbx_luau_load || !rbx::update::offsets::scriptctxt_inst)
    {
        return { true, PH_O("Execution unavailable: unresolved 2.750.0.2046 VM/security entries (FILL)") };
    }

    if (should_run)
    {
        const auto runner_thread = lua_newthread(parent_thread);
        lua_pop(parent_thread, 1);

        LOGD("runner_thread is %p", runner_thread);

        if (!runner_thread)
        {
            return { true, PH_O("runner_thread was nullptr!") };
        }

        // set the security for our thread
        LOGI("Setting identity, script and sandboxing thread");

        int identity = rbx::security::identities::Replicator;
        int64_t script = g_Environment->get_sandbox_script_u();
        
        rbx::api::functions::sandboxthreadandsetidentity(runner_thread, &identity, script);
        rbx::security::set_identity(runner_thread, rbx::security::identities::Replicator);

        LOGI("Loading lclosure with chunkname %s, bytecode of size %i", chunk_name.data(), byte_code.size());

        if (luau_load(runner_thread, chunk_name.data(), byte_code.data(), byte_code.size(), env) != 0)
        {
            const auto err = lua_tostring(runner_thread, -1);
            lua_pop(runner_thread, 1);

            LOGE("Error encountered while loading lclosure. %s", err);

            return { true, err ? err : PH_O("Failed to load bytecode.") };
        }
        else
        {
            // set the capabilities for this lua closure
            const auto shared_context = rbx::security::get_script_context(runner_thread);
            if (!shared_context || !rbx::security::get_extraspace(runner_thread))
                return { true, PH_O("Failed to resolve ScriptContext (FILL)") };

            const auto lcl = clvalue(luaA_toobject(runner_thread, -1));
            
            rbx::security::set_proto_identity(shared_context, lcl->l.p, rbx::security::identities::Replicator);
            managers::closures::mark_closure(lcl);

            LOGI("Marked and set capabilities for execution closure.");

            auto ltr = new rbx::live_thread_ref;
            {
                ltr->th = runner_thread;
            }

            LOGD("scriptcontext::resume.");
            rbx::api::functions::scriptcontext_resume(shared_context + rbx::update::offsets::scriptctxt_inst, &ltr, 0, false, 0);
        }
    }
    else
    {
        if (rbx::api::functions::rbx_luau_load(parent_thread, chunk_name.data(), byte_code.data(), byte_code.size(), env) != 0)
        {
            const auto err = lua_tostring(parent_thread, -1);
            lua_pop(parent_thread, 1);

            LOGE("Error encountered while loading lclosure. %s", err);
            
            return { true, err ? err : PH_O("Failed to load bytecode.") };
        }

        // the context capabilities are checked by validator from the protos. we must have them match so we dont use extraspace to ensure this
        const auto shared_context = rbx::security::get_script_context(parent_thread);
        if (!rbx::security::get_extraspace(parent_thread))
            return { true, PH_O("Failed to get extraspace (FILL)") };

        const auto lcl = clvalue(luaA_toobject(parent_thread, -1));
        
        rbx::security::set_proto_identity(shared_context, lcl->l.p, rbx::security::get_context_identity(parent_thread));
        managers::closures::mark_closure(lcl);
    }

    return { false, nullptr };
}