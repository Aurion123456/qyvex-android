#include "yielding.hpp"

#include "scheduler/scheduler.hpp"
#include "../roblox/api/functions.hpp"
#include <thread>
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>
#include <lstate.h>
#include "../roblox/security/security.hpp"
#include <ldebug.h>

class resume_lua_exception : public std::exception
{
public:
    resume_lua_exception(lua_State* L, int status)
        : L(L)
        , status(status)
    {
    }

    const char* what() const throw() override
    {
        // LUA_ERRRUN passes error object on the stack
        if (status == LUA_ERRRUN)
            if (const char* str = lua_tostring(L, -1))
                return str;

        switch (status)
        {
        case LUA_ERRRUN:
            return "lua_exception: runtime error";
        case LUA_ERRSYNTAX:
            return "lua_exception: syntax error";
        case LUA_ERRMEM:
            return "lua_exception: " LUA_MEMERRMSG;
        case LUA_ERRERR:
            return "lua_exception: " LUA_ERRERRMSG;
        default:
            return "lua_exception: unexpected exception status";
        }
    }

    int getStatus() const
    {
        return status;
    }

    const lua_State* getThread() const
    {
        return L;
    }

private:
    lua_State* L;
    int status;
};

auto qyvex::yielding::begin_yield(lua_State* ls, const std::function<yielded_t( )>& yielding_closure) -> int
{
    // prevent the thread from being gced as were using it
    lua_pushthread(ls);
    const auto yielded_thread_ref = lua_ref(ls, -1);
    lua_pop(ls, 1);
    
    // https://github.com/Acrillis/SynapseX/blob/master/Synapse/Src/Exploit/Execution/RbxYield.cpp
    std::thread([=]
    {
        yielded_t resume_func;
        
        try
        {
            resume_func = yielding_closure(); 
        }
        catch (const std::exception& ex)
        {
            // FILL: std_out is unresolved; fall back to LOGE.
            if (rbx::api::functions::std_out)
                rbx::api::functions::std_out(rbx::error, PH_O("C++ Exception while yielding: %s"), ex.what( ));
            LOGE(PH_O("C++ Exception while yielding: %s"), ex.what( ));
            
            return;
        }
        
        g_Scheduler->schedule([=]() -> void
        {
            int nres{ 0 };
            try
            {
                nres = resume_func(ls);
            }
            catch (const resume_lua_exception& ex)
            {
                if (rbx::api::functions::std_out)
                    rbx::api::functions::std_out(rbx::error, "%s", ex.what());
                lua_unref(ls, yielded_thread_ref);
                return;
            }

            // FILL: script_context and scriptctxt_inst are unresolved (0); do not
            // resume a remote thread without a verified ScriptContext.
            const auto shared_context = rbx::security::get_script_context(ls);
            if (!rbx::api::functions::scriptcontext_resume || !shared_context || !rbx::update::offsets::scriptctxt_inst)
            {
                LOGE("scriptcontext_resume unresolved (FILL); dropping resumed yield");
                lua_unref(ls, yielded_thread_ref);
                return;
            }

            auto ltr = new rbx::live_thread_ref;
            {
                ltr->th = ls;
            }

            rbx::api::functions::scriptcontext_resume(shared_context + rbx::update::offsets::scriptctxt_inst, &ltr, nres, false, 0);
            
            lua_unref(ls, yielded_thread_ref);
        });
    }).detach( );

    return lua_yield(ls, 0);
}

auto qyvex::yielding::resume_error(lua_State* L, const char* fmt, ...) -> void
{
    va_list argp;
    va_start(argp, fmt);
    luaL_where(L, 1);
    lua_pushvfstring(L, fmt, argp);
    va_end(argp);
    lua_concat(L, 2);

    throw resume_lua_exception(L, LUA_ERRRUN);
}
