#include "include.hpp"
#include "../registry.hpp"

#include <vector>
#include "../../environment.hpp"
#include "../../roblox/security/security.hpp"
#include "../../roblox/reflection/instances.hpp"
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>
#include <lapi.h>
#include <lstate.h>

static int getgenv(lua_State* ls)
{
    LOG_FUNC_CALL( );
   
    auto sandbox_state = qyvex::g_Environment->get_sandbox_main( );
    if (!sandbox_state)
    {
        lua_pushnil(ls);
        return 1;
    }

    lua_pushvalue(sandbox_state, LUA_GLOBALSINDEX);
    lua_xmove(sandbox_state, ls, 1);
    
    return 1;
}

static int getrenv(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto rbx_state = qyvex::g_Environment->get_roblox_main( );
    if (!rbx_state)
    {
        lua_pushnil(ls);
        return 1;
    }

    lua_pushvalue(rbx_state, LUA_GLOBALSINDEX);
    lua_xmove(rbx_state, ls, 1);
    
    return 1;
}

static int getreg(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushvalue(ls, LUA_REGISTRYINDEX);
    
    return 1;
}

static int gettenv(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TTHREAD);

    const auto thread = lua_tothread(ls, 1);
    if (!thread)
    {
        lua_pushnil(ls);
        return 1;
    }

    lua_pushvalue(thread, LUA_GLOBALSINDEX);
    lua_xmove(thread, ls, 1);
    
    return 1;
}

static int getthread(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushthread(ls);
    
    return 1;
}

static int getallthreads(lua_State* ls)
{
    LOG_FUNC_CALL( );

    // FILL: ExtraSpace::Shared/allThreads/threadCount are not in the
    // 2.750.0.2046 dump; return an empty table instead of walking stale memory.
    lua_newtable(ls);
    return 1;
}

static int getidentity(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushinteger(ls, rbx::security::get_identity(ls));
    return 1;
}

static int setidentity(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto identity = luaL_checkinteger(ls, 1);

    // FILL: setthreadcontext/thread_context_t unresolved; identity is tracked
    // locally, extraspace capabilities are the only confirmed writable field.
    lua_pushinteger(ls, rbx::security::get_identity(ls));
    rbx::security::set_identity(ls, static_cast< rbx::security::identities >( identity ));
    return 1;
}

static int getexecutioncontext(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("RunService")))
    {
        luaL_error(ls, "%s", PH_O("Failed to Get RunService!"));
    }
    
    lua_getfield(ls, -1, PH_O("IsClient"));
    {
        lua_pushvalue(ls, -2);
    }
    lua_call(ls, 1, 0);
    
    if (lua_toboolean(ls, -1) == true)
    {
        lua_pushstring(ls, PH_O("Client"));
        return 1;
    }
    
    lua_pop(ls, 1);
    lua_getfield(ls, -1, PH_O("IsServer"));
    {
        lua_pushvalue(ls, -2);
    }
    lua_call(ls, 1, 0);
    
    if (lua_toboolean(ls, -1) == true)
    {
        lua_pushstring(ls, PH_O("Server"));
        return 1;
    }
    
    lua_pushstring(ls, PH_O("Studio"));
    return 1;
}

static int set_thread_capabilities(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto identity = luaL_checkinteger(ls, 1);
    if ( identity >= rbx::security::_COUNT || identity < rbx::security::Anonymous )
        luaL_argerror(ls, 1, PH_O("Invalid identity, out of range [Anonymous{0}, Assistant{10}]"));
    
    lua_pushinteger(ls, rbx::security::get_identity(ls));
    rbx::security::set_capabilities(ls, static_cast< rbx::security::identities >( identity ));
    return 1;
}

static int checkcaller(lua_State* ls)
{
//    LOG_FUNC_CALL( );
    
    const auto check = qyvex::g_Environment->is_qyvex_thread(ls);
    lua_pushboolean(ls, check);
    
    return 1;
}

static int checkcallstack(lua_State* ls)
{
//    LOG_FUNC_CALL( );
    
    const auto check = qyvex::g_Environment->is_qyvex_thread(ls);
    if (!check)
    {
        lua_pushboolean(ls, false);
        return 1;
    }
    
    int idx = 1;
    while (idx <= lua_stackdepth(ls))
    {
        lua_Debug ar;
        lua_getinfo(ls, idx, "f", &ar);
        
        const auto cl = clvalue(luaA_toobject(ls, -1));
        lua_pop(ls, 1);
        
        if (!managers::closures::is_marked_closure(cl))
        {
            lua_pushboolean(ls, false);
            return 1;
        }

        ++idx;
    }

    lua_pushboolean(ls, true);
    return 1;
}

auto threads(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, getgenv, PH_O("getgenv"));
        add_member(ls, getrenv, PH_O("getrenv"));
        add_member(ls, getreg, PH_O("getreg"));
        add_member(ls, gettenv, PH_O("gettenv"));
        add_member(ls, getthread, PH_O("getthread"));
        
        add_member(ls, getallthreads, PH_O("getallthreads"));
        
        add_member(ls, getidentity, PH_O("getidentity")); 
        add_member(ls, setidentity, PH_O("setidentity"));
        add_member(ls, set_thread_capabilities, PH_O("set_thread_capabilities"));
        
        add_member(ls, getexecutioncontext, PH_O("getexecutioncontext"));
        add_member(ls, checkcaller, PH_O("checkcaller"));
        add_member(ls, checkcallstack, PH_O("checkcallstack"));
        
        make_alias(ls, PH_O("getgenv"), { PH_O("get_global_env"), PH_O("get_global_environment"), PH_O("get_g_env") });
        make_alias(ls, PH_O("getrenv"), { PH_O("get_roblox_env"), PH_O("get_roblox_environment"), PH_O("get_r_env") });
        make_alias(ls, PH_O("getreg"), { PH_O("getregistry"), PH_O("get_reg") });
        make_alias(ls, PH_O("gettenv"), { PH_O("get_t_env"), PH_O("get_thread_env"), PH_O("get_thread_environment"), PH_O("getstateenv") });
        make_alias(ls, PH_O("getthread"), { PH_O("get_thread") });
        
        make_alias(ls, PH_O("getallthreads"), { PH_O("get_all_threads"), PH_O("get_allthreads"), PH_O("getthreads"), PH_O("get_threads") });
        make_alias(ls, PH_O("getidentity"), { PH_O("getthreadidentity"), PH_O("get_thread_identity"), PH_O("getthreadcontext") });
        make_alias(ls, PH_O("setidentity"), { PH_O("setthreadidentity"), PH_O("set_thread_identity"), PH_O("setthreadcontext") });
        make_alias(ls, PH_O("set_thread_capabilities"), { PH_O("setthreadcapabilities"), PH_O("setthreadcaps") });
        
        make_alias(ls, PH_O("getexecutioncontext"), { PH_O("get_execution_context") });
        make_alias(ls, PH_O("checkcaller"), { PH_O("check_caller"), PH_O("is_phantom_caller"), PH_O("issynapsethread"), PH_O("check_calling_script") });
    });
}