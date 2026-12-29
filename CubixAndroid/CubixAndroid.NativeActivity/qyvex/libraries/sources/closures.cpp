#include "include.hpp"
#include "../registry.hpp"

#include <lstate.h>
#include <lobject.h>
#include <lfunc.h>

#include<sstream>
#include "../../script_execution.hpp"
#include "../../../managers/closures/closures.hpp"
#include "../../../managers/hooks/hooks.hpp"
#include <lapi.h>
#include "../../../managers/closures/wraps.hpp"
#include "../../environment.hpp"
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>
#include "../../../roblox/security/security.hpp"
#include "../../../helpers/crypt/crypt.hpp"

static int newcclosure(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    if ( lua_iscfunction(ls, 1) ) { return 1; }
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    const auto yield_allowed = lua_isboolean(ls, 2) ? lua_toboolean(ls, 2) : true;
    
    managers::closures::wraps::wrap_closure(ls, cl, yield_allowed);
    return 1;
}

static int newlclosure(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    if ( lua_isLfunction(ls, 1) ) { return 1; }
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    managers::closures::wraps::wrap_closure(ls, cl, false);
    return 1;
}

static int loadstring(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto str = luaL_checkstring(ls, 1);
    std::string chunkname = luaL_optstring(ls, 2, "");
    
    auto bytecode = qyvex::script_execution::compile_script(str);
    
    const auto [error_raised, error] = qyvex::script_execution::load_bytecode(ls, bytecode, chunkname, false);
    if ( error_raised )
    {
        lua_pushnil(ls);
        lua_pushstring(ls, error);
        return 2;
    }
    
    lua_setsafeenv(ls, LUA_GLOBALSINDEX, false); // env is mutable.
    return 1;
}

static int islclosure(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushboolean(ls, lua_isLfunction(ls, 1));
    return 1; 
}

static int iscclosure(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushboolean(ls, lua_iscfunction(ls, 1));
    return 1; 
}

static int clone_function(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    const auto src = clvalue(luaA_toobject(ls, 1));
    if ( !managers::closures::clone_closure(ls, src) )
    {
        luaL_error(ls, "%s", PH_O("Failed to clone closure."));
    }
    
    return 1;
}

static int isourclosure(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    
    lua_pushboolean(ls, managers::closures::is_marked_closure(cl));
    return 1;
}

static int set_closure_capabilities(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    if (!lua_isLfunction(ls, 1))
    {
        luaL_argerror(ls, 1, PH_O("Expected LClosure."));
    }
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    const auto identity = luaL_checkinteger(ls, 2);
    
    if ( identity >= rbx::security::_COUNT || identity < rbx::security::Anonymous )
        luaL_argerror(ls, 2, PH_O("Invalid identity, out of range [Anonymous{0}, GlobalState{9}]"));
    
    // FILL: script_context is unresolved; set_proto_identity fails closed.
    const auto sc = rbx::security::get_script_context(ls);
    rbx::security::set_proto_identity(sc, cl->l.p, (rbx::security::identities)identity);
    return 0;
}

static int restore_function(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    
    if ( const auto err_code = managers::hooks::restore_function(ls, cl); err_code != managers::hooks::success )
    {
        luaL_error(ls, "%s", PH_O("Failed to restore function. Likely invalid type or was never hooked."));
    }
    
    return 0;
}

static int is_function_hooked(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    
    lua_pushboolean(ls, managers::hooks::is_func_hooked(cl));
    return 1;
}

auto check_blocked_hook(lua_State* ls, Closure* cl) -> void
{
    const auto f = cl->c.f;
    
    if ( f == gethwid
        || f == schedule_script )
    {
        luaL_error(ls, "%s", PH_O("Attempt to hook a non hookable method."));
    }
}

static int hook_function(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    luaL_checktype(ls, 2, LUA_TFUNCTION);
    
    const auto src = clvalue(luaA_toobject(ls, 1));
    const auto dst = clvalue(luaA_toobject(ls, 2));
    
    check_blocked_hook(ls, src);
    
    // FIXME: Not cleared
    lua_ref(ls, 2);
    
    const auto src_type = managers::closures::get_closure_type(src);
    const auto dst_type = managers::closures::get_closure_type(dst);
    
    // CClosures.
    if ( src_type >= managers::closures::c_closure )
    {
        if ( dst_type >= managers::closures::c_closure )
        {
            if ( const auto err_code = managers::hooks::hook_C_with_C(ls, src, dst); err_code != managers::hooks::success )
            {
                if ( err_code == managers::hooks::fail )
                {
                    luaL_error(ls, "%s", PH_O("Failed to hook a cclosure!"));
                }
                
                if ( err_code == managers::hooks::invalid_closure )
                {
                    luaL_error(ls, "%s", PH_O("Invalid cclosure!"));
                }
                
                luaL_error(ls, "%s", PH_O("hook_function unsuccesful. case unhandled."));
            }
            
            return 1;
        }
        
        if ( dst_type == managers::closures::l_closure || dst_type == managers::closures::marked_proto )
        {
            if ( const auto err_code = managers::hooks::hook_C_with_L(ls, src, dst); err_code != managers::hooks::success )
            {
                if ( err_code == managers::hooks::fail )
                {
                    luaL_error(ls, "%s", PH_O("Failed to hook a cclosure with lclosure!"));
                }
                
                if ( err_code == managers::hooks::invalid_closure )
                {
                    luaL_error(ls, "%s", PH_O("Invalid closure!"));
                }
                
                luaL_error(ls, "%s", PH_O("hook_function unsuccesful. case unhandled."));
            }
            
            return 1;
        }
    }
    
    // LClosures.
    if ( src_type == managers::closures::l_closure || src_type == managers::closures::marked_proto )
    {
        if ( dst_type == managers::closures::l_closure || dst_type == managers::closures::marked_proto )
        {
            if ( const auto err_code = managers::hooks::hook_L_with_L(ls, src, dst); err_code != managers::hooks::success )
            {
                if ( err_code == managers::hooks::fail )
                {
                    luaL_error(ls, "%s", PH_O("Failed to hook a lclosure!"));
                }
                
                if ( err_code == managers::hooks::invalid_closure )
                {
                    luaL_error(ls, "%s", PH_O("Invalid closure!"));
                }
                
                luaL_error(ls, "%s", PH_O("hook_function unsuccesful. case unhandled."));
            }
            
            return 1;
        }
        
        if ( dst_type >= managers::closures::c_closure )
        {
            if ( const auto err_code = managers::hooks::hook_L_with_C(ls, src, dst); err_code != managers::hooks::success )
            {
                if ( err_code == managers::hooks::fail )
                {
                    luaL_error(ls, "%s", PH_O("Failed to hook a lclosure!"));
                }
                
                if ( err_code == managers::hooks::invalid_closure )
                {
                    luaL_error(ls, "%s", PH_O("Invalid closure!"));
                }
                
                luaL_error(ls, "%s", PH_O("hook_function unsuccesful. case unhandled."));
            }
            
            return 1;
        }
    }
    
    luaL_error(ls, "%s", PH_O("Failed to hook function. Unsupported closure pairs."));
}

static int getfunctionhash(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    
    const auto cl = clvalue(luaA_toobject(ls, 1));
    
    // were gonna want to deep hash the function, meaning all its members are included.
    std::ostringstream oss;
    oss << &cl << cl->isC << cl->nupvalues << cl->stacksize << cl->preload;
    // we wont include env as while it modifies the struct, the closure's code remains the same
    
    // according to syn docs its supposed to return a lua func's bytecode hash,
    // but were gonna return a hash consisting of the closure members and the bytecode's hash if lua.
    // also allowing c functions.
    if (cl->isC)
    {
        oss << cl->c.f << cl->c.cont << cl->c.debugname << cl->c.upvals;
    }
    else
    {
        oss << cl->l.p << cl->l.uprefs;
        const auto p = cl->l.p;
        for (int i = 0; i < p->sizecode; ++i)
        {
            oss << p->code[i];
        }
    }
    
    const std::string hashed = helpers::crypto::hash_with_algo< CryptoPP::SHA384 >(oss.str());
    lua_pushlstring(ls, hashed.c_str( ), hashed.size( ));
    return 1;
}

auto closures(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );

    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, hook_function, PH_O("hookfunction"));
        add_member(ls, is_function_hooked, PH_O("isfunctionhooked"));
        add_member(ls, restore_function, PH_O("restorefunction"));
        
        add_member(ls, isourclosure, PH_O("isourclosure"));
        add_member(ls, clone_function, PH_O("clonefunction"));
        
        add_member(ls, iscclosure, PH_O("iscclosure"));
        add_member(ls, islclosure, PH_O("islclosure"));
        
        add_member(ls, loadstring, PH_O("loadstring"));
        
        add_member(ls, newcclosure, PH_O("newcclosure"));
        add_member(ls, newlclosure, PH_O("newlclosure"));
        add_member(ls, set_closure_capabilities, PH_O("set_closure_capabilities"));
        
        add_member(ls, getfunctionhash, PH_O("getfunctionhash"));
        
        make_alias(ls, PH_O("hookfunction"), { PH_O("hook_function"), PH_O("hookfunc"), PH_O("replaceclosure"), PH_O("replacefunction"), PH_O("replacefunc"), PH_O("detourfunction"), PH_O("detour_function") });
        make_alias(ls, PH_O("isfunctionhooked"), { PH_O("is_function_hooked"), PH_O("ishooked") });
        make_alias(ls, PH_O("restorefunction"), { PH_O("restore_function"), PH_O("restorefunc"), PH_O("restoreclosure") });
        make_alias(ls, PH_O("isourclosure"), { PH_O("isXclosure"), PH_O("isexecutorclosure"), PH_O("checkclosure"), PH_O("isphantomclosure"), PH_O("is_our_closure"), PH_O("is_executor_closure"), PH_O("is_krnl_closure"), PH_O("is_fluxus_closure"), PH_O("isfluxusclosure"), PH_O("is_fluxus_function"), PH_O("isfluxusfunction"), PH_O("is_protosmasher_closure"), PH_O("issynapsefunction"), PH_O("is_synapse_function"), PH_O("isqyvexclosure"), PH_O("is_qyvex_closure"), PH_O("is_arceus_closure"), PH_O("is_commanderx_closure") });
        make_alias(ls, PH_O("clonefunction"), { PH_O("clonefunc"), PH_O("clone_function") });
        make_alias(ls, PH_O("iscclosure"), { PH_O("is_c_closure") });
        make_alias(ls, PH_O("islclosure"), { PH_O("is_l_closure") });
        make_alias(ls, PH_O("loadstring"), { PH_O("load_string") });
        make_alias(ls, PH_O("newcclosure"), { PH_O("new_cclosure"), PH_O("new_c_closure"), PH_O("newcc") });
        make_alias(ls, PH_O("newlclosure"), { PH_O("new_lclosure"), PH_O("new_l_closure"), PH_O("newlc") });
        make_alias(ls, PH_O("set_closure_capabilities"), { PH_O("setclosurecaps"), PH_O("setclosurecapabilities"), PH_O("setclosureidentity") });
    });
}