#include "registry.hpp"
#include "../environment.hpp"
#include "sources/include.hpp"
#include <lgc.h>

auto qyvex::libraries::c_registry::setup() -> void
{
    LOG_FUNC_CALL();
    
    g_Environment-> on_death.add([this]() {
        this->registered = false;
    });

    g_Environment->on_start.add([this]() {
        this->register_libraries(g_Environment->get_sandbox_main());
        this->registered = true;
    });
}

auto qyvex::libraries::c_registry::register_libraries(lua_State* ls) -> void
{
    LOG_FUNC_CALL();
    
    qyvex_lib( ls );
    threads( ls );
    closures( ls );
    debug( ls );
    cache( ls );
    misc( ls );
    filesys( ls );
    reflection( ls );
    http( ls );
    metamethods( ls );//
    websockets( ls );
    crypt( ls );
    input( ls );
    metatables( ls );
    scripts( ls );
    teleports( ls );
    user_lib( ls );
    connections( ls );
    memorystats( ls );
    bit( ls );
    //actors( ls );
    syn(ls);
}

auto qyvex::libraries::make_alias(lua_State* ls, const char* key, std::list< const char* > aliases, bool is_alias_global, bool is_key_global) -> void
{
    LOG_FUNC_CALL();
    
    for ( const auto& alias : aliases )
    {
        if ( is_key_global )
        {
            lua_getglobal(ls, key);
        }
        else
        {
            lua_getfield(ls, -1, key);
        }
        
        if ( lua_isnoneornil(ls, -1) )
        {
            lua_pop(ls, 1);
            LOGE("register_alias: Didnt find %s", key);
            return;
        }
        
        if ( is_alias_global )
        {
            lua_setglobal(ls, alias);
        }
        else
        {
            bool was_readonly{ false };
            if ( lua_getreadonly(ls, -2) )
            {
                lua_setreadonly(ls, -2, false);
                was_readonly = true;
            }
            
            lua_setfield(ls, -2, alias);

            if ( was_readonly ) lua_setreadonly(ls, -1, true);
        }
    }
}

auto qyvex::libraries::make_lib(lua_State* ls, const char* name, const std::function<void( )>& initializer, bool is_global) -> void
{
    LOG_FUNC_CALL();
    
    if (is_global)
    {
        lua_pushvalue(ls, LUA_GLOBALSINDEX);
    }
    
    if (name)
    {
        lua_newtable(ls);
        
        initializer( );
        
        lua_setreadonly(ls, -1, true);  
        lua_setfield(ls, -2, name);
    }
    else
    {
        initializer( );
    }
    
    if (is_global)
    {
        lua_pop(ls, 1);
    }
}

auto qyvex::libraries::xpush_any(lua_State* from, lua_State* to, int from_idx) -> void
{
    // i dont like these else if statements, ew.
    // but switch cases dont allow the what i wanna do
    if (lua_isnumber(from, from_idx))
    {
        const auto v = lua_tonumber(from, from_idx);
        lua_pushnumber(to, v);
    }
    else if (lua_isstring(from, from_idx))
    {
        const auto v = lua_tostring(from, from_idx);
        lua_pushstring(to, v);
    }
    else if (lua_isnoneornil(from, from_idx))
    {
        lua_pushnil(to);
    }
    else if (lua_isboolean(from, from_idx))
    {
        const auto v = lua_toboolean(from, from_idx);
        lua_pushboolean(to, v);
    }
    else if (lua_isthread(from, from_idx))
    {
        const auto v = lua_tothread(from, from_idx);
        luaC_threadbarrier(to) setthvalue(to, to->top, v) to->top++;
    }
    else if (lua_islightuserdata(from, from_idx))
    {
        const auto v = lua_tolightuserdata(from, from_idx);
        if (const auto tag = lua_lightuserdatatag(from, from_idx))
        {
            lua_pushlightuserdatatagged(to, v, tag);
        }
        else
        {
            lua_pushlightuserdata(to, v);
        }
    }
    else if (lua_type(from, from_idx) == LUA_TUSERDATA)
    {
        const auto v = lua_touserdata(from, from_idx);
        setuvalue(from, from->top, v);
        from->top++;
        
        if (const auto tag = lua_userdatatag(from, from_idx))
        {
            lua_setuserdatatag(from, -1, tag);
        }
    }
}