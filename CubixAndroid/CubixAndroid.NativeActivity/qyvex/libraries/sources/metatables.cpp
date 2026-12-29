#include "../registry.hpp"
#include "include.hpp"
#include "lapi.h"

#include <lstate.h>

static int getrawmetatable(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    if (!lua_getmetatable(ls, 1)) lua_pushnil(ls);
    return 1; 
}

static int setrawmetatable(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);

    if (!lua_isnil(ls, 2) && !lua_istable(ls, 2))
    {
        luaL_typeerror(ls, 2, "nil or table expected");
    }

    lua_pushvalue(ls, 2);
    lua_setmetatable(ls, 1);
    return 1; 
}
   
static int setreadonly(lua_State* ls)    
{
    LOG_FUNC_CALL( );
    
    lua_setreadonly(ls, 1, luaL_checkboolean(ls, 2));
    return 0;    
}

static int isreadonly(lua_State* ls)    
{
    LOG_FUNC_CALL( );
    
    lua_pushboolean(ls, lua_getreadonly(ls, 1));
    return 1; 
}

static int make_writeable(lua_State* ls)    
{
    LOG_FUNC_CALL( );
    
    lua_setreadonly(ls, 1, true);
    return 0;
 }

static int make_readonly(lua_State* ls)    
{
    LOG_FUNC_CALL( );
    
    lua_setreadonly(ls, 1, false);
    return 0;    
}

static int hookmetamethod(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    luaL_checktype(ls, 2, LUA_TSTRING);
    luaL_checktype(ls, 3, LUA_TFUNCTION);

    if (!luaL_getmetafield(ls, 1, lua_tostring(ls, 2)))
        luaL_argerror(ls, 2, PH_O("Metamethod not found in the metatable of object at argument #1."));
    
    lua_getglobal(ls, "hookfunction");
    {
        lua_pushvalue(ls, -2);
        lua_pushvalue(ls, 3);
    }
    lua_call(ls, 2, 1);
    return 1;
}

static int getnamecallmethod(lua_State* ls)
{
//    LOG_FUNC_CALL( );
    
    lua_pushstring(ls, lua_namecallatom(ls, nullptr));
    return 1;
}

static int setnamecallmethod(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TSTRING);

    ls->namecall = tsvalue(luaA_toobject(ls, 1));
    return 0;
}

static int setuntouched(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto tt = lua_type(ls, 1);
    const auto value = luaL_checkboolean(ls, 2);
    
    if (tt == LUA_TTHREAD || tt == LUA_TFUNCTION)
    {
        lua_getfenv(ls, 1);
    }
    else if (tt == LUA_TTABLE)
    {
        lua_pushvalue(ls, 1);
    }
    else
    {
        luaL_typeerror(ls, 1, PH_O("Expected Table, Thread or Function."));
    }
    
    lua_setsafeenv(ls, -1, value);
    return 0;
}

static int isuntouched(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto tt = lua_type(ls, 1);
    
    if (tt == LUA_TTHREAD || tt == LUA_TFUNCTION)
    {
        lua_getfenv(ls, 1);
    }
    else if (tt == LUA_TTABLE)
    {
        lua_pushvalue(ls, 1);
    }
    else
    {
        luaL_typeerror(ls, 1, PH_O("Expected Table, Thread or Function."));
    }
    
    const auto table = hvalue(luaA_toobject(ls, -1));
    lua_pushboolean(ls, table->safeenv);
    return 1;
}

auto metatables(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, getrawmetatable, PH_O("getrawmetatable"));
        add_member(ls, setrawmetatable, PH_O("setrawmetatable"));
        
        add_member(ls, setreadonly, PH_O("setreadonly"));
        add_member(ls, isreadonly, PH_O("isreadonly"));
        
        add_member(ls, make_writeable, PH_O("makewriteable"));
        add_member(ls, make_readonly, PH_O("make_readonly"));
        
        add_member(ls, hookmetamethod, PH_O("hookmetamethod"));
        add_member(ls, getnamecallmethod, PH_O("getnamecallmethod"));
        add_member(ls, setnamecallmethod, PH_O("setnamecallmethod"));
        
        add_member(ls, setuntouched, PH_O("setuntouched"));
        add_member(ls, isuntouched, PH_O("isuntouched"));
        
        make_alias(ls, PH_O("setreadonly"), { PH_O("set_readonly"), PH_O("set_read_only") });
        make_alias(ls, PH_O("isreadonly"), { PH_O("is_readonly"), PH_O("is_read_only") });
        make_alias(ls, PH_O("makewriteable"), { PH_O("makewritable"), PH_O("make_writeable") });
        make_alias(ls, PH_O("make_readonly"), { PH_O("makereadonly"), PH_O("make_read_only") });
        make_alias(ls, PH_O("hookmetamethod"), { PH_O("hook_metamethod"), PH_O("hook_meta_method") });
        make_alias(ls, PH_O("getnamecallmethod"), { PH_O("get_namecallmethod"), PH_O("get_namecall_method") });
        make_alias(ls, PH_O("setnamecallmethod"), { PH_O("set_namecallmethod"), PH_O("set_namecall_method") });
    });
}