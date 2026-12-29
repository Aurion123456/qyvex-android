#include "include.hpp"
#include "../registry.hpp"

#include "../../roblox/reflection/instances.hpp"
#include "../../roblox/reflection/functions.hpp"

static int cloneref(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    
    const auto shared_inst = rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto inst = (*shared_inst)->cast<void*>();
    
    if (!rbx::reflection::instances::get_instance_list(ls))
    {
        return 0;
    }
    
    lua_pushlightuserdata(ls, inst);
    lua_rawget(ls, -2);
    
    // invalidate ref
    lua_pushlightuserdata(ls, inst);
    lua_pushnil(ls);
    lua_rawset(ls, -4);
    
    rbx::reflection::functions::pushNewObject(ls, shared_inst);
    
    lua_pushlightuserdata(ls, inst);
    lua_pushvalue(ls, -3);
    lua_rawset(ls, -5);
    return 1;
}

static int compareinstances(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TUSERDATA);
    
    const auto inst_a = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto inst_b = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 2);
    
    const auto result = (inst_a == inst_b);
    lua_pushboolean(ls, result);
    
    return 1;
}

static int cache_invalidate(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);

    const auto inst = *rbx::reflection::instances::get<void**>(ls, 1);
    
    if (!rbx::reflection::instances::get_instance_list(ls))
    {
        return 0;
    }
    
    lua_pushlightuserdata(ls, inst);
    lua_pushnil(ls);
    lua_settable(ls, -3);
    
    return 0;
}

static int cache_replace(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TUSERDATA); // should this be an instance too?

    const auto inst = *rbx::reflection::instances::get<void**>(ls, 1);
    
    if (!rbx::reflection::instances::get_instance_list(ls))
    {
        return 0;
    }
    
    lua_pushlightuserdata(ls, inst);
    lua_pushvalue(ls, 2);
    lua_settable(ls, -3);
    
    return 0;
}

static int cache_iscached(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);

    const auto inst = *rbx::reflection::instances::get<void**>(ls, 1);
    
    if (!rbx::reflection::instances::get_instance_list(ls))
    {
        return 0;
    }
    
    lua_pushlightuserdata(ls, inst);
    lua_gettable(ls, -2);

    lua_pushboolean(ls, !lua_isnil(ls, -1));
    
    return 1;
}

auto cache(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );

    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, cloneref, PH_O("cloneref"));
        add_member(ls, compareinstances, PH_O("compareinstances"));
        
        make_alias(ls, PH_O("cloneref"), { PH_O("clonereference"), PH_O("clone_reference") });
        make_alias(ls, PH_O("compareinstances"), { PH_O("compareinsts"), PH_O("compare_instances") });
    });
    
    make_lib(ls, PH_O("cache"), [=]( ) {
        add_member(ls, cache_invalidate, PH_O("invalidate"));
        add_member(ls, cache_replace, PH_O("replace"));
        add_member(ls, cache_iscached, PH_O("iscached"));
        
        make_alias(ls, PH_O("cloneref"), { PH_O("cloneref"), PH_O("clonereference"), PH_O("clone_reference") }, false);
        make_alias(ls, PH_O("compareinstances"), { PH_O("compareinsts"), PH_O("compare_instances") }, false);
        
        make_alias(ls, PH_O("invalidate"), { PH_O("cache_invalidate") }, true, false);
        make_alias(ls, PH_O("replace"), { PH_O("cache_replace") }, true, false);
        make_alias(ls, PH_O("iscached"), { PH_O("cache_iscached") }, true, false);
    });
}