#include "include.hpp"
#include "../registry.hpp"
#include "../../../roblox/game.hpp"
#include "../../../roblox/reflection/instances.hpp"

static int memstats_cache(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto tag = luaL_checkstring(ls, 1);
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("Stats")))
    {
        luaL_error(ls, "%s", PH_O("Failed to get Stats!"));
    }
    
    lua_getfield(ls, -1, PH_O("GetMemoryUsageMbForTag"));
    {
        lua_pushvalue(ls, -2);
        
        // Enum
        lua_getglobal(ls, PH_O("Enum"));
        lua_getfield(ls, -1, PH_O("DeveloperMemoryTag"));
        lua_remove(ls, -2);
        lua_getfield(ls, -1, tag);
        lua_remove(ls, -2);
    }
    lua_call(ls, 2, 1);
    
    if (lua_isnumber(ls, -1))
    {
        const auto cache_value = lua_tonumber(ls, -1);
        rbx::memstats::cache(tag, cache_value);
    }
    else
    {
        luaL_error(ls, "%s", PH_O("Not a number returned by GetMemUsage"));
    }
    
    return 0;
}

static int memstats_restore(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto tag = luaL_checkstring(ls, 1);
    
    rbx::memstats::restore(tag);
    
    return 0;
}

auto memorystats(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );

    using namespace qyvex::libraries;
    
    make_lib(ls, PH_O("memorystats"), [=]( ) {
        add_member(ls, memstats_cache, PH_O("cache"));
        add_member(ls, memstats_restore, PH_O("restore"));
        
    });
}