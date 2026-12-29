#include "types.hpp"
#include <oxorany/oxorany_include.h>
#include "instances.hpp"
#include <lualib.h>
#include <sstream>

auto rbx::reflection::types::get_lua_type(lua_State* ls, int idx) -> std::string
{
    //LOG_FUNC_CALL();
    
    auto top = lua_gettop(ls);
    if (!lua_isuserdata(ls, idx) || !lua_getmetatable(ls, idx)) return "";

    if (lua_getfield(ls, -1, PH_O("__type")) == LUA_TSTRING)
    {
        const auto result = lua_tostring(ls, -1);
        lua_settop(ls, top);

        return result;
    }

    lua_settop(ls, top);
    return "";
}

auto rbx::reflection::types::get_class_name(lua_State* ls, int idx) -> std::string
{
    //LOG_FUNC_CALL();
    
    const auto slot = instances::get<instances::Instance_t**>(ls, idx);
    const auto inst = slot ? *slot : nullptr;
    if (!inst || !inst->class_descriptor)
        return "";
    return inst->class_descriptor->name;
}

auto rbx::reflection::types::is_descendant_of_service(lua_State* ls, int idx, std::string_view service_name) -> bool
{
    check_lua_type(ls, idx, PH_O("Instance"));

    bool result = false;
    int top_adjust = -2;

    if (lua_getfield(ls, idx, PH_O("IsDescendantOf")) == LUA_TFUNCTION)
    {
        lua_pushvalue(ls, idx - 1);

        if (instances::get_service<instances::Instance_t**>(ls, service_name) != nullptr) // service, self, IsDescendantOf, self
        {
            lua_call(ls, 2, 1);
            if (lua_isboolean(ls, -1))
            {
                // bool, self
                result = lua_toboolean(ls, -1);
            }
        }
        else
        {
            // self, IsDescendantOf, self
            top_adjust = -3;
        }
    }

    lua_settop(ls, top_adjust);
    return result;
}

auto rbx::reflection::types::check_lua_type(lua_State* ls, int idx, std::string_view type) -> void
{
    //LOG_FUNC_CALL();
    
    const auto tt = get_lua_type(ls, idx);
    if (type == tt)
    {
        return;
    }

    std::stringstream ss;
    ss << PH_O("Expected userdata<") << type << PH_O(">, got userdata<") << tt << PH_O(">!");
    luaL_argerror(ls, idx, ss.str().data());
}

auto rbx::reflection::types::check_class_name(lua_State* ls, int idx, std::string_view name) -> void
{
    //LOG_FUNC_CALL();
    
    const auto tt = get_class_name(ls, idx);
    if (name == tt)
    {
        return;
    }

    std::stringstream ss;
    ss << PH_O("Expected Instance<") << name << PH_O(">, got Instance<") << tt << PH_O(">!");
    luaL_argerror(ls, idx, ss.str().data());
}