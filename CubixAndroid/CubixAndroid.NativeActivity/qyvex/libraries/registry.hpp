#pragma once

#include "../../utilities/singleton.hpp"
#include <lua.h>
#include <lualib.h>
#include <functional>
#include <variant>
#include <list>
#include <oxorany/oxorany_include.h>
#include <logcat.hpp>
#include "../../managers/closures/closures.hpp"

namespace qyvex::libraries {
    class c_registry {
    private:
        bool registered;
        
    public:
        auto setup() -> void;
        auto is_registered() -> bool { return this->registered; }
        
        auto register_libraries(lua_State* ls) -> void;
    };
    
    inline const auto g_Registry = std::make_unique<c_registry>();

    auto make_alias(lua_State* ls, const char* key, std::list< const char* > aliases, bool is_alias_global = true, bool is_key_global = true) -> void;
    auto make_lib(lua_State* ls, const char* name, const std::function<void( )>& initializer, bool is_global = true) -> void;
    
    // register member to the table at the top of the stack
    template <lua_Type T = LUA_TFUNCTION> // we mostly register functions
    OXORANY_FORCEINLINE auto add_member(lua_State* ls, std::variant<lua_CFunction, int> member, const char* name) -> void
    {
        if ( !lua_istable(ls, -1) )
        {
            LOGE("add_member: table not found at the top of the stack");
            luaL_error(ls, "%s", PH_O("add_member: table not found at the top of the stack"));
        }
        
        bool was_readonly{ false };
        if ( lua_getreadonly(ls, -1) )
        {
            lua_setreadonly(ls, -1, false);
            was_readonly = true;
        }
        
        switch ( T )
        {
            case LUA_TNUMBER:
                lua_pushnumber(ls, std::get< int >( member ));
                break;
                
            case LUA_TFUNCTION:
                managers::closures::pushcclosure(ls, std::get< lua_CFunction >( member ), name, 0, nullptr);
                break;
                
            default:
                luaL_error(ls, PH_O("add_member: unsupported type %i"), T);
        }
        
        lua_setfield(ls, -2, name);
        
        if ( was_readonly ) lua_setreadonly(ls, -1, true);
    }
    
    auto xpush_any(lua_State* from, lua_State* to, int from_idx) -> void;
}