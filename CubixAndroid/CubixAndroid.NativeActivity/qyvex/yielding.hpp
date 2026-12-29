#pragma once

#include <functional>
#include <lua.h>

namespace qyvex::yielding {
    using yielded_t = std::function< int( lua_State* ) >;
    
    auto begin_yield(lua_State* ls, const std::function<yielded_t( )>& yielding_closure) -> int;
    auto resume_error(lua_State* L, const char* fmt, ...) -> void;
}