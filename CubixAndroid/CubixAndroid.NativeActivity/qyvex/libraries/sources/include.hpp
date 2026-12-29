#pragma once

#include <lua.h>
#include <lualib.h>
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>

// Below this line are declarations for exposed functions for uses in other files and the declarations for registry functions.
auto qyvex_lib(lua_State* ls) -> void;
auto http(lua_State* ls) -> void;
auto metamethods(lua_State* ls) -> void;
auto threads(lua_State* ls) -> void;
auto closures(lua_State* ls) -> void;
auto metatables(lua_State* ls) -> void;
auto filesys(lua_State* ls) -> void;
auto misc(lua_State* ls) -> void;
auto teleports(lua_State* ls) -> void;
auto cache(lua_State* ls) -> void;
auto scripts(lua_State* ls) -> void;
auto reflection(lua_State* ls) -> void;
auto debug(lua_State* ls) -> void;
auto websockets(lua_State* ls) -> void;
auto crypt(lua_State* ls) -> void;
auto input(lua_State* ls) -> void;
auto user_lib(lua_State* ls) -> void;
auto syn(lua_State* ls) -> void;
auto connections(lua_State* ls) -> void;
auto memorystats(lua_State* ls) -> void;
auto bit(lua_State* ls) -> void;
auto actors(lua_State* ls) -> void;

// aliases should be registered in the same funcs for their libs after the members, unless theyre compatibility such as syn lib for example.
// if thats the case, register them after the libs

auto HttpGetAsync(lua_State* ls) -> int; // defined in http.cpp
auto HttpPostAsync(lua_State* ls) -> int; // defined in http.cpp
auto GetObjects(lua_State* ls) -> int; // defined in qyvex.cpp
auto gethwid(lua_State* ls) -> int; // defined in user.cpp
auto schedule_script(lua_State* ls) -> int; // defined in qyvex.cpp