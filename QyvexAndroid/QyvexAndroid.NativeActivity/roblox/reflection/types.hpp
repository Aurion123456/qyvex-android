#pragma once

#include <lua.h>
#include <string>

namespace rbx::reflection::types {
	auto get_lua_type(lua_State* ls, int idx) -> std::string;
	auto get_class_name(lua_State* ls, int idx) -> std::string;
	auto is_descendant_of_service(lua_State* ls, int idx, std::string_view service_name) -> bool;

	auto check_lua_type(lua_State* ls, int idx, std::string_view type) -> void;
	auto check_class_name(lua_State* ls, int idx, std::string_view name) -> void;
}