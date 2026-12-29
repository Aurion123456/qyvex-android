#pragma once

#include <cstdint>
#include <config.hpp>

namespace utilities::memory {
	auto get_lib_base(const char* const name) -> int64_t;
	auto is_lib_loaded(const char* const name) -> bool;
	auto wait_for_lib(const char* const name) -> void;
	
	// Unresolved (zero) RVAs fail closed to nullptr instead of returning base+0.
	template<typename T>
	auto get_rbx_obj(int64_t addr)
	{
		if (addr == 0)
			return T{};
		static auto base = config::roblox_base ? config::roblox_base : get_lib_base(config::roblox_lib);
		const auto obj_addr = base + addr;
        
		return reinterpret_cast<T>(obj_addr);
	}

	template<class T = int64_t> // used for addresses too
	auto get_rbx_func(int64_t addr)
	{
		if (addr == 0)
			return T{};
		static auto base = config::roblox_base ? config::roblox_base : get_lib_base(config::roblox_lib);
		const auto func_addr = base + addr;
        
		return reinterpret_cast<T>(func_addr);
	}
}