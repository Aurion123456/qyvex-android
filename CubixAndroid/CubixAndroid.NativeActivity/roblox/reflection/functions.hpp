#pragma once

#include <cstdint>
#include <lua.h>
#include "instances.hpp"
#include "bytecode.hpp"

// Reflection Functions
namespace rbx::reflection::functions {
    auto setup() -> void;
    
    namespace func_types {
        using get_datamodel_from_instance_t = std::int64_t(*)(std::int64_t inst);
        using pushNewObject_t = std::int64_t(*)(lua_State* L, instances::Instance_t** inst);
        using clickdtc_mouseclick_t = std::int64_t(*)(std::int64_t detector, float distance, std::int64_t player);
        using clickdtc_mousehoverleave_t = std::int64_t(*)(std::int64_t detector, std::int64_t player);
        using fire_proximity_prompt_t = std::int64_t(*)(std::int64_t prompt);
        using fire_touch_interest_t = std::int64_t(*)(std::int64_t world, int64_t primitive_a, int64_t primitive_b, bool untouch, int);
        using getscriptidtype_t = std::int64_t(*)(std::string* scriptid);
    }
        
    inline func_types::get_datamodel_from_instance_t get_datamodel_from_instance = nullptr;
    inline func_types::pushNewObject_t pushNewObject = nullptr;
    inline func_types::clickdtc_mouseclick_t clickdtc_mouseclick = nullptr;
    inline func_types::clickdtc_mousehoverleave_t clickdtc_mousehoverleave = nullptr;
    inline func_types::fire_proximity_prompt_t fire_proximity_prompt = nullptr;
    inline func_types::fire_touch_interest_t fire_touch_interest = nullptr;
    inline func_types::getscriptidtype_t getscriptidtype = nullptr;
}