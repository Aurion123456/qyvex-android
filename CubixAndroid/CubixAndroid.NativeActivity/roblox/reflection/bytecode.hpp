#pragma once

#include <string>
#include <optional>
#include "instances.hpp"

namespace rbx::reflection::bytecode {
    struct shared_string_t
    {
        std::uint8_t pad_0[16];
        
        std::string str; // 16
    };
    
    struct protected_string_t
    {
        shared_string_t* source; // 0
        shared_string_t* bytecode; // 8
        std::uint8_t byte10; // 16
    };
    
    auto decompress_bytecode(const std::string& code) -> std::optional< std::string >;
    auto get_script_source(instances::Instance_t* script) -> std::optional< std::string >;
    auto get_script_bytecode(instances::Instance_t* script) -> std::optional< std::string >;
}