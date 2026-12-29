#pragma once

#include <lua.h>
#include <string>
#include <tuple>
#include <Luau/Compiler.h>
#include <Luau/BytecodeBuilder.h>
#include <Luau/BytecodeUtils.h>

namespace qyvex::script_execution {
    class bytecode_encoder_t : public Luau::BytecodeEncoder {
        inline void encode(uint32_t* data, size_t count) override
        {
            for (auto i = 0u; i < count; )
            {
                auto& opcode = *reinterpret_cast<uint8_t*>(data + i);
                i += Luau::getOpLength(LuauOpcode(opcode));
                opcode *= 227;
            }
        }
    };

    // compile a luau script to luau byte code encoded with the above enc
    auto compile_script(const std::string& script) -> std::string;

    // load byte code, returns a tuple with error str as second arg if any
    auto load_bytecode(lua_State* L, const std::string& byte_code, std::string_view chunk_name, bool should_run, int env = 0) -> std::tuple<bool, const char*>; // <error_raised, error_str>
}