#pragma once

#include <cstdint>
#include <lua.h>
#include "../classes.hpp"

namespace rbx::api {
    auto setup() -> void;

    namespace functions {
        namespace func_types {
            using decrypt_lua_vm_t = lua_State*(*)(std::int64_t sc, int* identity_info, int64_t* thread_script);
            using setthreadcontext_t = std::uint64_t(*)(lua_State* L);
            using getthreadcontext_t = int64_t(*)();
            using sandboxthreadandsetidentity_t = std::int64_t(*)(lua_State* L, int* identity_info, int64_t sandbox_script);
            using scriptcontext_resume_t = std::int64_t(*)(std::int64_t scriptcontext_inst, live_thread_ref** threadref, int nargs, bool a4, int a5);
            using std_out_t = std::int64_t(*)(out_type type, const char* fmt, ...);
            using getfflag_t = std::int64_t(*)(const std::string& flagname, std::string& returnvalue, int a3);
            using setfflag_t = std::int64_t(*)(const std::string& flagname, const std::string& value, int a3, int a4, int a5);
            using create_proto_capabilities_t = int64_t(*)(int64_t sc, int64_t capabilities);
            using rbxluauload_t = int(*)(lua_State* L, const char* chunkname, const char* data, size_t size, int env);
        }
        
        inline func_types::decrypt_lua_vm_t decrypt_lua_vm = nullptr;
        inline func_types::setthreadcontext_t setthreadcontext = nullptr;
        inline func_types::getthreadcontext_t getthreadcontext = nullptr;
        inline func_types::sandboxthreadandsetidentity_t sandboxthreadandsetidentity = nullptr;
        inline func_types::scriptcontext_resume_t scriptcontext_resume = nullptr;
        inline func_types::std_out_t std_out = nullptr;
        inline func_types::getfflag_t flog_getvalue = nullptr;
        inline func_types::setfflag_t flog_setvalue = nullptr;
        inline func_types::create_proto_capabilities_t create_proto_capabilities = nullptr;
        inline func_types::rbxluauload_t rbx_luau_load = nullptr;
        
        auto get_lua_vm(std::int64_t scriptcontext) -> lua_State*;
    }
}