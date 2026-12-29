#pragma once

#include "../utilities/singleton.hpp"
#include "../utilities/event.hpp"
#include <cstdint>
#include <lua.h>
#include "../roblox/reflection/instances.hpp"
#include <map>
#include <mutex>
#include <unordered_set>

namespace qyvex {
    class c_environment {
        private:
        lua_State* rbx_main;
        lua_State* sandbox_main;
        int sandbox_main_ref;
        mutable std::mutex tracked_threads_mutex;
        std::unordered_set<lua_State*> tracked_threads;
        
        int64_t sandbox_script_u;
        rbx::reflection::instances::Instance_t* sandbox_script;
        int sandbox_script_ref;
        
        using property_scriptable_t = std::map< std::string, bool >;
        
        // scriptable_map[instance] : { property_name : is_scriptable }
        std::map< std::int64_t, property_scriptable_t > scriptable_map;
        
        bool active;
        
        public:
        utilities::event_t< void() > on_start, on_death;
        
        auto is_active() -> bool { return this->active; }

        auto get_roblox_main() -> lua_State* { return this->rbx_main; }
        auto get_sandbox_main() -> lua_State* { return this->sandbox_main; }
        auto get_sandbox_script() -> rbx::reflection::instances::Instance_t* { return this->sandbox_script; }
        auto get_sandbox_script_u() -> int64_t { return this->sandbox_script_u; }
        
        auto is_qyvex_thread(lua_State* th) -> bool;
        auto track_thread(lua_State* th) -> void;
        auto untrack_thread(lua_State* th) -> void;

        auto start(std::int64_t scriptcontext) -> void;
        auto kill() -> void;
        
        auto scriptable_map_getprops(std::int64_t inst) -> property_scriptable_t
        {
            const auto props = scriptable_map.find(inst);
            if ( props == scriptable_map.end( ) )
            {
                scriptable_map[inst] = { };
                return scriptable_map.find(inst)->second;
            }
            
            return props->second;
        }

        auto scriptable_map_setprop(std::int64_t inst, const std::string& name, bool scriptable) -> void
        {
            const auto props = scriptable_map.find(inst);
            if (props == scriptable_map.end()) {
                scriptable_map[inst] = {};
            }
            scriptable_map[inst][name] = scriptable;
        }
    };

    inline const auto g_Environment = std::make_unique<c_environment>();
}