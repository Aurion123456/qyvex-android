#pragma once

#include "../../roblox/classes.hpp"
#include <unordered_map>

namespace qyvex::lua_objects {
    // We only want one instance of this.
    inline std::unordered_map<rbx::slot_t*, int64_t> NodeMap;

    class RBXConnection_t {
    private:
        rbx::slot_t* node;
        int64_t sig;
        rbx::live_thread_ref* func_ref;
        
    public:
        RBXConnection_t(rbx::slot_t* node) : node(node), sig(node->sig)
        {
            if (node->storage && (node->storage->func_ref != nullptr))
            {
                func_ref = node->storage->func_ref;
            }
        }
        
        auto get_function_ref() -> int { return func_ref->ref_id; }
        auto get_thread_ref() -> int { return func_ref->thread_id; }
        auto get_luathread() -> lua_State* { return func_ref->th; }
        auto get_node() -> rbx::slot_t* { return this->node; }
        
        auto is_enabled() -> bool { return node->sig != NULL; }
        
        auto disable() -> void
        {
            if (!NodeMap[node])
            {
                NodeMap[node] = node->sig;
            }
            node->sig = NULL;
        }
        
        auto enable() -> void
        {
            if (!node->sig)
            { // dont wanna fuck up here
                node->sig = NodeMap[node];
            }
        }
    };
}