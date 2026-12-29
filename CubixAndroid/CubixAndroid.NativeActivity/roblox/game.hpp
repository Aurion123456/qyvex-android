#pragma once

#include "../utilities/singleton.hpp"
#include "../utilities/event.hpp"
#include "update.hpp"
#include <string>
#include "classes.hpp"

namespace rbx {
    class c_scriptcontext {
    public:
        utilities::event_t< void(std::int64_t sc, int64_t oldProvider, int64_t newProvider) > on_service_provider;
        utilities::event_t< void(std::int64_t sc) > resumeWaitingScripts;
        utilities::event_t< void( ) > onTeleport;
    };
    
    inline const auto g_ScriptContext = std::make_unique<c_scriptcontext>();

    namespace game {
        auto get_placeid(int64_t dm) -> int64_t;
        auto get_jobid(int64_t dm) -> std::string;
        auto get_networking(int64_t dm) -> int;
    }
    
    namespace memstats {
        auto cache(const std::string& tag, float value) -> void;
        auto restore(const std::string& tag) -> void;
        auto get_cached(rbx::DeveloperMemoryTag tag) -> float;
    }
}
