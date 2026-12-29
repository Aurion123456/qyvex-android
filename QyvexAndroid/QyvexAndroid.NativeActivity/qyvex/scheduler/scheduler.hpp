#pragma once

#include "../../utilities/singleton.hpp"
#include <string>
#include <logcat.hpp>
#include "schedule_t.hpp"
#include "../script_execution.hpp"

namespace qyvex {
    class c_scheduler {
    private:
        std::mutex _m;
        bool mHandle_teleports;
        
        schedule_t<std::string> mScripts;
        schedule_t<std::pair<lua_State*, std::string>> mScripts_DiffVM;
        schedule_t<std::string> mTp_scripts;
        schedule_t<std::function<void()>> mYields;
        
    public:
        auto setup() -> void;
        
        auto push_autoexec() -> void;

        auto schedule(const std::string& script) -> void
        {
            const auto bytecode = script_execution::compile_script(script);
            mScripts.enqueue(bytecode);
            
            LOGD("enqueued script in normal queue ( %iu, bytecode size %iu )", script.size(), bytecode.size());
        }
        
        auto schedule(lua_State* L, const std::string& script) -> void
        {
            const auto bytecode = script_execution::compile_script(script);
            mScripts_DiffVM.enqueue({ L, bytecode });
            
            LOGD("enqueued script in normal queue with different VM ( %p %iu, bytecode size %iu )", L, script.size(), bytecode.size());
        }
        
        auto schedule(std::function<void()> yield) -> void
        {
            mYields.enqueue(yield);
            
            LOGD("enqueued yield in yield queue");
        }
        
        auto clear_teleport_schedule() -> void
        {
            mTp_scripts.clear_queue();
        }
        
        auto teleport_schedule(const std::string& script) -> void
        {
            mTp_scripts.enqueue(script);
        }
    };

    inline const auto g_Scheduler = std::make_unique<c_scheduler>();
}