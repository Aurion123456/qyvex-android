#include "scheduler.hpp"
#include "../environment.hpp"
#include "../../roblox/game.hpp"
#include "../../roblox/classes.hpp"
#include "../../roblox/api/functions.hpp"
#include "../libraries/registry.hpp"
#include "../scripts/lua_ui.hpp"
#include "../scripts/thankstabledrawlib.hpp"
#include "../scripts/smallsecuritycheck.hpp"
#include "../../managers/files/files.hpp"

auto qyvex::c_scheduler::push_autoexec() -> void
{
    // Run auto exec
    const auto autoexec_path = managers::files::get_autoexec_path( );
    const auto file_list = managers::files::list_files(autoexec_path);
    
    for ( const auto& file_name : file_list )
    {
        const auto file_path = autoexec_path + "/" + file_name;
        const auto [contents, ret_code] = managers::files::read_file(file_path);
        if (ret_code != managers::files::Ok)
        {
            // This shouldn't really happen under normal conditions, hence wtf
            if (ret_code == managers::files::No_Exist)
            {
                LOGE(PH_O("Uh what. Autoexec file '%s' doesnt exist??"), file_name.c_str( ));
                continue;
            }
            
            if (ret_code == managers::files::Cant_Open)
            {
                LOGE(PH_O("Cant open file a file in autoexec... the fuck? File %s"), file_name.c_str( ));
                continue;
            }
        }
        
        // push to script scheduler each script so they are ran
        this->schedule(contents);
    }
}

auto qyvex::c_scheduler::setup() -> void
{
    LOG_FUNC_CALL();
    
    g_Environment->on_death.add([this]() {
        mScripts.clear_queue();
        
        if (!mHandle_teleports)
        {
            LOGD("Clearing teleport queue as we didn't teleport.");
            mTp_scripts.clear_queue();
        }
    });

    g_Environment->on_start.add([this]() {
        // Schedule, ui, init and teleports
        schedule(test_lua_ui);
        schedule(thankstabledrawlib);
        schedule(securitycheck);
        push_autoexec();
        
        if (mHandle_teleports)
        {
            mHandle_teleports = false;
            
            while (!mTp_scripts.empty())
            {
                const auto tp_scr = mTp_scripts.dequeue();
                schedule(tp_scr);
            }
            
            LOGD("Handled Teleport Queue!");
        }
    });
    
    rbx::g_ScriptContext->onTeleport.add([this]( ) {
        LOGD("Teleported!");
        mHandle_teleports = true;
    });
    
    rbx::g_ScriptContext->resumeWaitingScripts.add([this](int64_t whsj) {
        _m.lock();
        
        if (g_Environment->is_active() && libraries::g_Registry->is_registered())
        {
            if (!mScripts.empty())
            {
                const auto bytecode = mScripts.dequeue();
                if (!bytecode.empty())
                {
                    const auto [error_raised, error] = script_execution::load_bytecode(g_Environment->get_sandbox_main(), bytecode, "", true);
                    if (error_raised)
                    {
                        if (rbx::api::functions::std_out)
                            rbx::api::functions::std_out(rbx::warn, "%s", error);
                        else
                            LOGE("%s", error ? error : "script scheduler error");
                    }
                    
                    LOGD("Ran a script from script scheduler.");
                }
            }
            
            if (!mScripts_DiffVM.empty())
            {
                const auto [VM, bytecode] = mScripts_DiffVM.dequeue();
                if (!bytecode.empty() && VM)
                {
                    const auto [error_raised, error] = script_execution::load_bytecode(VM, bytecode, "", true);
                    if (error_raised)
                    {
                        if (rbx::api::functions::std_out)
                            rbx::api::functions::std_out(rbx::warn, "%s", error);
                        else
                            LOGE("%s", error ? error : "script scheduler error");
                    }
                    
                    LOGD("Ran a script from script scheduler.");
                }
            }
            
            if (!mYields.empty())
            {
                const auto pending_yield = mYields.dequeue( );
                pending_yield();
                
                LOGD("Resumed a yield from yield scheduler.");
            }
        }

        _m.unlock();
    });
}