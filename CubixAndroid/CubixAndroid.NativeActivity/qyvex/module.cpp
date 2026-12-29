#include "module.hpp"

#include "../roblox/game.hpp"
#include "../roblox/update.hpp"
#include <logcat.hpp>
#include "../roblox/reflection/functions.hpp"
#include "environment.hpp"
#include "scheduler/scheduler.hpp"
#include "libraries/registry.hpp"

auto qyvex::c_module::setup() -> void
{
    LOG_FUNC_CALL();
    
    g_Scheduler->setup();
    libraries::g_Registry->setup();

    rbx::g_ScriptContext->onTeleport.add([this]() {
        LOGD("Teleported!");
        m_handle_teleports = true;
    });

    rbx::g_ScriptContext->on_service_provider.add([this](int64_t sc, int64_t oldProvider, int64_t newProvider)
    {
        if (!sc || !newProvider)
        {
            LOGW("no sc or newProv");
            return;
        }
        
        // FILL: get_datamodel_from_instance is unresolved (null) until android_dump has an entry.
        if (!rbx::reflection::functions::get_datamodel_from_instance)
        {
            LOGE("get_datamodel_from_instance unresolved (FILL)");
            return;
        }
        const auto dm = rbx::reflection::functions::get_datamodel_from_instance( sc );
        if (!dm)
        {
            LOGE("Failed to get DataModel!");
            return;
        }
        
        m_datamodel = dm;
        LOGI("Found DataModel: 0x%lX", dm);
        
        const auto placeid = rbx::game::get_placeid(m_datamodel);
        const auto net = rbx::game::get_networking(m_datamodel);
        
        LOGI("Placeid is %li", placeid);
        LOGI("Networking is %i", net);
        
        if (m_handle_teleports || (placeid > 0 && net != 3))
        {
            m_scriptcontext = sc;
            LOGI("Found ScriptContext: 0x%lX", sc);
            
            if (g_Environment->is_active())
            {
                g_Environment->kill();
            }
            
            g_Environment->start(m_scriptcontext);
        }
        else if (placeid <= 0)
        {
            LOGW("Placeid is 0.");
            
            if (g_Environment->is_active())
            {
                g_Environment->kill();
            }
        }
    });
}