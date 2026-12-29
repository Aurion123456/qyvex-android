#include "../registry.hpp"
#include "include.hpp"

#include "../../scheduler/scheduler.hpp"

static int queue_on_teleport(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    size_t script_size;
    const auto script_cstr = luaL_checklstring(ls, 1, &script_size);
    
    auto script = std::string(script_cstr, script_size);
    qyvex::g_Scheduler->teleport_schedule( script );
    
    return 0;
}

static int clear_teleport_queue(lua_State*)
{
    LOG_FUNC_CALL( );
    
    qyvex::g_Scheduler->clear_teleport_schedule();
    return 0;
}

auto teleports(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, queue_on_teleport, PH_O("queue_on_teleport"));
        add_member(ls, clear_teleport_queue, PH_O("clear_teleport_queue"));
        
        make_alias(ls, PH_O("queue_on_teleport"), { PH_O("queueonteleport") });
        make_alias(ls, PH_O("clear_teleport_queue"), { PH_O("clearteleportqueue") });
    });
}