#include "include.hpp"
#include "../registry.hpp"
#include <unordered_map>
#include "../../../roblox/reflection/instances.hpp"
#include "../../../roblox/reflection/functions.hpp"
#include "../../environment.hpp"
#include <mutex>

std::unordered_map< rbx::reflection::instances::Instance_t*, rbx::reflection::instances::Instance_t** > redirections = { };

static int protect_gui(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto target = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    
    lua_getfield(ls, 1, PH_O("Parent"));
    if (lua_isuserdata(ls, -1))
    {
        redirections[target] = rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, -1);
    }

    lua_getglobal(ls, PH_O("gethui"));
    lua_call(ls, 0, 1);
    lua_setfield(ls, 1, PH_O("Parent"));
    
    return 0;
}

static int unprotect_gui(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto target = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    
    if ( const auto ud = redirections[ target ]; ud != nullptr )
    {
        rbx::reflection::functions::pushNewObject(ls, ud);
        lua_setfield(ls, 1, PH_O("Parent"));
        
        redirections[ target ] = nullptr;
    }
    
    return 0;
}

static int is_beta(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushboolean(ls, false);
    return 1;
}

auto syn(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, PH_O("syn"), [=]( ) {
        add_member(ls, protect_gui, PH_O("protect_gui"));
        add_member(ls, unprotect_gui, PH_O("unprotect_gui"));
        add_member(ls, is_beta, PH_O("is_beta"));
        
        make_alias(ls, PH_O("queue_on_teleport"), { PH_O("queue_on_teleport") }, false);
        make_alias(ls, PH_O("clear_teleport_queue"), { PH_O("clear_teleport_queue") }, false);
        make_alias(ls, PH_O("request"), { PH_O("request") }, false);
        make_alias(ls, PH_O("getidentity"), { PH_O("get_thread_identity") }, false);
        make_alias(ls, PH_O("setidentity"), { PH_O("set_thread_identity") }, false);
        make_alias(ls, PH_O("setclipboard"), { PH_O("write_clipboard") }, false);
        
        make_alias(ls, PH_O("cache_invalidate"), { PH_O("cache_invalidate") }, false);
        make_alias(ls, PH_O("cache_replace"), { PH_O("cache_replace") }, false);
        make_alias(ls, PH_O("cache_iscached"), { PH_O("cache_iscached") }, false);
        
        make_alias(ls, PH_O("crypt"), { PH_O("crypt") }, false);
        make_alias(ls, PH_O("protect_gui"), { PH_O("protect_gui") }, true, false);
        make_alias(ls, PH_O("unprotect_gui"), { PH_O("unprotect_gui") }, true, false);
        make_alias(ls, PH_O("run_on_actor"), { PH_O("run_on_actor") }, false);
        make_alias(ls, PH_O("get_comm_channel"), { PH_O("get_comm_channel") }, false);
        make_alias(ls, PH_O("create_comm_channel"), { PH_O("create_comm_channel") }, false);
        make_alias(ls, PH_O("on_actor_created"), { PH_O("on_actor_created") }, false);
    });
    
    static std::once_flag kill_flag;
    std::call_once(kill_flag, [ ]( )
    {
        qyvex::g_Environment->on_death.add([ ]( )
        {
            LOG_FUNC_CALL( );
            
            redirections.clear( );
        });
    });
}