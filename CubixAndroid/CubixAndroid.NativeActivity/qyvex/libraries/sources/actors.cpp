#include "include.hpp"
#include "../registry.hpp"
#include "../../../roblox/reflection/instances.hpp"
#include "../../../roblox/reflection/functions.hpp"
#include "../../../roblox/security/security.hpp"
#include "../../../roblox/api/functions.hpp"
#include "../../scheduler/scheduler.hpp"
#include "../../environment.hpp"
#include <lstate.h>
#include <lgc.h>
#include <unordered_map>

static int getluastate(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);

    const auto inst_slot = rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto inst = inst_slot ? *inst_slot : nullptr;
    if (!inst)
        luaL_error(ls, "%s", PH_O("Failed to get an Instance!"));
    lua_State* thread{ nullptr };

    if ( inst->isA(PH_O("Script")) )
    {
        int identity = rbx::security::LocalScript;
        const auto shared_context = rbx::security::get_script_context(ls);
        if (!rbx::api::functions::decrypt_lua_vm || !shared_context)
            luaL_error(ls, "%s", PH_O("Failed to resolve Lua state (FILL)"));
        int64_t scr = inst->cast<int64_t>();

        thread = rbx::api::functions::decrypt_lua_vm(shared_context, &identity, &scr);
    }
    else if ( inst->isA(PH_O("Actor")) )
    {
        // we need to make a fake inst
        auto inst_scr = *rbx::reflection::instances::create<rbx::reflection::instances::Instance_t**>(ls, PH_O("LocalScript"));
        if (!inst_scr)
        {
            luaL_error(ls, PH_O("Failed to create a LocalScript!"));
        }

        inst_scr->Parent = inst;

        int identity = rbx::security::LocalScript;
        const auto shared_context = rbx::security::get_script_context(ls);
        if (!rbx::api::functions::decrypt_lua_vm || !shared_context)
            luaL_error(ls, "%s", PH_O("Failed to resolve Lua state (FILL)"));
        int64_t scr = inst_scr->cast<int64_t>();

        thread = rbx::api::functions::decrypt_lua_vm(shared_context, &identity, &scr);

        // destroy local script as its no longe used
        lua_getfield(ls, -1, PH_O("Destroy"));
        {
            lua_pushvalue(ls, -2);
        }
        lua_call(ls, 1, 0);
    }
    else
    {
        luaL_typeerror(ls, 1, PH_O("Expected an Actor or Inheritant of Script."));
    }

    if (!thread)
    {
        luaL_error(ls, PH_O("Failed to get Lua Thread for Actor."));
    }

    // you cant xOp in diff vms, so we have to do it like this
    luaC_threadbarrier(ls) setthvalue(ls, ls->top, thread) ls->top++;
    return 1;
}

std::unordered_map<rbx::reflection::instances::Instance_t*, lua_State*> cached_actors;

// were gonna store our actor in the globals to pull out our exec thread
static int actor_getgenv(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_getglobal(ls, PH_O("__ACTOR"));
    const auto actor = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, -1);
    lua_pop(ls, 1);
    
    const auto camap = cached_actors.find(actor);
    if (camap == cached_actors.end())
    {
        luaL_error(ls, PH_O("Uh, this shouldn't happen but an actor exclusive function was called without an actor./n Please report this in bugs and send the script you used."));
    }
    
    const auto exec_actor_thread = camap->second;
    lua_pushvalue(exec_actor_thread, LUA_GLOBALSINDEX);
    lua_xmove(exec_actor_thread, ls, 1);
    return 1;
}

static int actor_getrenv(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto actor_thread = lua_mainthread(ls);
    lua_pushvalue(actor_thread, LUA_GLOBALSINDEX);
    lua_xmove(actor_thread, ls, 1);
    return 1;
}

auto create_actor_exec_thread(lua_State* actor_vm) -> lua_State*
{
    if (!actor_vm)
        return nullptr;
    const auto actor_thread = lua_newthread(actor_vm);
    const auto actor_ref = lua_ref(actor_vm, -1);
    lua_pop(actor_vm, 1);
    if (!actor_thread || actor_ref < 0)
    {
        LOGE("Failed to create actor thread (lua_newthread/lua_ref FILL)");
        return nullptr;
    }

    if (qyvex::g_Environment)
        qyvex::g_Environment->track_thread(actor_thread);
    rbx::security::set_identity(actor_thread, rbx::security::Replicator);
    
    // theres a few libs we wanna exclude hence why a separate function.
    const auto register_for_actor = ([](lua_State* ls)
    {
        threads( ls ); // we gotta overwrite getgenv, getrenv with our own implementations
        {
            managers::closures::pushcclosure(ls, actor_getgenv, PH_O("getgenv"), 0, nullptr);
            lua_setglobal(ls, PH_O("getgenv"));
            
            managers::closures::pushcclosure(ls, actor_getrenv, PH_O("getrenv"), 0, nullptr);
            lua_setglobal(ls, PH_O("getrenv"));
        }
        
        closures( ls );
        cache( ls );
        misc( ls );
        filesys( ls );
        reflection( ls );
        http( ls );
        websockets( ls );
        crypt( ls );
        input( ls );
        metatables( ls );
        scripts( ls );
        teleports( ls );
        user_lib( ls );
        syn( ls );
        connections( ls );
        memorystats( ls );
        bit( ls );
        actors( ls );
    });
    
    register_for_actor(actor_thread);
    return actor_thread;
}

static int run_on_actor(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);

    const auto actor_slot = rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    auto actor = actor_slot ? *actor_slot : nullptr;
    if (!actor)
        luaL_error(ls, "%s", PH_O("Failed to get Actor Instance!"));
    
    size_t script_size;
    const auto script_cstr = luaL_checklstring(ls, 2, &script_size);
    auto script = std::string(script_cstr, script_size);
    lua_remove(ls, 2);
    lua_remove(ls, 1);
    
    const auto nargs = lua_gettop(ls);
    
    if (!actor->isA(PH_O("Actor")))
    {
        luaL_typeerror(ls, 1, PH_O("Expected an Actor!"));
    }
    
    const auto shared_context = rbx::security::get_script_context(ls);
    lua_State* actor_thread{ nullptr };
    
    const auto camap = cached_actors.find(actor);
    if (camap == cached_actors.end())
    {
        if (!shared_context || !rbx::api::functions::decrypt_lua_vm)
            luaL_error(ls, "%s", PH_O("Failed to resolve actor Lua state (FILL)"));

        // we need to make a fake inst
        auto inst_scr = *rbx::reflection::instances::create<rbx::reflection::instances::Instance_t**>(ls, PH_O("LocalScript"));
        if (!inst_scr)
        {
            luaL_error(ls, PH_O("Failed to create a LocalScript!"));
        }
    
        inst_scr->Parent = actor;
    
        int identity = rbx::security::LocalScript;
        int64_t scr = inst_scr->cast<int64_t>();
    
        const auto actor_vm = rbx::api::functions::decrypt_lua_vm(shared_context, &identity, &scr);
        if (!actor_vm)
        {
            luaL_error(ls, "%s", PH_O("Failed to get actor VM (FILL)"));
        }
    
        // destroy local script as its no longe used
        lua_getfield(ls, -1, PH_O("Destroy"));
        {
            lua_pushvalue(ls, -2);
        }
        lua_call(ls, 1, 0);
        
        actor_thread = create_actor_exec_thread(actor_vm);
        if (!actor_thread)
        {
            luaL_error(ls, "%s", PH_O("Failed to create actor thread (FILL)"));
        }
        cached_actors.insert({ actor, actor_thread });
        
        if (!rbx::reflection::functions::pushNewObject)
            luaL_error(ls, "%s", PH_O("pushNewObject unresolved (FILL)"));
        rbx::reflection::functions::pushNewObject(actor_thread, &actor);
        lua_setglobal(actor_thread, PH_O("__ACTOR"));
    }
    else
    {
        actor_thread = camap->second;
    }
    
    //qyvex::g_Scheduler->schedule(actor_thread, script);
    const auto bytecode = qyvex::script_execution::compile_script(script);
    const auto [error_raised, error] = qyvex::script_execution::load_bytecode(actor_thread, bytecode, "", false);
    if (error_raised)
    {
        if (rbx::api::functions::std_out)
            rbx::api::functions::std_out(rbx::warn, "%s", error);
        else
            LOGE("%s", error ? error : "actor execution error");
    }
    
    // arguments
    for (auto i = 1; i <= nargs; i++)
    {
        qyvex::libraries::xpush_any(ls, actor_thread, i);
    }
    
    if (!rbx::api::functions::scriptcontext_resume || !shared_context || !rbx::update::offsets::scriptctxt_inst)
        luaL_error(ls, "%s", PH_O("scriptcontext_resume unresolved (FILL)"));

    auto ltr = new rbx::live_thread_ref;
    {
        ltr->th = actor_thread;
    }

    rbx::api::functions::scriptcontext_resume(shared_context + rbx::update::offsets::scriptctxt_inst, &ltr, nargs, false, 0);
    
    return 0;
}

auto search_actors_recursive(lua_State* ls) -> void
{
    int idx = 1;
    lua_getglobal(ls, PH_O("game"));
    lua_getfield(ls, -1, PH_O("GetDescendants"));
    {
        lua_insert(ls, -2);
    }
    lua_call(ls, 1, 1);

    lua_pushnil(ls);
    while (lua_next(ls, -2))
    {
        auto child = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, -1);
        bool bPop = true;

        if (child->isA(PH_O("Actor")))
        {
            lua_getfield(ls, -1, PH_O("FindFirstChildOfClass"));
            {
                lua_pushvalue(ls, -2);
                lua_pushstring(ls, PH_O("LocalScript"));
            }
            lua_call(ls, 2, 1);

            const auto isnil = lua_isnoneornil(ls, -1); lua_pop(ls, 1);
            if (!isnil)
            { // active Actor
                bPop = false;
                lua_rawseti(ls, -4, idx++);
            }
        }
        
        if (bPop) lua_pop(ls, 1);
    }
    
    lua_pop(ls, 1); //pop descendants tbl
    /*
    const auto children = *reinterpret_cast<int64_t*>(inst->cast<int64_t>() + 80);

    auto it = *reinterpret_cast<int64_t*>(children);
    const auto end = *reinterpret_cast<int64_t*>(children + 8);
    while (it != end)
    {
        auto child = *reinterpret_cast<rbx::reflection::instances::Instance_t**>(it);

        if (child->isA(PH_O("Actor")))
        {
            auto scr = child->find_first_child_of_class(PH_O("Script"), true);
            if (!scr)
            { // inactive Actor.
                continue;
            }
            
            rbx::reflection::functions::pushNewObject(ls, &child);
            lua_rawseti(ls, -2, idx++);
        }
        
        search_actors_recursive(ls, child);

        it += 16;
    }*/
}

static int getactors(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_newtable(ls);
    {
        search_actors_recursive(ls);
    }
    
    return 1;
}

auto search_actor_states_recursive(lua_State* ls) -> void
{
    const auto shared_context = rbx::security::get_script_context(ls);
    if (!shared_context || !rbx::api::functions::decrypt_lua_vm)
    {
        LOGE("Actor state lookup unavailable (FILL)");
        return;
    }
    int identity = rbx::security::LocalScript;
    
    int idx = 1;
    lua_getglobal(ls, PH_O("game"));
    lua_getfield(ls, -1, PH_O("GetDescendants"));
    {
        lua_insert(ls, -2);
    }
    lua_call(ls, 1, 1);

    lua_pushnil(ls);
    while (lua_next(ls, -2))
    {
        auto child = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, -1);
        bool bPop = true;

        if (child->isA(PH_O("Actor")))
        {
            lua_getfield(ls, -1, PH_O("FindFirstChildOfClass"));
            {
                lua_pushvalue(ls, -2);
                lua_pushstring(ls, PH_O("LocalScript"));
            }
            lua_call(ls, 2, 1);

            const auto isnil = lua_isnoneornil(ls, -1);
            if (!isnil)
            { // active Actor
                bPop = false;
                
                auto scr_slot = rbx::reflection::instances::get<int64_t*>(ls, -1);
                const auto actor_vm = scr_slot ? rbx::api::functions::decrypt_lua_vm(shared_context, &identity, scr_slot) : nullptr;
                if (actor_vm)
                {
                    luaC_threadbarrier(ls) setthvalue(ls, ls->top, actor_vm) ls->top++;
                    lua_rawseti(ls, -6, idx++);
                }
                else
                {
                    lua_pop(ls, 1);
                }
            }
            
            lua_pop(ls, 1);
        }
        
        if (bPop) lua_pop(ls, 1);
    }
    
    lua_pop(ls, 1); //pop descendants tbl
    /*
    const auto children = inst->Children.get();
    for (const auto& child : *children)
    {
        if (child->isA(PH_O("Actor")))
        {
            auto scr = child->find_first_child_of_class(PH_O("Script"), true);
            if (!scr)
            { // inactive Actor.
                continue;
            }
            
            auto pscr = scr->cast<int64_t>();
            const auto actor_vm = rbx::api::functions::decrypt_lua_vm(shared_context, &identity, &pscr);
            
            luaC_threadbarrier(ls) setthvalue(ls, ls->top, actor_vm) ls->top++;
            lua_rawseti(ls, -2, idx++);
        }
        
        search_actor_states_recursive(ls, child.get());
    }*/
}

static int getactorstates(lua_State* ls)
{
    LOG_FUNC_CALL( );

    lua_newtable(ls);

    lua_pushcfunction(ls, getluastate, nullptr);

    lua_pushcfunction(ls, getactors, nullptr);
    lua_call(ls, 0, 1);

    int idx = 1;
    {
        lua_pushnil(ls);
        while (lua_next(ls, -2))
        {
            lua_pushvalue(ls, -4);
            lua_pushvalue(ls, -2);
            lua_call(ls, 1, 1);

            if (lua_isthread(ls, -1))
            {
                lua_rawseti(ls, -6, idx++);
            }
            else
            {
                lua_pop(ls, 1);
            }
        }
        lua_pop(ls, 2); // pop getluastate
    }
    
    return 1;
}

static int getgamestate(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto rbx_state = qyvex::g_Environment->get_roblox_main( );
    if (!rbx_state)
    {
        lua_pushnil(ls);
        return 1;
    }
    
    lua_pushthread(rbx_state);
    lua_xmove(rbx_state, ls, 1);
    
    return 1;
}

int id_counter = 0;
std::unordered_map<int, rbx::reflection::instances::Instance_t**> communication_channels;
static int get_comm_channel(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TNUMBER);
    
    const auto id = luaL_checkinteger(ls, 1);
    const auto ccmap = communication_channels.find(id);
    if (ccmap == communication_channels.end())
    {
        lua_pushnil(ls);
        return 1;
    }
    
    const auto channel = ccmap->second;
    if (!rbx::reflection::functions::pushNewObject)
    {
        lua_pushnil(ls);
        return 1;
    }
    rbx::reflection::functions::pushNewObject(ls, channel);
    
    return 1;
}

static int create_comm_channel(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushinteger(ls, id_counter);
    const auto event = rbx::reflection::instances::create<rbx::reflection::instances::Instance_t**>(ls, PH_O("BindableEvent"));
    
    communication_channels.insert({ id_counter++, event });
    return 2;
}

int on_actor_created_ref;
static int on_actor_createdCallback(lua_State* ls)
{
    const auto descendant = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    if (descendant->isA(PH_O("Actor")))
    {
        lua_getref(ls, on_actor_created_ref);
        lua_getfield(ls, -1, PH_O("Fire"));
        {
            lua_pushvalue(ls, -2);
            lua_pushvalue(ls, 1);
        }
        lua_call(ls, 2, 0);
        lua_pop(ls, 1);
    }
    
    return 0;
}

auto actors(lua_State* ls) -> void
{
    LOG_FUNC_CALL();

    using namespace qyvex::libraries;

    make_lib(ls, nullptr, [=]() {
        add_member(ls, getluastate, PH_O("getluastate"));
        add_member(ls, run_on_actor, PH_O("run_on_actor"));
        add_member(ls, getactors, PH_O("getactors"));
        add_member(ls, getactorstates, PH_O("getactorstates"));
        add_member(ls, getgamestate, PH_O("getgamestate"));
        add_member(ls, get_comm_channel, PH_O("get_comm_channel"));
        add_member(ls, create_comm_channel, PH_O("create_comm_channel"));
        
        // on_actor_created
        auto ejnd = rbx::reflection::instances::create<int64_t>(ls, PH_O("BindableEvent"));
        on_actor_created_ref = lua_ref(ls, -1);
        lua_setglobal(ls, PH_O("on_actor_created"));
        
        lua_getglobal(ls, PH_O("game"));
        lua_getfield(ls, -1, PH_O("DescendantAdded"));
        lua_remove(ls, -2);
        lua_getfield(ls, -1, PH_O("Connect"));
        { // FIXME: this is a lua connection, should i make it an engine connection?
            lua_pushvalue(ls, -2);
            lua_pushcclosure(ls, on_actor_createdCallback, nullptr, 0);
        }
        lua_call(ls, 2, 0);
        lua_pop(ls, 1);
    });
    
    static std::once_flag kill_flag;
    std::call_once(kill_flag, [ ]( )
    {
        qyvex::g_Environment->on_death.add([ ]( )
        {
            LOG_FUNC_CALL( );
            
            id_counter = 0;
            communication_channels.clear( );
        });
    });
}