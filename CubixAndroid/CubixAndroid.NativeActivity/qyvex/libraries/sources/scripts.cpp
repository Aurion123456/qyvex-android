#include "../registry.hpp"
#include "include.hpp"

#include <vector>
#include "../../environment.hpp"
#include "../../../roblox/reflection/instances.hpp"
#include "../../../roblox/reflection/functions.hpp"
#include "../../../roblox/reflection/bytecode.hpp"
#include "../../../roblox/update.hpp"
#include "../../../roblox/api/functions.hpp"
#include "../../../roblox/security/security.hpp"
#include "../../../helpers/crypt/crypt.hpp"
#include "lstate.h"
#include <lmem.h>

auto get_threadscript(lua_State* ls) -> std::int64_t
{
    // FILL: ExtraSpace script weak_ptr (old +0x50) is not in the 2.750.0.2046
    // dump; fail closed instead of reading stale memory.
    (void)ls;
    return 0;
}

auto get_threadscript_ptr(lua_State* ls) -> std::int64_t
{
    // FILL: see get_threadscript; no verified address for the script slot.
    (void)ls;
    return 0;
}

static auto get_script_arg(lua_State* ls) -> rbx::reflection::instances::Instance_t*
{
    const auto slot = rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    if (!slot)
        luaL_error(ls, "%s", PH_O("Failed to get an Instance!"));
    const auto scr = *slot;
    if (!scr)
        luaL_error(ls, "%s", PH_O("Instance was null!"));
    return scr;
}

static int getscriptbytecode(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto scr = get_script_arg(ls);

    if (!(scr->isA(PH_O("LocalScript")) || scr->isA(PH_O("ModuleScript"))))
    {
        luaL_argerror(ls, 1, PH_O("LocalScript or ModuleScript"));
    }

    const auto compressed_bytecode = rbx::reflection::bytecode::get_script_bytecode(scr);
    if ( compressed_bytecode.has_value( ) )
    {
        const auto bytecode = rbx::reflection::bytecode::decompress_bytecode(compressed_bytecode.value( ));
        if ( bytecode.has_value( ) )
        {
            const auto str = bytecode.value( );
            lua_pushlstring(ls, str.data( ), str.size( ));
            return 1;
        }
    }
    
    luaL_argerror(ls, 1, PH_O("Failed to get script bytecode. Script not running or internal issue!"));
}

static int getscripthash(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto scr = get_script_arg(ls);

    if (!(scr->isA(PH_O("LocalScript")) || scr->isA(PH_O("ModuleScript"))))
    {
        luaL_argerror(ls, 1, PH_O("LocalScript or ModuleScript"));
    }

    const auto compressed_bytecode = rbx::reflection::bytecode::get_script_bytecode(scr);

    std::string code{ };
    if ( compressed_bytecode.has_value( ) )
    {
        const auto bytecode = rbx::reflection::bytecode::decompress_bytecode(compressed_bytecode.value( ));
        if ( bytecode.has_value( ) )
        {
            code = bytecode.value( );
        }
    }
    else
    {
        const auto src = rbx::reflection::bytecode::get_script_source(scr);
        if ( src.has_value( ) )
        {
            code = src.value( );
        }
    }
    
    const std::string hashed = helpers::crypto::hash_with_algo< CryptoPP::SHA384 >( code );
    lua_pushlstring(ls, hashed.c_str( ), hashed.size( ));
    return 1;
}

static int getscriptclosure(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto scr = get_script_arg(ls);

    if (!(scr->isA(PH_O("LocalScript")) || scr->isA(PH_O("ModuleScript"))))
    {
        luaL_argerror(ls, 1, PH_O("LocalScript or ModuleScript"));
    }

    const auto compressed_bytecode = rbx::reflection::bytecode::get_script_bytecode(scr);
    if ( !compressed_bytecode.has_value( ) )
    {
        luaL_argerror(ls, 1, PH_O("Failed to get script bytecode. Script not running or internal issue!"));
    }
    
    const auto bytecode = rbx::reflection::bytecode::decompress_bytecode(compressed_bytecode.value( ));
    if (!bytecode.has_value())
    {
        lua_pushnil(ls);
        return 1;
    }

    const auto code = bytecode.value( );
    // FILL: Instance NameContainer representation is unknown; use a stable
    // fallback chunk name instead of reading a stale std::string reference.
    const auto script_name_storage = scr->get_name();
    const auto script_name = script_name_storage.empty() ? PH_O("Script") : script_name_storage.c_str();
    if ( scr->isA(PH_O("ModuleScript")) )
    {/*
        // make a new thread fro these operations
        const auto script_thread = lua_newthread(ls);
        lua_pop(ls, 1);

        lua_pushvalue(ls, 1);
        lua_xmove(ls, script_thread, 1);
        lua_setglobal(script_thread, PH_O("script"));

        // Set _G and shared, just like loadmodule does.
        const auto extraspace = rbx::security::get_extraspace(script_thread);
        if ( extraspace == nullptr)
        {
            luaL_error(ls, "%s", PH_O("Failed to get extraspace!"));
        }

        // I need to fully reverse engineer this structure.
        const auto script_gs = extraspace->shared->scriptvmstate;
        if ( !script_gs)
        {
            luaL_error(ls, "%s", PH_O("Failed to get ScriptGlobals!"));
        }

        lua_getref(script_thread, script_gs->_G_tbl.object_ref->ref_id);
        lua_setglobal(script_thread, PH_O("_G"));
            
        lua_getref(script_thread, script_gs->shared_tbl.object_ref->ref_id);
        lua_setglobal(script_thread, PH_O("shared"));

        // Finally load the closure with the bytecode
        rbx::api::functions::rbx_luau_load(script_thread, script_name, code.c_str( ), code.size( ), 0);

        // pass the closure to the calling thread 
        lua_xmove(script_thread, ls, 1);
        */
        if (rbx::update::addresses::EnableLoadModule)
            *rbx::update::addresses::EnableLoadModule = true;
        
        lua_getglobal(ls, PH_O("debug"));
        lua_getfield(ls, -1, PH_O("loadmodule"));
        {
            lua_pushvalue(ls, 1);
        }
        lua_call(ls, 1, 1);
        lua_remove(ls, -2);
        
        if (rbx::update::addresses::EnableLoadModule)
            *rbx::update::addresses::EnableLoadModule = false;
    }
    else
    {
        // we wanna givethe closure the env of the script
        lua_getglobal(ls, PH_O("getsenv"));
        {
            lua_pushvalue(ls, 1);
        }
        lua_call(ls, 1, 1);
        if (luau_load(ls, script_name, code.c_str( ), code.size( ), lua_isnoneornil(ls, -1) ? 0 : -1) != 0)
        {
            luaL_error(ls, "%s", lua_tostring(ls, -1) ? lua_tostring(ls, -1) : PH_O("Failed to load script closure."));
        }
    }
    
    return 1;
}

static int getcallingscript(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto scr = get_threadscript(ls);
    if ( scr && rbx::reflection::functions::pushNewObject )
    {
        auto scr_p = get_threadscript_ptr(ls);
        if (scr_p)
            rbx::reflection::functions::pushNewObject(ls, reinterpret_cast<rbx::reflection::instances::Instance_t**>(scr_p));
        else
            lua_pushnil(ls);
    }
    else
    {
        lua_pushnil(ls);
    }

    return 1;
}

static int getscriptfromthread(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto th = lua_tothread(ls, 1);
    if (!th)
    {
        lua_pushnil(ls);
        return 1;
    }

    const auto scr = get_threadscript(th);
    if ( scr && rbx::reflection::functions::pushNewObject )
    {
        auto scr_p = get_threadscript_ptr(th);
        if (scr_p)
            rbx::reflection::functions::pushNewObject(ls, reinterpret_cast<rbx::reflection::instances::Instance_t**>(scr_p));
        else
            lua_pushnil(ls);
    }
    else
    {
        lua_pushnil(ls);
    }

    return 1;
}

static int getsenv(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto scr = get_script_arg(ls);

    if (!(scr->isA(PH_O("LocalScript")) || scr->isA(PH_O("ModuleScript"))))
    {
        luaL_argerror(ls, 1, PH_O("LocalScript or ModuleScript"));
    }

    if ( scr->isA(PH_O("LocalScript")) )
    {
        // FILL: script_thread_node has no 2.750.0.2046 offset; fail closed.
        if (!rbx::update::offsets::script_thread_node)
        {
            lua_pushnil(ls);
            return 1;
        }

        // LocalScripts store their threads in their class.
        auto node = *reinterpret_cast< rbx::Node_t** >(scr->cast<int64_t>() + rbx::update::offsets::script_thread_node);
        if (node == nullptr)
        {
            LOGE("Script Node was nullptr!");
            
            lua_pushnil(ls);
            return 1;
        }
        LOGD("Node %p", node);
        // Iterate all threads until we find one with this script. usually first one as it belongs to this script.
        auto wtr = node->wtr;
        if (wtr == nullptr)
        {
            LOGE("WeakThreadRef was nullptr!");
            
            lua_pushnil(ls);
            return 1;
        }
        
        for (auto it = wtr; it; it = it->next)
        {
            auto thref = it->liveThreadRef;
            if (thref == nullptr)
            {
                continue;
            }
            
            auto thread = thref->th;
            if (thread == nullptr)
            {
                continue;
            }
            
            auto thread_scr = get_threadscript(thread);
            if ( thread_scr )
            {
                if ( scr->cast<int64_t>() == thread_scr )
                {
                    lua_pushvalue(thread, LUA_GLOBALSINDEX);
                    lua_xmove(thread, ls, 1);
                    return 1;
                }
            }
            else
            {
                continue;
            }
        }
    }
    else if ( scr->isA(PH_O("ModuleScript")) )
    {
        // First try to get the function environment of the modulescript closure.
        // Usually attempting to get the thread fromgc will fail
        lua_getglobal(ls, PH_O("getfenv"));
        {
            if (rbx::update::addresses::EnableLoadModule)
                *rbx::update::addresses::EnableLoadModule = true;
            
            lua_getglobal(ls, PH_O("debug"));
            lua_getfield(ls, -1, PH_O("loadmodule"));
            {
                lua_pushvalue(ls, 1);
            }
            lua_call(ls, 1, 1);
            lua_remove(ls, -2);
            
            if (rbx::update::addresses::EnableLoadModule)
                *rbx::update::addresses::EnableLoadModule = false;
        }
        lua_call(ls, 1, 1);
        
        if ( !lua_isnoneornil(ls, -1) )
        {
            return 1;
        }
        /*
        // ModuleScripts do not store them in their classes but instead we can find them in gc
        // A version of luaM_visitgco specialized for this.
        // Similarly to debug.getproto's scan_gc
        global_State* g = ls->global;
        
        for (lua_Page* curr = g->allgcopages; curr;)
        {
            lua_Page* next = luaM_getnextpage(curr); // block visit might destroy the page
            
            char* start;
            char* end;
            int busyBlocks;
            int blockSize;
            luaM_getpagewalkinfo(curr, &start, &end, &busyBlocks, &blockSize);
            
            for (char* pos = start; pos != end; pos += blockSize)
            {
                GCObject* gco = (GCObject*)pos;
                auto tt = gco->gch.tt;
            
                if ( tt == LUA_TTHREAD )
                {
                    auto thread = gco2th(gco);
                    if ( thread )
                    {
                        auto thread_scr = rbx::security::get_extraspace(thread)->script;
                        if ( !thread_scr.expired() )
                        {
                            if ( scr == thread_scr.lock() )
                            {
                                lua_pushvalue(thread, LUA_GLOBALSINDEX);
                                lua_xmove(thread, ls, 1);
                                return 1;
                            }
                        }
                    }
                }
            }
            
            curr = next;
        }*/
    }
    
    // No results or the env could not be gotten
    return 0;
}

static int getrunningscripts(lua_State* ls)
{
    LOG_FUNC_CALL( );

    // FILL: ExtraSpace::Shared/allThreads/threadCount and ExtraSpace::script
    // are not in the 2.750.0.2046 dump; return an empty table.
    lua_newtable(ls);
    return 1;
}

static int require_func(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto rbx_state = qyvex::g_Environment->get_roblox_main( );
    if (!rbx_state)
        luaL_error(ls, "%s", PH_O("Roblox main state is unavailable."));
    const auto slot = rbx::reflection::instances::get< int64_t* >(ls, 1);
    const auto scr = slot ? *slot : 0;
    if (!scr)
        luaL_error(ls, "%s", PH_O("Failed to get module Instance."));

    lua_getglobal(rbx_state, PH_O("require"));
    lua_xmove(rbx_state, ls, 1);
    if ( !lua_isfunction(ls, -1) )
    {
        luaL_error(ls, "%s", PH_O("require does not exist in the environment of the main roblox state."));
    }

    const auto orig = rbx::security::get_identity(ls);
    rbx::security::set_identity(ls, rbx::security::LocalScript);

    // FILL: module_unlock offset is absent in 2.750.0.2046; only apply the
    // toggle when a real offset is present.
    if (rbx::update::offsets::module_unlock)
    {
        const auto old = *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock);
        *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock) = false;
        {
            lua_pushvalue(ls, 1);
            lua_call(ls, 1, 1);
        }
        *reinterpret_cast< bool* >( scr + rbx::update::offsets::module_unlock ) = old;
    }
    else
    {
        lua_pushvalue(ls, 1);
        lua_call(ls, 1, 1);
    }

    rbx::security::set_identity(ls, orig);
    return 1;
}

static int getmoduleunlocked(lua_State* ls)
{
    if (!rbx::update::offsets::module_unlock)
    {
        lua_pushboolean(ls, false);
        return 1;
    }
    const auto slot = rbx::reflection::instances::get< int64_t* >(ls, 1);
    const auto scr = slot ? *slot : 0;
    if (!scr)
    {
        lua_pushboolean(ls, false);
        return 1;
    }
    const auto unlocked = *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock);
    lua_pushboolean(ls, !unlocked);
    return 1;
}

static int setmoduleunlocked(lua_State* ls)
{
    if (!rbx::update::offsets::module_unlock)
        luaL_error(ls, "%s", PH_O("module_unlock is unavailable (FILL: module lock offset)"));
    const auto slot = rbx::reflection::instances::get< int64_t* >(ls, 1);
    const auto scr = slot ? *slot : 0;
    if (!scr)
        luaL_error(ls, "%s", PH_O("Failed to get module Instance."));
    const auto value = luaL_checkboolean(ls, 2);

    const auto unlocked = *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock);
    *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock) = !value;

    lua_pushboolean(ls, !unlocked);
    return 1;
}

static int lockmodule(lua_State* ls)
{
    if (!rbx::update::offsets::module_unlock)
        luaL_error(ls, "%s", PH_O("module_unlock is unavailable (FILL: module lock offset)"));
    const auto slot = rbx::reflection::instances::get< int64_t* >(ls, 1);
    const auto scr = slot ? *slot : 0;
    if (!scr)
        luaL_error(ls, "%s", PH_O("Failed to get module Instance."));

    const auto unlocked = *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock);
    *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock) = false;

    lua_pushboolean(ls, !unlocked);
    return 1;
}

static int unlockmodule(lua_State* ls)
{
    if (!rbx::update::offsets::module_unlock)
        luaL_error(ls, "%s", PH_O("module_unlock is unavailable (FILL: module lock offset)"));
    const auto slot = rbx::reflection::instances::get< int64_t* >(ls, 1);
    const auto scr = slot ? *slot : 0;
    if (!scr)
        luaL_error(ls, "%s", PH_O("Failed to get module Instance."));

    const auto unlocked = *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock);
    *reinterpret_cast<bool*>(scr + rbx::update::offsets::module_unlock) = true;

    lua_pushboolean(ls, !unlocked);
    return 1;
}

static int getscriptenvs(lua_State* ls)
{
    LOG_FUNC_CALL( );

    // FILL: ExtraSpace::Shared/allThreads/threadCount and ExtraSpace::script
    // are not in the 2.750.0.2046 dump; return an empty table.
    lua_newtable(ls);
    return 1;

#if 0
    const auto extraspace = rbx::security::get_extraspace(ls);
    if (extraspace == nullptr)
    {
        luaL_error(ls, "%s", PH_O("Failed to get extraspace!"));
    }
    
    int count = 1;
    lua_newtable(ls);
    
    // simple way to avoid duplicates
    // maybe should use something other than a vector
    std::vector< int64_t > dupe_check;
    
    auto shared = extraspace->shared;
    
    auto allthreads = shared->allThreads;
    auto threadcount = shared->threadCount;
    
    for ( auto it = allthreads; it; it = it->previous )
    {
        if ( count >= threadcount ) break;
        
        auto node = it->node;
        if ( node == nullptr ) continue;
        
        auto wtr = node->wtr;
        if ( wtr == nullptr ) continue;
        
        for ( auto itj = wtr; itj; itj = itj->next )
        {
            auto thref = itj->liveThreadRef;
            if (thref == nullptr)
            {
                continue;
            }
            
            auto thread = thref->th;
            if (thread == nullptr)
            {
                continue;
            }
            
            auto thread_scr = get_threadscript(thread);
            if ( thread_scr )
            {
                auto scr_p = get_threadscript_ptr(thread);
                if ( std::find(dupe_check.begin( ), dupe_check.end( ), scr_p) != dupe_check.end( ) )
                {
                    // avoid a duplicate script in the table.
                    continue;
                }
                
                lua_pushvalue(thread, LUA_GLOBALSINDEX);
                lua_xmove(thread, ls, 1);
                
                dupe_check.push_back(scr_p);
                lua_rawseti(ls, -2, count++);
            }
            else
            {
                continue;
            }
        }
    }
    
    return 1;
#endif
}

struct emulation_context_t {
    int fakeenv_ref, emulated_func_ref;
};

static int emulate_call(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TFUNCTION);
    luaL_checktype(ls, 2, LUA_TUSERDATA);
    
    lua_getglobal(ls, PH_O("getsenv"));
    {
        lua_pushvalue(ls, 2);
    }
    lua_call(ls, 1, 1);
    
    // Environment Table
    lua_newtable(ls);
    {
        lua_newtable(ls); // Metatable
        {
            // Lock Mt
            lua_pushstring(ls, PH_O("The metatable is locked"));
            lua_setfield(ls, -2, PH_O("__metatable"));
            
            lua_pushvalue(ls, -3);
            lua_setfield(ls, -2, PH_O("__index"));
            
            lua_pushcclosure(ls, ([ ](lua_State* ls) -> int
            {
                lua_pushvalue(ls, 1);
                lua_pushvalue(ls, 2);
                lua_pushvalue(ls, 3);
                lua_rawset(ls, -3);
                return 0;
            }), nullptr, 0);
            lua_setfield(ls, -2, PH_O("__newindex"));
        } lua_setmetatable(ls, -2);
    }
    
    const auto fakeenv_ref = lua_ref(ls, -1);
    lua_pop(ls, 2);
    
    const auto emulated_func_ref = lua_ref(ls, 1);
    lua_remove(ls, 2);
    lua_remove(ls, 1);
    if (fakeenv_ref < 0 || emulated_func_ref < 0)
        luaL_error(ls, "%s", PH_O("emulate_call requires lua_ref, unresolved (FILL)"));
    
    const auto nargs = lua_gettop(ls);
    const auto ctxt = static_cast< emulation_context_t* >( lua_newuserdata(ls, sizeof(emulation_context_t) ));
    ctxt->fakeenv_ref = fakeenv_ref;
    ctxt->emulated_func_ref = emulated_func_ref;
    
    const auto call_emulator = ([ ](lua_State* ls) -> int
    {
        const auto ctxt = static_cast< emulation_context_t* >( lua_touserdata(ls, lua_upvalueindex(1)) );
        const auto nargs = lua_gettop(ls);
        
        lua_getfenv(ls, 1);
        const auto realenv_ref = lua_ref(ls, -1);
        lua_pop(ls, 1);
        if (realenv_ref < 0)
            luaL_error(ls, "%s", PH_O("emulate_call requires lua_ref, unresolved (FILL)"));
        
        const auto old_identity = rbx::security::get_identity(ls);
        rbx::security::set_identity(ls, rbx::security::LocalScript);
        
        lua_getglobal(ls, PH_O("setfenv"));
        {
            lua_pushnumber(ls, 1);
            lua_getref(ls, ctxt->fakeenv_ref);
        }
        lua_call(ls, 2, 0);
        
        lua_getref(ls, ctxt->emulated_func_ref);
        if ( !lua_isfunction(ls, -1) )
        {
            luaL_error(ls, PH_O("call_emulator: failed to get function using emulation_context_t->emulated_func_ref. Reference is %i"), ctxt->emulated_func_ref);
        }
        
        lua_insert(ls, 1);
        lua_call(ls, nargs, LUA_MULTRET);
        
        lua_getglobal(ls, PH_O("setfenv"));
        {
            lua_pushnumber(ls, 1);
            lua_getref(ls, realenv_ref);
        }
        lua_call(ls, 2, 0);
        
        rbx::security::set_identity(ls, old_identity);
        
        // clean up
        lua_unref(ls, realenv_ref);
        lua_unref(ls, ctxt->fakeenv_ref);
        lua_unref(ls, ctxt->emulated_func_ref);
        
        // return all results
        return lua_gettop(ls);
    });
    
    lua_pushcclosure(ls, call_emulator, nullptr, 1);
    
    // copy args, if the nargs are 2 which is func and script, then this shouldn't happen, since no args were passed to the emulated call
    for ( auto i = 1; i <= nargs; i++ )
    {
        lua_pushvalue(ls, i);
    }
    
    lua_call(ls, nargs, LUA_MULTRET); // stack: returns
    
    return lua_gettop(ls);
}

static int getscriptthread(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto scr = get_script_arg(ls);

    if (!(scr->isA(PH_O("LocalScript")) || scr->isA(PH_O("ModuleScript"))))
    {
        luaL_argerror(ls, 1, PH_O("LocalScript or ModuleScript"));
    }

    if ( scr->isA(PH_O("LocalScript")) )
    {
        // FILL: script_thread_node has no 2.750.0.2046 offset; fail closed.
        if (!rbx::update::offsets::script_thread_node)
        {
            lua_pushnil(ls);
            return 1;
        }

        // LocalScripts store their threads in their class.
        auto node = *reinterpret_cast< rbx::Node_t** >(scr->cast<int64_t>() + rbx::update::offsets::script_thread_node);
        if (node == nullptr)
        {
            LOGE("Script Node was nullptr!");
            
            lua_pushnil(ls);
            return 1;
        }
        LOGD("Node %p", node);
        // Iterate all threads until we find one with this script. usually first one as it belongs to this script.
        auto wtr = node->wtr;
        if (wtr == nullptr)
        {
            LOGE("WeakThreadRef was nullptr!");
            
            lua_pushnil(ls);
            return 1;
        }
        
        for (auto it = wtr; it; it = it->next)
        {
            auto thref = it->liveThreadRef;
            if (thref == nullptr)
            {
                continue;
            }
            
            auto thread = thref->th;
            if (thread == nullptr)
            {
                continue;
            }
            
            auto thread_scr = get_threadscript(thread);
            if ( thread_scr )
            {
                if ( scr->cast<int64_t>() == thread_scr )
                {
                    lua_pushthread(thread);
                    lua_xmove(thread, ls, 1);
                    return 1;
                }
            }
            else
            {
                continue;
            }
        }
    }
    else if ( scr->isA(PH_O("ModuleScript")) )
    {
        // ModuleScripts dont really have threads. //
        lua_pushnil(ls);
        return 1;
    }
    
    // No results or the thread could not be gotten
    return 0;
}

auto scripts(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, getscriptbytecode, PH_O("getscriptbytecode"));
        add_member(ls, getscripthash, PH_O("getscripthash"));
        add_member(ls, getscriptclosure, PH_O("getscriptclosure"));
        
        add_member(ls, getcallingscript, PH_O("getcallingscript"));
        add_member(ls, getscriptfromthread, PH_O("getscriptfromthread"));
        add_member(ls, getsenv, PH_O("getsenv"));
        
        add_member(ls, getrunningscripts, PH_O("getrunningscripts"));
        add_member(ls, require_func, PH_O("require"));
        add_member(ls, getmoduleunlocked, PH_O("getmoduleunlocked"));
        add_member(ls, setmoduleunlocked, PH_O("setmoduleunlocked"));
        add_member(ls, lockmodule, PH_O("lockmodule"));
        add_member(ls, unlockmodule, PH_O("unlockmodule"));
        
        add_member(ls, getscriptenvs, PH_O("getscriptenvs"));
        add_member(ls, getscriptthread, PH_O("getscriptthread"));
        add_member(ls, emulate_call, PH_O("emulate_call"));
        
        make_alias(ls, PH_O("getscriptbytecode"), { PH_O("get_scriptbytecode"), PH_O("get_script_bytecode"), PH_O("dumpstring"), PH_O("dump_string"), PH_O("dumpbytecode") });
        make_alias(ls, PH_O("getscripthash"), { PH_O("get_scripthash"), PH_O("get_script_hash") });
        make_alias(ls, PH_O("getscriptclosure"), { PH_O("getscriptfunction"), PH_O("get_script_function") });
        
        make_alias(ls, PH_O("getcallingscript"), { PH_O("get_calling_script"), PH_O("get_callingscript") });
        make_alias(ls, PH_O("getsenv"), { PH_O("get_senv"), PH_O("getmenv"), PH_O("get_menv") });
        make_alias(ls, PH_O("getrunningscripts"), { PH_O("get_runningscripts"), PH_O("get_running_scripts") });
        make_alias(ls, PH_O("emulate_call"), { PH_O("secure_call"), PH_O("securecall") });
    });
}