#include "../registry.hpp"
#include "include.hpp"

#include "../../lua_objects/rbx_connection.hpp"
#include "../../lua_objects/types.hpp"
#include <lstate.h>
#include <lgc.h>

// This is needed to have Roblox find our objects when passed to Disconnect
int TRBXScriptConnection = 0;

static int disable_connection(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto pInfo = reinterpret_cast<qyvex::lua_objects::RBXConnection_t*>(lua_touserdata(ls, lua_upvalueindex(1)));
    
    pInfo->disable();
    
    return 0;
}

static int enable_connection(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto pInfo = reinterpret_cast<qyvex::lua_objects::RBXConnection_t*>(lua_touserdata(ls, lua_upvalueindex(1)));
    
    pInfo->enable();
    
    return 0;
}

static int fire_connection(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto nargs = lua_gettop(ls);

    lua_pushvalue(ls, lua_upvalueindex(1));
    if (lua_isfunction(ls, -1))
    {
        lua_insert(ls, 1);
        lua_call(ls, nargs, 0);
    }

    return 0;
}

static int defer_connection(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto nargs = lua_gettop(ls);
    
    lua_getglobal(ls, PH_O("task"));
    lua_getfield(ls, -1, PH_O("defer"));
    lua_remove(ls, -2);
    {
        lua_pushvalue(ls, lua_upvalueindex(1));
        if (!lua_isfunction(ls, -1))
        {
            return 0;
        }
        
        lua_insert(ls, 1); // func to index 1
        lua_insert(ls, 1); // defer to index 1
        /*
        stack before:
        args... nargs
        defer   nargs + 1
        func    nargs + 2
        
        stack now:
        defer   1
        func    2
        args... 3 + nargs
        */
    }
    lua_call(ls, nargs + 1, 1); // args + func, return.
    
    return 1;
}

static int disconnect_connection(lua_State* ls)
{
    LOG_FUNC_CALL( );

    const auto pInfo = reinterpret_cast<qyvex::lua_objects::RBXConnection_t*>(lua_touserdata(ls, lua_upvalueindex(1)));
    if (!pInfo->is_enabled())
    {
        luaL_error(ls, "%s", PH_O("Cannot Disconnect a Disabled connection! ( Enable it first before Disconnecting. )"));
    }
    
    // roblox pushes a node obj just like this during the ud creation
    const auto pUd = reinterpret_cast<rbx::SignalConnectionBridge*>(lua_newuserdatatagged(ls, sizeof(rbx::SignalConnectionBridge), TRBXScriptConnection));
    pUd->islot = pInfo->get_node();
    pUd->unk0 = 0;
    pUd->unk1 = 0;

    lua_getfield(ls, LUA_REGISTRYINDEX, PH_O("RBXScriptConnection"));
    lua_setmetatable(ls, -2);
    
    lua_getfield(ls, -1, PH_O("Disconnect"));
    {
        lua_pushvalue(ls, -2);
    }
    if (lua_pcall(ls, 1, 0, 0) && lua_isstring(ls, -1))
    {
        const auto err = lua_tostring(ls, -1);
        luaL_error(ls, PH_O("Error while disconnecting connection (%s)"), err);
    }
    
    return 0;
}

static int mt_newindex(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto pInfo = reinterpret_cast<qyvex::lua_objects::RBXConnection_t*>(lua_touserdata(ls, 1));
    const char* key = luaL_checkstring(ls, 2);
    
    if (strcmp(key, PH_O("Enabled")) == 0)
    {
        const auto enabled = luaL_checkboolean(ls, 3);
        if (enabled)
        {
            pInfo->enable();
        }
        else
        {
            pInfo->disable();
        }
    }
    
    return 0;
}

static int mt_index(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto pInfo = reinterpret_cast<qyvex::lua_objects::RBXConnection_t*>(lua_touserdata(ls, 1));
    const char* key = luaL_checkstring(ls, 2);
    
    if (strcmp(key, PH_O("Enabled")) == 0 || strcmp(key, PH_O("Connected")) == 0)
    {
        lua_pushboolean(ls, pInfo->is_enabled());
        return 1;
    }
    else if (strcmp(key, PH_O("Disable")) == 0)
    {
        lua_pushvalue(ls, 1);
        lua_pushcclosure(ls, disable_connection, nullptr, 1);
        return 1;
    }
    else if (strcmp(key, PH_O("Enable")) == 0)
    {
        lua_pushvalue(ls, 1);
        lua_pushcclosure(ls, enable_connection, nullptr, 1);
        return 1;
    }
    else if (strcmp(key, PH_O("LuaConnection")) == 0 )
    {
        const auto ref = pInfo->get_function_ref();
        
        lua_getref(ls, ref);
        if (!lua_isfunction(ls, -1))
        {
            lua_pushboolean(ls, false);
        }
        else
        {
            lua_pushboolean(ls, lua_isLfunction(ls, -1));
        }
        return 1;
    }
    else if (strcmp(key, PH_O("ForeignState")) == 0)
    {
        auto th = pInfo->get_luathread();
        if (!th)
        {
            const auto ref = pInfo->get_thread_ref();
            lua_getref(ls, ref);
            if (!lua_isthread(ls, -1))
            {
                lua_pushboolean(ls, true);
                return 1;
            }
            else
            {
                th = lua_tothread(ls, -1);
                lua_pop(ls, 1);
            }
        }
        
        // globalStates are only created once for multiple threads.
        // corescripts, localscripts and i forgot the other kknd of script have different globalstates
        lua_pushboolean(ls, (th->global != ls->global));
        return 1;
    } // According to UNC, if ForeignState is true then Function and Thread are nil
    else if ( strcmp(key, PH_O("Function")) == 0 )
    {
        auto th = pInfo->get_luathread();
        if (!th)
        {
            const auto ref = pInfo->get_thread_ref();
            lua_getref(ls, ref);
            if (!lua_isthread(ls, -1))
            {
                lua_pushnil(ls);
                return 1;
            }
            else
            {
                th = lua_tothread(ls, -1);
                lua_pop(ls, 1);
            }
        }
        
        if (th->global != ls->global)
        {
            lua_pushnil(ls);
            return 1;
        }
        
        const auto ref = pInfo->get_function_ref();
        
        lua_getref(ls, ref);
        if ( !lua_isfunction(ls, -1) )
        {
            lua_pushnil(ls);
        }
        
        return 1;
    }
    else if ( strcmp(key, PH_O("Thread")) == 0 )
    {
        auto th = pInfo->get_luathread();
        if ( !th )
        {
            const auto ref = pInfo->get_thread_ref();
            lua_getref(ls, ref);
            if ( !lua_isthread(ls, -1) )
            {
                lua_pushnil(ls);
                return 1;
            }
            else
            {
                return 1;
            }
        }
        
        lua_pushthread(th);
        lua_xmove(th, ls, 1);
        
        return 1;
    }
    else if ( strcmp(key, PH_O("Fire")) == 0 )
    {
        const auto ref = pInfo->get_function_ref();
        
        lua_getref(ls, ref);
        if (!lua_isfunction(ls, -1))
        {
            lua_pushnil(ls);
        }
        
        lua_pushcclosure(ls, fire_connection, nullptr, 1);
        return 1;
    }
    else if ( strcmp(key, PH_O("Defer")) == 0 )
    {
        const auto ref = pInfo->get_function_ref();
        
        lua_getref(ls, ref);
        if (!lua_isfunction(ls, -1))
        {
            lua_pushnil(ls);
        }
        
        lua_pushcclosure(ls, defer_connection, nullptr, 1);
        return 1;
    }
    else if ( strcmp(key, PH_O("Disconnect")) == 0 )
    {
        lua_pushvalue(ls, 1);
        lua_pushcclosure(ls, disconnect_connection, nullptr, 1);
        return 1;
    }
    
    return 0;
}

static int get_connections(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    if (strcmp(luaL_typename(ls, 1), PH_O("RBXScriptSignal")) != 0)
    {
        luaL_typeerror(ls, 1, PH_O("RBXScriptSignal"));
    }
    
    // create a stub conn to get access to the nodes easily
    lua_getfield(ls, 1, PH_O("Connect"));
    {
        lua_pushvalue(ls, 1);
        lua_pushcfunction(ls, [](lua_State*) -> int { return 0; }, nullptr);
    }
    lua_pcall(ls, 2, 1, 0);
    
    // connections, theyre all related with a linked list
    const auto sigconbr = reinterpret_cast<rbx::SignalConnectionBridge*>(lua_touserdata(ls, -1));
    auto Node = sigconbr->islot->next;

    if (!TRBXScriptConnection)
    {
        TRBXScriptConnection = lua_userdatatag(ls, -1); // steal ud tag
    }

    lua_getfield(ls, -1, PH_O("Disconnect"));
    {
        lua_insert(ls, -2);
    }
    lua_pcall(ls, 1, 0, 0);
    
    int idx = 1;
    lua_newtable(ls);
    
    while (Node)
    {
        auto conn = reinterpret_cast<qyvex::lua_objects::RBXConnection_t*>(lua_newuserdatatagged(ls, sizeof(qyvex::lua_objects::RBXConnection_t), qyvex::lua_objects::TRBXConnection));
        
        *conn = qyvex::lua_objects::RBXConnection_t(Node);
        
        lua_newtable(ls);
        {
            lua_pushcfunction(ls, mt_index, nullptr);
            lua_setfield(ls, -2, PH_O("__index"));
            
            lua_pushcfunction(ls, mt_newindex, nullptr);
            lua_setfield(ls, -2, PH_O("__newindex"));
            
            lua_pushstring(ls, PH_O("Event"));
            lua_setfield(ls, -2, PH_O("__type"));
        }
        lua_setmetatable(ls, -2);
        lua_rawseti(ls, -2, idx++);
        
        Node = Node->next;
    }
    
    return 1;
}

static int firesignal(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    if (strcmp(luaL_typename(ls, 1), PH_O("RBXScriptSignal")) != 0)
    {
        luaL_typeerror(ls, 1, PH_O("RBXScriptSignal"));
    }
    
    // create a stub conn to get access to the nodes easily
    lua_getfield(ls, 1, PH_O("Connect"));
    {
        lua_pushvalue(ls, 1);
        lua_pushcfunction(ls, [](lua_State*) -> int { return 0; }, nullptr);
    }
    lua_pcall(ls, 2, 1, 0);
    
    // connections, theyre all related with a linked list
    const auto conn = reinterpret_cast<rbx::SignalConnectionBridge*>(lua_touserdata(ls, -1));
    auto Node = conn->islot->next;
    
    lua_getfield(ls, -1, PH_O("Disconnect"));
    {
        lua_insert(ls, -2);
    }
    lua_pcall(ls, 1, 0, 0);
    
    const auto nargs = lua_gettop(ls);
    
    while (Node)
    {
        auto th = Node->storage->func_ref->th;
        if (!th)
        {
            const auto ref = Node->storage->func_ref->thread_id;
            lua_getref(ls, ref);
            if (!lua_isthread(ls, -1))
            {
                lua_pushnil(ls);
            }
            else
            {
                th = lua_tothread(ls, -1);
                lua_pop(ls, 1);
            }
        }
        
        if (th->global != ls->global)
        {
            lua_pushnil(ls);
        }
        else
        {
            const auto ref = Node->storage->func_ref->ref_id;
            lua_getref(ls, ref);
        }
        
        if (lua_isfunction(ls, -1))
        {
            for (int i = 1; i <= nargs; i++)
            {
                lua_pushvalue(ls, i);
            }
            
            lua_pcall(ls, nargs, 0, 0);
        }
        else
        {
            lua_pop(ls, 1);
        }
        
        Node = Node->next;
    }
    
    return 0;
}

static int cfiresignal(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    if (strcmp(luaL_typename(ls, 1), PH_O("RBXScriptSignal")) != 0)
    {
        luaL_typeerror(ls, 1, PH_O("RBXScriptSignal"));
    }
    
    // create a stub conn to get access to the nodes easily
    lua_getfield(ls, 1, PH_O("Connect"));
    {
        lua_pushvalue(ls, 1);
        lua_pushcfunction(ls, [](lua_State*) -> int { return 0; }, nullptr);
    }
    lua_pcall(ls, 2, 1, 0);

    // connections, theyre all related with a linked list
    const auto conn = reinterpret_cast<rbx::SignalConnectionBridge*>(lua_touserdata(ls, -1));
    auto Node = conn->islot->next;

    lua_getfield(ls, -1, PH_O("Disconnect"));
    {
        lua_insert(ls, -2);
    }
    lua_pcall(ls, 1, 0, 0);
    
    const auto nargs = lua_gettop(ls);
    
    while (Node)
    {
        auto th = Node->storage->func_ref->th;
        if (!th)
        {
            continue;
        }
        
        const auto ref = Node->storage->func_ref->ref_id;
        lua_getref(th, ref);
        
        if (lua_isfunction(th, -1))
        {
            for (int i = 1; i <= nargs; i++)
            {
                qyvex::libraries::xpush_any(ls, th, i);
            }
            
            lua_call(th, nargs, 0);
        }
        else
        {
            lua_pop(th, 1);
        }
        
        Node = Node->next;
    }
    
    return 0;
}




auto connections(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, get_connections, PH_O("getconnections"));
        add_member(ls, firesignal, PH_O("firesignal"));
        add_member(ls, cfiresignal, PH_O("cfiresignal"));
        //add_member(ls, hooksignal, PH_O("hooksignal"));
        
        make_alias(ls, PH_O("getconnections"), { PH_O("get_connections"), PH_O("getsignalcons") });
    });
}