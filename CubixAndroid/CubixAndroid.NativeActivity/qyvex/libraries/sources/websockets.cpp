#include "../registry.hpp"
#include "include.hpp"

#include "../../lua_objects/lua_websocket.hpp"
#include "../../lua_objects/types.hpp"
#include "../../yielding.hpp"
#include "../../../roblox/reflection/instances.hpp"
#include "../../../roblox/api/functions.hpp"
#include "../../../roblox/classes.hpp"
#include "../../environment.hpp"

#include <sstream>
#include <unordered_map>

// Lua Userdata, Websocket Object 
std::unordered_map<void*, std::shared_ptr<qyvex::lua_objects::lua_websocket>> socket_map{ };

static int websocket_send(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    
    void* userdata = lua_touserdatatagged(ls, lua_upvalueindex(1), qyvex::lua_objects::TWebSocket);
    if ( socket_map.find(userdata) == socket_map.end( ) )
    {
        luaL_error(ls, "%s", PH_O("Could not find socket"));
    }
    
    auto socket = socket_map[userdata];
    
    if ( socket->is_connected( ) )
    {
        socket->send_msg(lua_tostring(ls, 2));
    }
    else
    {
        socket_map.erase(userdata);
    }
    
    return 0;
}

static int websocket_close(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    
    void* userdata = lua_touserdatatagged(ls, lua_upvalueindex(1), qyvex::lua_objects::TWebSocket);
    if ( socket_map.find(userdata) == socket_map.end( ) )
    {
        luaL_error(ls, "%s", PH_O("Could not find socket"));
    }
    
    auto socket = socket_map[userdata];
    
    socket->stop( );
    
    socket_map.erase(userdata);
    
    return 0;
}

static int websocket_index(lua_State* ls)
{
    void* userdata = lua_touserdatatagged(ls, 1, qyvex::lua_objects::TWebSocket);
    const char* key = lua_tostring(ls, 2);
    
    if ( socket_map.find(userdata) == socket_map.end( ) )
    {
        luaL_error(ls, "Could not find socket");
    }
    
    auto socket = socket_map[userdata];

    if (strcmp(key, "Url") == 0)
    {
        lua_pushstring(ls, socket->get_url().c_str());
        return 1;
    }
    else if ( strcmp(key, "Send") == 0 )
    {
        lua_pushvalue(ls, 1);        
        lua_pushcclosure(ls, websocket_send, 0, 1);
        
        return 1;
    }
    else if ( strcmp(key, "Close") == 0 )
    {
        lua_pushvalue(ls, 1);        
        lua_pushcclosure(ls, websocket_close, 0, 1);
        
        return 1;
    }
    else if (strcmp(key, "OnMessage") == 0 )
    {
        lua_getref(ls, socket->onmessage_refid);
        lua_getfield(ls, -1, "Event");
         
        return 1;
    }
    else if (strcmp(key, "OnClose") == 0 )
    {
        lua_getref(ls, socket->onclose_refid);
        lua_getfield(ls, -1, "Event");
        
        return 1;
    }
    else if (strcmp(key, "OnError") == 0 )
    {
        lua_getref(ls, socket->onerr_ref);
        lua_getfield(ls, -1, "Event");
        
        return 1;
    }
    
    return 0;
}

static int websocket_connect(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    std::string url = luaL_checkstring(ls, 1);
    if (url.find("ws://") == std::string::npos && url.find("wss://") == std::string::npos)
    {
        luaL_error(ls, "%s", PH_O("Invalid protocol ( Expected 'ws://' or 'wss://' )"));
    }
    
    rbx::reflection::instances::create< std::int64_t >(ls, PH_O("BindableEvent"));
    const auto onmessage_refid = lua_ref(ls, -1);
    
    rbx::reflection::instances::create< std::int64_t >(ls, PH_O("BindableEvent"));
    const auto onclose_refid = lua_ref(ls, -1);
    
    rbx::reflection::instances::create< std::int64_t >(ls, PH_O("BindableEvent"));
    const auto onerr_ref = lua_ref(ls, -1);
    
    return qyvex::yielding::begin_yield(ls, [onmessage_refid, onerr_ref, onclose_refid, url]( ) -> qyvex::yielding::yielded_t
    {
        const auto socket = std::make_shared< qyvex::lua_objects::lua_websocket >( );
        if ( !socket->setupSocket( url ) )
        {
            return ([url](lua_State* ls) -> int
            {
                qyvex::yielding::resume_error(ls, PH_O("Failed to connect websocket to URL ('%s')!"), url.c_str());
            });
        }
        
        return ([onclose_refid, onerr_ref, onmessage_refid, socket](lua_State* ls)
        {
            socket->L = lua_newthread(ls); // new Lua thread for this socket
            socket->L_refid = lua_ref(ls, -1); // mkake a registry reference id for the thread to avoid garbage collection
            lua_pop(ls, 1); // pop the new Lua Thread
            
            // event refds
            socket->onmessage_refid = onmessage_refid;
            socket->onclose_refid = onclose_refid;
            socket->onerr_ref = onerr_ref;
            
            void* userdata = lua_newuserdatatagged(ls, sizeof(qyvex::lua_objects::lua_websocket), qyvex::lua_objects::TWebSocket);
            lua_newtable(ls); // metatable for the socket userdata
            {
                // set __type metafield
                lua_pushstring(ls, PH_O("WebSocket"));
                lua_setfield(ls, -2, PH_O("__type"));
                
                // sset __index metamethod
                lua_pushcclosure(ls, websocket_index, nullptr, 0);
                lua_setfield(ls, -2, PH_O("__index"));
            }
            lua_setmetatable(ls, -2); // set the metatable to the socket userdata
            
            socket_map.insert({ userdata, socket });
            return 1;
        });
    });
}

auto websockets(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, PH_O("WebSocket"), [=]( ) {
        add_member(ls, websocket_connect, PH_O("Connect"));
        
        make_alias(ls, PH_O("Connect"), { PH_O("connect") }, false, false);
    });
    
    make_alias(ls, PH_O("WebSocket"), { "websocket", "webSocket" });
    
    static std::once_flag kill_flag;
    std::call_once(kill_flag, [ ]( )
    {
        qyvex::g_Environment->on_death.add([ ]( )
        {
            LOG_FUNC_CALL( );
            
            socket_map.clear( );
        });
    });
}