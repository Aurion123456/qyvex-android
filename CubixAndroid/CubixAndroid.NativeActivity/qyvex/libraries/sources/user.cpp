#include "include.hpp"
#include "../registry.hpp"

#include "../../scheduler/scheduler.hpp"
#include "../../../helpers/jni/jni.hpp"
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>

static int setclipboard(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    if ( lua_checkstack(ls, 1) ) // auxiliary tolstring pushes
    {
        size_t Csize;
        auto CStr = luaL_tolstring(ls, 1, &Csize);
        lua_pop(ls, 1);
        
        auto data = std::string(CStr, Csize);
        helpers::jni::set_clipboard_data(data);
    }
    
    return 0;
}

static int getclipboard(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    if ( !lua_checkstack(ls, 1) )
    {
        return 0;
    }
    
    auto data = helpers::jni::get_clipboard_data( );
    
    lua_pushlstring(ls, data.data( ), data.size( ));
    return 1;
}


auto gethwid(lua_State* ls) -> int
{
    LOG_FUNC_CALL( );
    
    if ( !lua_checkstack(ls, 1) )
    {
        return 0;
    }
    
    auto data = helpers::jni::get_hwid( );
    
    lua_pushlstring(ls, data.data( ), data.size( ));
    return 1;
}

auto user_lib(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, setclipboard, PH_O("setclipboard"));
        add_member(ls, getclipboard, PH_O("getclipboard"));
        add_member(ls, gethwid, PH_O("gethwid"));
        
        make_alias(ls, PH_O("setclipboard"), { PH_O("toclipboard"), PH_O("setrbxclipboard") });
        make_alias(ls, PH_O("getclipboard"), { PH_O("fromclipboard") });
        make_alias(ls, PH_O("gethwid"), { PH_O("get_hwid") });
    });
}