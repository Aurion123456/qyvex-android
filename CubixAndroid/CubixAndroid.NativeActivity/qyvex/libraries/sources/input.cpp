#include "../registry.hpp"
#include "include.hpp"
#include "../../../roblox/reflection/instances.hpp"
#include <thread>

int vim_ref{ 0 };

// currently usses VirtualInputManager
// ill pass it to robloxs jni funcs later
static int isrbxactive(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushboolean(ls, true);
    return 1;
}

// Helper Functions
auto getfromvim(lua_State* ls, const char* key) -> void
{
    lua_getref(ls, vim_ref);
    lua_getfield(ls, -1, key);
    lua_remove(ls, -2);
}

auto sendMouseButtonEvent(lua_State* ls, double x, double y, int button, bool down) -> void
{
    getfromvim(ls, PH_O("SendMouseButtonEvent"));
    {
        lua_pushnumber(ls, x);
        lua_pushnumber(ls, y);
        lua_pushnumber(ls, button);
        lua_pushboolean(ls, down);
        lua_getglobal(ls, PH_O("game"));
        lua_pushnumber(ls, 0);
    }
    lua_call(ls, 6, 0);
}

static int mouse1press(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    sendMouseButtonEvent(ls, x, y, 0, true);
    return 0;
}

static int mouse1release(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    sendMouseButtonEvent(ls, x, y, 0, false);
    return 0;
}

static int mouse2press(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    sendMouseButtonEvent(ls, x, y, 1, true);
    return 0;
}

static int mouse2release(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    sendMouseButtonEvent(ls, x, y, 1, false);
    return 0;
}

static int mouse1click(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    sendMouseButtonEvent(ls, x, y, 0, true);
    
    std::this_thread::sleep_for(std::chrono::nanoseconds(200));
    
    sendMouseButtonEvent(ls, x, y, 0, false);
    return 0;
}

static int mouse2click(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    sendMouseButtonEvent(ls, x, y, 1, true);
    
    std::this_thread::sleep_for(std::chrono::nanoseconds(200));
    
    sendMouseButtonEvent(ls, x, y, 1, false);
    return 0;
}

static int mousescroll(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    const auto forward = luaL_optboolean(ls, 3, false);
    
    getfromvim(ls, PH_O("SendMouseWheelEvent"));
    {
        lua_pushnumber(ls, x);
        lua_pushnumber(ls, y);
        lua_pushboolean(ls, forward);
        lua_getglobal(ls, PH_O("game"));
    }
    lua_call(ls, 4, 0);
    return 0;
}

static int mousemoveabs(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto x = luaL_optnumber(ls, 1, 0);
    const auto y = luaL_optnumber(ls, 2, 0);
    
    getfromvim(ls, PH_O("SendMouseMoveEvent"));
    {
        lua_pushnumber(ls, x);
        lua_pushnumber(ls, y);
        lua_getglobal(ls, PH_O("game"));
    }
    lua_call(ls, 3, 0);
    return 0;
}

static int mousemoverel(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto relx = luaL_optnumber(ls, 1, 0);
    const auto rely = luaL_optnumber(ls, 2, 0);
    
    lua_getglobal(ls, PH_O("workspace"));
    lua_getfield(ls, -1, PH_O("CurrentCamera"));
    lua_remove(ls, -2);
    lua_getfield(ls, -1, PH_O("ViewportSize"));
    lua_remove(ls, -2);
    
    lua_getfield(ls, -1, PH_O("X"));
    const auto posX = lua_tonumber(ls, -1); lua_pop(ls, 1);
    
    lua_getfield(ls, -1, PH_O("Y"));
    const auto posY = lua_tonumber(ls, -1); lua_pop(ls, 1);
    
    lua_pop(ls, 1);
    
    const auto x = posX * relx;
    const auto y = posY * rely;
    
    getfromvim(ls, PH_O("SendMouseMoveEvent"));
    {
        lua_pushnumber(ls, x);
        lua_pushnumber(ls, y);
        lua_getglobal(ls, PH_O("game"));
    }
    lua_call(ls, 3, 0);
    return 0;
}

auto input(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, isrbxactive, PH_O("isrbxactive"));
        add_member(ls, mouse1press, PH_O("mouse1press"));
        add_member(ls, mouse1release, PH_O("mouse1release"));
        add_member(ls, mouse2press, PH_O("mouse2press"));
        add_member(ls, mouse2release, PH_O("mouse2release"));
        add_member(ls, mouse1click, PH_O("mouse1click"));
        add_member(ls, mouse2click, PH_O("mouse2click"));
        add_member(ls, mousescroll, PH_O("mousescroll"));
        add_member(ls, mousemoveabs, PH_O("mousemoveabs"));
        add_member(ls, mousemoverel, PH_O("mousemoverel"));

        make_alias(ls, PH_O("isrbxactive"), { PH_O("iswindowactive"), PH_O("isgameactive") });
        
        rbx::reflection::instances::create<rbx::reflection::instances::Instance_t**>(ls, PH_O("VirtualInputManager"));
        vim_ref = lua_ref(ls, -1);
        lua_pop(ls, 1);
    });
}