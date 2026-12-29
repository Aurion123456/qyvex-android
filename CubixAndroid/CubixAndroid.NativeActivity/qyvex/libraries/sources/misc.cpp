#include "include.hpp"
#include "../registry.hpp"

#include <set>
#include <lmem.h>
#include "../../roblox/update.hpp"
#include <lstate.h>
#include <lgc.h>
#include <lapi.h>
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>
#include "../../../roblox/api/functions.hpp"

static int getgc(lua_State* ls)
{
    LOG_FUNC_CALL( );

    // FILL: getgc walks the local Luau global_State/GC page layout, which is
    // ABI-incompatible with the 2.750.0.2046 dump (dump lua_structs differs).
    luaL_error(ls, "%s", PH_O("getgc is unavailable on this build (FILL: GC layout)"));
    return 0;
}

#if 0
static int getgc_legacy(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const bool include_tables = luaL_optboolean(ls, 1, 0);
    
    global_State* g = ls->global;
    const auto deadmask = otherwhite(g);
    
    lua_newtable(ls);
    
    struct gco_ctxt
    {
        lua_State* ls;
        int n;
        
        bool include_tables;
        int deadmask;
    } ctxt = { ls, 0, include_tables, deadmask };
    
    // we have to freeze gc for safety
    const auto orig_threshold = ls->global->GCthreshold;
    ls->global->GCthreshold = SIZE_MAX;
    
    luaM_visitgco(ls, reinterpret_cast< void* >( &ctxt ), 
    [ ](void* context, lua_Page* page, GCObject* gco) -> bool
    {
        const auto ctxt = reinterpret_cast< gco_ctxt* >( context );
        const auto tt = gco->gch.tt;
        
        if ( (gco->gch.marked ^ WHITEBITS) & ctxt->deadmask )
        {
            if ( tt == LUA_TFUNCTION || tt == LUA_TUSERDATA ||
                ( ctxt->include_tables && tt == LUA_TTABLE ))
            {
                if ( lua_checkstack(ctxt->ls, 1) )
                {
                    ctxt->ls->top->value.gc = gco;
                    ctxt->ls->top->tt = tt;
                    ctxt->ls->top++;
                    
                    lua_rawseti(ctxt->ls, -2, ++ctxt->n);
                }
            }
        }
        
        return false;
    });
    
    // unfreeze gc
    ls->global->GCthreshold = orig_threshold;
    
    return 1;
}
#endif

static int isLuau(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushboolean(ls, true); 
    return 1; 
}

static int getfflag(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto name = luaL_checkstring(ls, 1);

    // FILL: getfflag/flog_getvalue has no 2.750.0.2046 entry.
    if (!rbx::api::functions::flog_getvalue)
        luaL_error(ls, "%s", PH_O("getfflag is unavailable (FILL: flog_getvalue)"));

    std::string value{};
    if (rbx::api::functions::flog_getvalue(name, value, 0))
    {
        lua_pushlstring(ls, value.data(), value.size());
        return 1;
    }
    
    luaL_argerror(ls, 1, PH_O("FFlag does not exist! Are you sure the name is correct?"));
}

static int setfflag(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto name = luaL_checkstring(ls, 1);
    const auto value = luaL_checkstring(ls, 2);

    // FILL: setfflag/flog_setvalue has no 2.750.0.2046 entry.
    if (!rbx::api::functions::flog_getvalue || !rbx::api::functions::flog_setvalue)
        luaL_error(ls, "%s", PH_O("setfflag is unavailable (FILL: flog_setvalue)"));

    std::string retvalue;
    if (!rbx::api::functions::flog_getvalue(name, retvalue, 0))
    {
        luaL_argerror(ls, 1, PH_O("FFlag does not exist! Are you sure the name is correct?"));
    }
    
    rbx::api::functions::flog_setvalue(name, value, 127, 0, 0);
    return 0;
}

static int setfpscap(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto cap = luaL_checknumber(ls, 1);
    static const int min_frame_delay = 1000;
    const int frame_delay = cap <= 0 ? min_frame_delay : static_cast<int>(cap);

    // 2.750.0.2046: fflags::FIntTaskSchedulerTargetFps direct global.
    if (rbx::update::addresses::TaskSchedulerTargetFps)
    {
        *rbx::update::addresses::TaskSchedulerTargetFps = frame_delay;
        return 0;
    }

    // FILL: flog_setvalue is 0; fail closed.
    luaL_error(ls, "%s", PH_O("setfpscap is unavailable (FILL: TaskSchedulerTargetFps)"));
    return 0;
}

static int getfpscap(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    // 2.750.0.2046: fflags::FIntTaskSchedulerTargetFps direct global.
    if (rbx::update::addresses::TaskSchedulerTargetFps)
    {
        lua_pushinteger(ls, *rbx::update::addresses::TaskSchedulerTargetFps);
        return 1;
    }

    // FILL: flog_getvalue is 0; fail closed.
    luaL_error(ls, "%s", PH_O("getfpscap is unavailable (FILL: TaskSchedulerTargetFps)"));
    return 0;
}

auto misc(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );

    using namespace qyvex::libraries;

    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, getgc, PH_O("getgc"));
        
        add_member(ls, isLuau, PH_O("isLuau"));
        
        add_member(ls, getfflag, PH_O("getfflag"));
        add_member(ls, setfflag, PH_O("setfflag"));
        
        add_member(ls, setfpscap, PH_O("setfpscap"));
        add_member(ls, getfpscap, PH_O("getfpscap"));
        
        make_alias(ls, PH_O("getgc"), { PH_O("get_gc"), PH_O("get_garbagecollectables"), PH_O("get_gc_objects") });
        make_alias(ls, PH_O("getfpscap"), { PH_O("get_fps_cap"), PH_O("getframedelay") });
        make_alias(ls, PH_O("setfpscap"), { PH_O("set_fps_cap"), PH_O("setframedelay") });
    });
}