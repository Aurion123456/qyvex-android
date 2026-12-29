#include "include.hpp"
#include "../registry.hpp"

#include <lstate.h>
#include <lfunc.h>
#include <lobject.h>
#include "../../environment.hpp"
#include "../../../managers/errors/errors.hpp"
#include <oxorany/oxorany_include.h>
#include <lapi.h>
#include <lgc.h>
#include <lmem.h>
#include <lstring.h>

static int debug_getregistry(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_pushvalue(ls, LUA_REGISTRYINDEX);
    return 1;
}

static int debug_getmetatable(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    
    if ( !lua_getmetatable(ls, 1) )
        lua_pushnil( ls ); 
    return 1;
 }

static int debug_setmetatable(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    
    const auto t = lua_type(ls, 2);
    if ( t != LUA_TNIL && t != LUA_TTABLE )
    {
        luaL_typeerror(ls, 2, PH_O("nil or table expected"));
    }
    
    lua_pushvalue(ls, 2);
    lua_setmetatable(ls, 1);
    return 1;
}

auto debug_header_getclosure(lua_State* ls, bool allowCclosure = false, bool popcl = true) -> Closure*
{
    luaL_checkany(ls, 1);
    
    if (!(lua_isfunction(ls, 1) || lua_isnumber(ls, 1)))
    {
        luaL_argerror(ls, 1, PH_O("function or number"));
    }
    
    int level = 0;
    if ( lua_isnumber(ls, 1) )
    {
        level = lua_tointeger(ls, 1);
        
        if ( level <= 0 )
        {
            luaL_argerror(ls, 1, PH_O("invalid stack level."));
        }
    }
    else if ( lua_isfunction(ls, 1) )
    {
        level = -lua_gettop(ls);
    }
    
    lua_Debug ar;
    if ( !lua_getinfo(ls, level, "f", &ar) )
    {
        luaL_argerror(ls, 1, PH_O("invalid stack level."));
    }
    
    if ( !lua_isfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("stack does not point to a function."));
    }
    
    if ( !allowCclosure && lua_iscfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("expected Lua Closure!"));
    }
    
    auto closure = clvalue(luaA_toobject(ls, -1));
    if ( popcl ) lua_pop(ls, 1);
    
    return closure;
}

static int debug_getupvalues(lua_State* ls)
{
    LOG_FUNC_CALL();

    const auto closure = debug_header_getclosure(ls, true, false);

    // Create a table with space for the number of upvalues ( if any )
    lua_createtable(ls, closure->nupvalues, 0);
    for (int i = 0; i < closure->nupvalues; i++)
    {
        if (lua_getupvalue(ls, -2, ++i)) lua_rawseti(ls, -2, i);
    }

    return 1;
}

static int debug_getupvalue(lua_State* ls)
{
    LOG_FUNC_CALL();

    const auto closure = debug_header_getclosure(ls, true, false);
    const auto idx = luaL_checkinteger(ls, 2);

    if (!(closure->nupvalues > 0))
    {
        luaL_argerror(ls, 1, PH_O("function does not have upvalues."));
    }

    if (!(idx >= 1 && idx <= closure->nupvalues))
    {
        luaL_argerror(ls, 2, PH_O("index out of range [1, nupvalues]."));
    }

    if (!lua_getupvalue(ls, -1, idx)) lua_pushnil(ls);
    return 1;
}

static int debug_setupvalue(lua_State* ls)
{
    LOG_FUNC_CALL();

    // dont allow this in C Functions
    const auto closure = debug_header_getclosure(ls, false, false);
    const auto idx = luaL_checkinteger(ls, 2);

    if (!(closure->nupvalues > 0))
    {
        luaL_argerror(ls, 1, PH_O("function does not have upvalues."));
    }

    if (!(idx >= 1 && idx <= closure->nupvalues))
    {
        luaL_argerror(ls, 2, PH_O("index out of range [1, nupvalues]."));
    }

    lua_pushvalue(ls, 3);
    lua_setupvalue(ls, -2, idx);
    return 1;
}

static int debug_getconstants(lua_State* ls)
{
    LOG_FUNC_CALL();

    const auto closure = debug_header_getclosure(ls);
    const auto p = closure->l.p;

    // Create a table with space for the number of constants ( if any )
    lua_createtable(ls, p->sizek, 0);
    for (int i = 0; i < p->sizek; i++)
    {
        TValue k = p->k[i];

        if (k.tt == LUA_TFUNCTION || k.tt == LUA_TTABLE)
        {
            lua_pushnil(ls);
        }
        else
        {
            luaC_threadbarrier(ls) luaA_pushobject(ls, &k);
        }

        lua_rawseti(ls, -2, i + 1);
    }

    return 1;
}

static int debug_getconstant(lua_State* ls)
{
    LOG_FUNC_CALL();

    const auto closure = debug_header_getclosure(ls);
    const auto idx = luaL_checkinteger(ls, 2);
    const auto p = closure->l.p;

    if (!(p->sizek > 0))
    {
        luaL_argerror(ls, 1, PH_O("function does not have constants."));
    }
    
    if (!(idx >= 1 && idx <= p->sizek))
    {
        luaL_argerror(ls, 2, PH_O("index out of range [1, sizek]."));
    }
    
    TValue k = p->k[idx - 1];
    
    if ( k.tt == LUA_TFUNCTION || k.tt == LUA_TTABLE )
    {
        lua_pushnil(ls);
    }
    else
    {
        luaC_threadbarrier(ls) luaA_pushobject(ls, &k);
    }
    
    return 1;
}

static int debug_setconstant(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 3);
    
    const auto closure = debug_header_getclosure(ls);
    const auto idx = luaL_checkinteger(ls, 2);
    const auto p = closure->l.p;
    
    if (!(p->sizek > 0))
    {
        luaL_argerror(ls, 1, PH_O("function does not have constants."));
    }
    
    if (!(idx >= 1 && idx <= p->sizek))
    {
        luaL_argerror(ls, 2, PH_O("index out of range [1, sizek]."));
    }
    
    TValue* k = &p->k[idx - 1];
    
    if ( k->tt == LUA_TFUNCTION || k->tt == LUA_TTABLE )
    {
        return 0;
    }
    else
    {
        if ( k->tt == luaA_toobject(ls, 3)->tt )
        {
            setobj2s(ls, k, luaA_toobject(ls, 3));
        }
    }
    
    return 0;
}

// Clones proto and returns the clone.
// Only important information is cloned.
auto debug_helper_clone_proto(lua_State* ls, Proto* proto) -> Proto*
{
    // Make a new proto.
    // We gotta make new GCObjects for the proto.
    Proto* clone = luaF_newproto(ls);
    
    // Copy constants
    clone->sizek = proto->sizek;
    clone->k = luaM_newarray(ls, proto->sizek, TValue, proto->memcat);
    for ( int j = 0; j < proto->sizek; ++j )
    {
        clone->k[j].tt = proto->k[j].tt;
        clone->k[j].value = proto->k[j].value;
    }
    
    clone->lineinfo = 0;
    clone->locvars = 0;
    clone->nups = 0;
    clone->sizeupvalues = 0;
    clone->sizelineinfo = 0;
    clone->linegaplog2 = 0;
    clone->sizelocvars = 0;
    clone->linedefined = 0;
    
    // Copy debugname and source, make new TStrings
    if ( proto->debugname )
    {
        const auto debugname = getstr(proto->debugname);
        const auto sz = strlen(debugname);
        
        clone->debugname = luaS_newlstr(ls, debugname, sz);
    }
    
    if ( proto->source )
    {
        const auto source = getstr(proto->source);
        const auto sz = strlen(source);
        
        clone->source = luaS_newlstr(ls, source, sz);
    }
    
    clone->numparams = proto->numparams;
    clone->is_vararg = proto->is_vararg;
    clone->maxstacksize = proto->maxstacksize;
    clone->bytecodeid = proto->bytecodeid;
    
    // Set the code to return nothing.
    clone->sizecode = 1;
    clone->code = luaM_newarray(ls, clone->sizecode, Instruction, proto->memcat);
    clone->code[0] = 0x10082; // RETURN [ insn, enc 227 ]
    clone->codeentry = clone->code;
    clone->debuginsn = 0;
    
    // Copy protos
    clone->sizep = proto->sizep;
    clone->p = luaM_newarray(ls, proto->sizep, Proto*, proto->memcat);
    for ( int j = 0; j < proto->sizep; ++j )
    {
        clone->p[j] = debug_helper_clone_proto(ls, proto->p[j]);
    }
    
    return clone;
}

static int debug_getprotos(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto closure = debug_header_getclosure(ls);
    const auto p = debug_helper_clone_proto(ls, closure->l.p); // Proto Clone
    
    // Create a table with space for the number of protos ( if any )
    lua_createtable(ls, p->sizep, 0);
    for ( int i = 0; i < p->sizep; i++ )
    {
        // Make a LClosure for them
        // We want to avoid vulns, hence the clones with empty code
        Proto* proto = p->p[i];
        Closure* pcl = luaF_newLclosure(ls, closure->nupvalues, closure->env, proto);
        
        luaC_threadbarrier(ls) setclvalue(ls, ls->top, pcl) ls->top++;
        
        lua_rawseti(ls, -2, i + 1);
    }
    
    return 1;
}

static int debug_getproto(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto closure = debug_header_getclosure(ls);
    const auto p = closure->l.p;
    
    int idx = luaL_checkinteger(ls, 2);
    
    bool scan_gc = false;
    if ( lua_isboolean(ls, 3) )
    {
        scan_gc = lua_toboolean(ls, 3);
    }
    
    if (!(p->sizep > 0))
    {
        luaL_argerror(ls, 1, PH_O("function does not have protos."));
    }
    
    if (!(idx >= 1 && idx <= p->sizep))
    {
        luaL_argerror(ls, 2, PH_O("index out of range [1, sizep]."));
    }
    
    // Get the proto and make a LClosure for it
    Proto* proto = p->p[idx - 1];
    
    if ( scan_gc )
    {
        int index = 1;
        lua_newtable(ls);
        
        global_State* g = ls->global;
        const auto deadmask = otherwhite(g);
        
        struct gco_ctxt
        {
            lua_State* ls;
            int n;
            
            int deadmask;
            Proto* pcl_p;
        } ctxt = { ls, index, deadmask, proto };
        
        luaM_visitgco(ls, reinterpret_cast< void* >( &ctxt ), 
        [ ](void* context, lua_Page* page, GCObject* gco) -> bool
        {
            const auto ctxt = reinterpret_cast< gco_ctxt* >( context );
            const auto tt = gco->gch.tt;
            
            if ( tt != LUA_TFUNCTION )
            {
                return false;
            }

            if ( (gco->gch.marked ^ WHITEBITS) & ctxt->deadmask )
            {
                const auto cl = gco2cl(gco);
                if ( !cl->isC )
                {
                    if ( cl->l.p == ctxt->pcl_p )
                    {
                        ctxt->ls->top->value.gc = gco;
                        ctxt->ls->top->tt = tt;
                        ctxt->ls->top++;
                        
                        lua_rawseti(ctxt->ls, -2, ctxt->n++);
                    }
                }
            }
            
            return false;
        });
    }
    else
    {
        const auto clone = debug_helper_clone_proto(ls, proto);
        Closure* pcl = luaF_newLclosure(ls, closure->nupvalues, closure->env, clone);
        
        luaC_threadbarrier(ls) setclvalue(ls, ls->top, pcl) ls->top++;
    }
    
    return 1;
}

static int debug_getstack(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    
    if (!(lua_isfunction(ls, 1) || lua_isnumber(ls, 1)))
    {
        luaL_argerror(ls, 1, PH_O("function or number"));
    }
    
    int level = 0;
    if ( lua_isnumber(ls, 1) )
    {
        level = lua_tointeger(ls, 1);
        
        if ( level <= 0 )
        {
            luaL_argerror(ls, 1, PH_O("invalid stack level."));
        }
    }
    else if ( lua_isfunction(ls, 1) )
    {
        level = -lua_gettop(ls);
    }
    
    lua_Debug ar;
    if ( !lua_getinfo(ls, level, "f", &ar) )
    {
        luaL_argerror(ls, 1, PH_O("invalid stack level."));
    }
    
    if ( !lua_isfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("stack does not point to a function."));
    }
    
    if ( lua_iscfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("expected Lua Closure"));
    }
    
    lua_pop(ls, 1); // pop the closure since we dont need it
    
    auto ci = ls->ci[-level];

    if (lua_isnumber(ls, 2))
    {
        const auto idx = lua_tointeger(ls, 2) - 1;
        
        if (idx >= cast_int(ci.top - ci.base) || idx < 0)
        {
            luaL_argerror(ls, 2, PH_O("Invalid stack index."));
        }
        
        auto val = ci.base + idx;
        luaC_threadbarrier(ls) luaA_pushobject(ls, val);
    }
    else 
    {
        int idx = 0;
        lua_newtable(ls);
        
        for ( auto val = ci.base; val < ci.top; val++ )
        {
            lua_pushinteger(ls, idx++ + 1);
            
            luaC_threadbarrier(ls) luaA_pushobject(ls, val);
            
            lua_settable(ls, -3);
        }
    }
    
    return 1;
}

static int debug_setstack(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    
    if (!(lua_isfunction(ls, 1) || lua_isnumber(ls, 1)))
    {
        luaL_argerror(ls, 1, PH_O("function or number"));
    }
    
    int level = 0;
    if ( lua_isnumber(ls, 1) )
    {
        level = lua_tointeger(ls, 1);
        
        if ( level <= 0 )
        {
            luaL_argerror(ls, 1, PH_O("invalid stack level."));
        }
    }
    else if ( lua_isfunction(ls, 1) )
    {
        level = -lua_gettop(ls);
    }
    
    lua_Debug ar;
    if ( !lua_getinfo(ls, level, "f", &ar) )
    {
        luaL_argerror(ls, 1, PH_O("invalid stack level."));
    }
    
    if ( !lua_isfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("stack does not point to a function."));
    }
    
    if ( lua_iscfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("expected Lua Closure"));
    }
    
    lua_pop(ls, 1); // pop the closure since we dont need it
    
    luaL_checkany(ls, 3);
    
    auto ci = ls->ci[-level];
    
    const auto idx = luaL_checkinteger(ls, 2) - 1;
    if ( idx >= cast_int(ci.top - ci.base) || idx < 0 ) 
    {
        luaL_argerror(ls, 2, PH_O("Invalid stack index."));
    }
    
    if ( (ci.base + idx)->tt != luaA_toobject(ls, 3)->tt )
    {
        luaL_argerror(ls, 3, PH_O("Source type does not match the Target type."));
    }
    
    setobj2s(ls, (ci.base + idx), luaA_toobject(ls, 3))
    return 0;
}

static int debug_getinfo(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 1);
    
    if (!(lua_isfunction(ls, 1) || lua_isnumber(ls, 1)))
    {
        luaL_argerror(ls, 1, PH_O("function or number"));
    }
    
    int level;
    if ( lua_isnumber(ls, 1) )
    {
        level = lua_tointeger(ls, 1);
    }
    else
    {
        level = -lua_gettop(ls);
    }
    
    auto desc = lua_isstring(ls, 2) ? lua_tostring(ls, 2) : "sluanf";
    
    lua_Debug ar;
    if ( !lua_getinfo(ls, level, desc, &ar) )
    {
        luaL_argerror(ls, 1, PH_O("invalid stack level."));
    }
    
    if ( !lua_isfunction(ls, -1) )
    {
        luaL_argerror(ls, 1, PH_O("stack does not point to a function."));
    }
    
    lua_newtable(ls);
    {
        if (std::strchr(desc, 's'))
        {
            lua_pushstring(ls, ar.source);
            lua_setfield(ls, -2, "source");
            
            lua_pushstring(ls, ar.short_src);
            lua_setfield(ls, -2, "short_src");
            
            lua_pushstring(ls, ar.what);
            lua_setfield(ls, -2, "what");
            
            lua_pushinteger(ls, ar.linedefined);
            lua_setfield(ls, -2, "linedefined");
        }
        
        if (std::strchr(desc, 'l'))
        {
            lua_pushinteger(ls, ar.currentline);
            lua_setfield(ls, -2, "currentline");
        }
        
        if (std::strchr(desc, 'u'))
        {
            lua_pushinteger(ls, ar.nupvals);
            lua_setfield(ls, -2, "nups");
        }
        
        if (std::strchr(desc, 'a'))
        {
            lua_pushinteger(ls, ar.isvararg);
            lua_setfield(ls, -2, "is_vararg");
            
            lua_pushinteger(ls, ar.nparams);
            lua_setfield(ls, -2, "numparams");
        }
        
        if (std::strchr(desc, 'n'))
        {
            lua_pushstring(ls, ar.name);
            lua_setfield(ls, -2, "name");
        }
        
        if (std::strchr(desc, 'f'))
        {
            lua_pushvalue(ls,-2);
            lua_remove(ls,-3);
            lua_setfield(ls, -2, "func");
        }
    }
    
    return 1;
}

static int debug_isvalidlevel(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    int level = 0;
    if ( lua_isnumber(ls, 1) )
    {
        level = lua_tointeger(ls, 1);
        
        if ( level <= 0 )
        {
            luaL_argerror(ls, 1, PH_O("invalid stack level."));
        }
    }
    else if ( lua_isfunction(ls, 1) )
    {
        level = -lua_gettop(ls);
    }
    
    lua_Debug ar;
    if ( !lua_getinfo(ls, level, "f", &ar) )
    {
        luaL_argerror(ls, 1, PH_O("invalid stack level."));
    }
    
    lua_pushboolean(ls, lua_isfunction(ls, -1));
    return 1;
}

static int getcurrentline(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    int level{ 1 };
    if ( lua_isnumber(ls, 1) )
    {
        level = lua_tointeger(ls, 1);
        
        if ( level <= 0 )
        {
            luaL_argerror(ls, 1, PH_O("invalid stack level."));
        }
    }
    
    lua_Debug ar;
    if ( !lua_getinfo(ls, level, "l", &ar) )
    {
        luaL_argerror(ls, 1, PH_O("invalid stack level."));
    }
    
    lua_pushinteger(ls, ar.currentline);
    return 1;
}

static int debug_getcallstack(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    lua_State* thread = lua_isthread(ls, 1) ? lua_tothread(ls, 1) : ls;
    
    int idx = 1;
    lua_newtable(ls);
    {
        while ( idx < lua_stackdepth(thread) )
        {
            lua_Debug ar;
            lua_getinfo(thread, idx, "f", &ar);
            /*
            lua_newtable(ls);
            {
                lua_pushstring(ls, ar.source);
                lua_setfield(ls, -2, "source");
                
                lua_pushstring(ls, ar.short_src);
                lua_setfield(ls, -2, "short_src");
                
                lua_pushstring(ls, ar.what);
                lua_setfield(ls, -2, "what");
                
                lua_pushinteger(ls, ar.linedefined);
                lua_setfield(ls, -2, "linedefined");
                
                if ( strcmp(ar.what, "Lua") == 0 )
                {
                    lua_pushinteger(ls, ar.currentline);
                    lua_setfield(ls, -2, "currentline");
                }
                
                lua_pushinteger(ls, ar.nupvals);
                lua_setfield(ls, -2, "nups");
                
                lua_pushinteger(ls, ar.isvararg);
                lua_setfield(ls, -2, "is_vararg");
                
                lua_pushinteger(ls, ar.nparams);
                lua_setfield(ls, -2, "numparams");
                
                lua_pushstring(ls, ar.name);
                lua_setfield(ls, -2, "name");
                
                lua_pushvalue(thread, -2);
                lua_remove(thread, -3);
                lua_xmove(thread, ls, 1);
                lua_setfield(ls, -2, "func");
            }
            */
            lua_xmove(thread, ls, 1);
            lua_rawseti(ls, -2, idx++);
        }
    }
    
    return 1;
}

auto debug(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, getcurrentline, PH_O("getcurrentline"));
    });
    
    make_lib(ls, PH_O("debug"), [=]( ) {
        add_member(ls, debug_getregistry, PH_O("getregistry"));
        add_member(ls, debug_getmetatable, PH_O("getmetatable"));
        add_member(ls, debug_setmetatable, PH_O("setmetatable"));
        
        add_member(ls, debug_getupvalues, PH_O("getupvalues"));
        add_member(ls, debug_getupvalue, PH_O("getupvalue"));
        add_member(ls, debug_setupvalue, PH_O("setupvalue"));
        
        add_member(ls, debug_getconstants, PH_O("getconstants"));
        add_member(ls, debug_getconstant, PH_O("getconstant"));
        add_member(ls, debug_setconstant, PH_O("setconstant"));
        
        add_member(ls, debug_getprotos, PH_O("getprotos"));
        add_member(ls, debug_getproto, PH_O("getproto"));
        
        add_member(ls, debug_getstack, PH_O("getstack"));
        add_member(ls, debug_setstack, PH_O("setstack"));
        
        add_member(ls, debug_getinfo, PH_O("getinfo"));
        add_member(ls, debug_isvalidlevel, PH_O("isvalidlevel"));
        add_member(ls, debug_getcallstack, PH_O("getcallstack"));
        
        // Aliases
        const auto rbx_state = qyvex::g_Environment->get_roblox_main( );
        const auto top = lua_gettop(rbx_state);
        
        lua_getglobal(rbx_state, PH_O("debug"));
        
        lua_pushnil(rbx_state);
        while ( lua_next(rbx_state, -2) )
        {
            lua_pushvalue(rbx_state, -2);
            lua_pushvalue(rbx_state, -2);
            lua_xmove(rbx_state, ls, 2);
            
            lua_settable(ls, -3);
            
            lua_pop(rbx_state, 1);
        }
        
        lua_settop(rbx_state, top);
        
        // Aliases
        make_alias(ls, PH_O("getcurrentline"), { PH_O("getcurrentline") }, false);
        
        make_alias(ls, PH_O("getupvalues"), { PH_O("getupvalues") }, true, false);
        make_alias(ls, PH_O("getupvalue"), { PH_O("getupvalue") }, true, false);
        make_alias(ls, PH_O("setupvalue"), { PH_O("setupvalue") }, true, false);
        
        make_alias(ls, PH_O("getconstants"), { PH_O("getconstants") }, true, false);
        make_alias(ls, PH_O("getconstant"), { PH_O("getconstant") }, true, false);
        make_alias(ls, PH_O("setconstant"), { PH_O("setconstant") }, true, false);
        
        make_alias(ls, PH_O("getprotos"), { PH_O("getprotos") }, true, false);
        make_alias(ls, PH_O("getproto"), { PH_O("getproto") }, true, false);
        
        make_alias(ls, PH_O("getstack"), { PH_O("getstack") }, true, false);
        make_alias(ls, PH_O("setstack"), { PH_O("setstack") }, true, false);
        
        make_alias(ls, PH_O("getinfo"), { PH_O("getinfo") }, true, false);
        make_alias(ls, PH_O("isvalidlevel"), { PH_O("isvalidlevel"), PH_O("validlevel") }, true, false);
        make_alias(ls, PH_O("isvalidlevel"), { PH_O("validlevel") }, false, false);
        make_alias(ls, PH_O("getcallstack"), { PH_O("getcallstack") }, true, false);
    });
}