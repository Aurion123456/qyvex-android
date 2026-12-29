#include "../registry.hpp"
#include "include.hpp"

#include <utility>

#include "../../../roblox/reflection/instances.hpp"
#include "../../../roblox/reflection/descriptors.hpp"
#include "../../../roblox/reflection/functions.hpp"
#include "../../../roblox/reflection/types.hpp"
#include "../../../roblox/classes.hpp"
#include "../../../roblox/api/functions.hpp"
#include "../../environment.hpp"
#include <tuple>
#include <map>
#include "../../../roblox/security/security.hpp"

static int gethui(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("CoreGui")))
    {
        luaL_error(ls, "%s", PH_O("Failed to Get CoreGui!"));
    }
    
    return 1;
}

static int getproperties(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    
    const auto inst = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto class_desc = inst->class_descriptor;
    
    lua_newtable(ls);
    
    int i = 0;
    const auto descs = class_desc->TypedPropertyDescriptorsContainer.descriptors;
    for (const auto& desc : descs)
    {
        const auto prop_name = desc->name;
        if (!prop_name.empty())
        {
            lua_pushstring(ls, prop_name.c_str());
            lua_rawseti(ls, -2, ++i);
        }
    }
    
    return 1;
}

static int gethiddenproperties(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    
    const auto inst = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto class_desc = inst->class_descriptor;
    
    lua_newtable(ls);
    
    int i = 0;
    const auto descs = class_desc->TypedPropertyDescriptorsContainer.descriptors;
    for (const auto& desc : descs)
    {
        const auto prop_name = desc->name;
        if (!prop_name.empty())
        {
            // Property is scriptable aka not hidden
            if (((desc->scriptable >> 5) & 1)) continue;
            
            lua_pushstring(ls, prop_name.c_str());
            lua_rawseti(ls, -2, ++i);
        }
    }
    
    return 1;
}

// returns property name and descriptor
auto header_get_property_desc(lua_State* ls) -> std::pair<const char*, rbx::reflection::descriptors::typedproperty_descriptor_t*>
{
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    
    const auto inst = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto class_desc = inst->class_descriptor;
    
    int atom;
    const auto prop_name = lua_tostringatom(ls, 2, &atom);
    if ( !prop_name )
    {
        luaL_error(ls, "%s", PH_O("Property name was null!"));
    }
    
    const auto ktablecode = rbx::reflection::descriptors::get_ktablecode(atom);
    const auto desc_container = rbx::reflection::descriptors::find_descriptor<rbx::reflection::descriptors::typedproperty_descriptor_t*>(class_desc, ktablecode);
    if (desc_container.second != rbx::reflection::descriptors::property)
    {
        luaL_error(ls, PH_O("%s.%s is not a property."), class_desc->name.c_str(), prop_name);
    }
    
    if (const auto desc = desc_container.first)
    {
        return { prop_name, desc };
    }
    /*
    const auto descs = class_desc->TypedPropertyDescriptorsContainer.descriptors;
    for ( const auto& desc : descs )
    {
        if ( desc->name == prop_name )
        {
            const auto result = std::make_pair(prop_name, desc);
            return result;
        }
    }
    */
    luaL_error(ls, PH_O("Could not find property %s.%s in Instance %s"), class_desc->name.c_str( ), prop_name, inst->get_name().c_str( ));
}

static int getcallbackvalue(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    
    const auto return_raw = luaL_optboolean(ls, 3, false);

    const auto inst = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto class_desc = inst->class_descriptor;
    
    int atom;
    const auto cb_name = lua_tostringatom(ls, 2, &atom);
    if (!cb_name)
    {
        luaL_error(ls, "%s", PH_O("Callback name was null!"));
    }
    
    const auto ktablecode = rbx::reflection::descriptors::get_ktablecode(atom);
    const auto desc_container = rbx::reflection::descriptors::find_descriptor<rbx::reflection::descriptors::CallbackDescriptor_t*>(class_desc, ktablecode);
    if (desc_container.second != rbx::reflection::descriptors::callback)
    {
        luaL_error(ls, PH_O("%s.%s is not a callback."), class_desc->name.c_str( ), cb_name);
    }

    const auto cb_desc = desc_container.first;
    if (!cb_desc)
    {
        luaL_error(ls, "%s", PH_O("Failed to get Callback Descriptor!"));
    }
    
    // in the instance theres a field for the callback which is a std::function
    // in callbackdesc->member is the offset where this field is located in instance.
    auto linst = inst->cast<int64_t>();
    if (inst->isA(PH_O("DataModel")))
    { // FILL: get_datamodel_from_instance is unresolved (0).
        if (!rbx::reflection::functions::get_datamodel_from_instance)
            luaL_error(ls, "%s", PH_O("get_datamodel_from_instance unresolved (FILL)"));
        linst = rbx::reflection::functions::get_datamodel_from_instance(linst);
        if (!linst)
            luaL_error(ls, "%s", PH_O("Failed to get DataModel (FILL)"));
    }
    
    // simple struct to simplify things, thanks gdb for making things easier
    // Sync: std::function<std::bind<RBX::Reflection::Tuple(function, _1, cachedCallbackThread)>>
    // Async: std::function<std::bind<void(function, _1, _2, _3, cachedCallbackThread)>>
    struct std_bind {
        //void* boundfunc; // 0
        
        // tuple start
        rbx::weak_function_ref_t function; // 8
        rbx::weak_thread_ref_t* cachedCallbackThread;
        // tuple end
    };
    
    struct std_value_func {
        void* vftable; // 0
        std_bind bind; // bind + 8
    };
    
    struct std_func_func__ {
        std::uint8_t __buf_[32]; // func.__f_.__buf_.__lx_
        
        std_value_func* __f_; // 32
    };

    struct std_func {
        std::uint8_t gap0[16];

        std_func_func__* __f; // 16
    };
    
    std_func* bound_instance_callback;
    if (cb_desc->async)
    {
        const auto boundcb = reinterpret_cast<rbx::reflection::descriptors::BoundAsyncCallbackDescriptor_t*>(cb_desc);
        bound_instance_callback = reinterpret_cast<std_func*>(linst + boundcb->member);
    }
    else
    {
        const auto boundcb = reinterpret_cast<rbx::reflection::descriptors::BoundSyncCallbackDescriptor_t*>(cb_desc);
        bound_instance_callback = reinterpret_cast<std_func*>(linst + boundcb->setter->member);
    }
    
    const auto weakfuncref = bound_instance_callback->__f->__f_->bind.function;
    const auto liveThreadRef = weakfuncref.liveThreadRef;
    if (liveThreadRef)
    {
        const auto callbackThread = liveThreadRef->th;

        lua_getref(callbackThread, liveThreadRef->ref_id);
        lua_xmove(callbackThread, ls, 1);

        if (!return_raw)
        {
            const auto tt = lua_type(ls, -1);
            auto is_valid = (tt == LUA_TFUNCTION);

            if (!is_valid && tt == LUA_TTABLE)
            {
                is_valid = luaL_getmetafield(ls, -1, PH_O("__call")) ? lua_isfunction(ls, -1) : false;
            }

            if (!is_valid)
            {
                lua_pop(ls, 1);
                lua_pushnil(ls);
            }
        }
    }
    else
    {
        lua_pushnil(ls);
    }
    
    return 1;
}

static int gethiddenproperty(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto prop_pair = header_get_property_desc(ls);
    
    const auto prop_name = prop_pair.first;
    const auto prop_desc = prop_pair.second;
    if ( prop_desc == nullptr )
    {
        lua_pushnil(ls);
        lua_pushnil(ls);
        return 2;
    }

    const auto scriptable = prop_desc->scriptable;
    const auto property_typename = prop_desc->type->name;
    if ( property_typename == PH_O("SecurityCapabilities") )
    {
        lua_pushnil(ls);
    }
    else if ( property_typename == PH_O("BinaryString") )
    {
        lua_pushnil(ls);
    }
    else if ( property_typename == PH_O("SharedString") )
    {
        const auto impl = prop_desc->get_set_impl;
        std::string buffer;
        
        lua_pushlstring(ls, buffer.data( ), buffer.size( ));
    }
    else
    {
        if ( ((scriptable >> 5) & 1) )
        {
            lua_getfield(ls, 1, prop_name);
        }
        else 
        {
            // TODO: Support special types
            prop_desc->scriptable = (true << 5);
            
            lua_getfield(ls, 1, prop_name);
            
            prop_desc->scriptable = scriptable;
        }
    }
    
    lua_pushboolean(ls, (scriptable & 0x20) == 0);
    return 2;
}

static int sethiddenproperty(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checkany(ls, 3);
    
    const auto prop_pair = header_get_property_desc(ls);
    
    const auto prop_name = prop_pair.first;
    const auto prop_desc = prop_pair.second;
    if ( prop_desc == nullptr )
    {
        lua_pushnil(ls);
        lua_pushnil(ls);
        return 2;
    }
    
    auto scriptable = prop_desc->scriptable;
    if ( ((scriptable >> 5) & 1) )
    {
        lua_pushvalue(ls, 3);
        lua_setfield(ls, 1, prop_name);
    }
    else
    {
        // TODO: Support special types
        prop_desc->scriptable = (true << 5);
        
        lua_pushvalue(ls, 3);
        lua_setfield(ls, 1, prop_name);
        
        prop_desc->scriptable = scriptable;
    }
    
    lua_pushboolean(ls, ((scriptable & 0x20) >> 5) ^ 1);
    return 2;
}

static int setscriptable(lua_State* ls)
{
    LOG_FUNC_CALL();
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    luaL_checktype(ls, 3, LUA_TBOOLEAN);
    
    const auto prop_desc = header_get_property_desc(ls).second;
    if (prop_desc == nullptr)
    {
        lua_pushnil(ls);
        return 1;
    }
    
    const auto inst = *rbx::reflection::instances::get<int64_t*>(ls, 1);
    const auto prop_name = lua_tostring(ls, 2);
    const bool scriptable_set = lua_toboolean(ls, 3);
    
    auto scriptable_map = qyvex::g_Environment->scriptable_map_getprops(inst);
    
    bool old_scriptable;
    
    const auto property_scriptable_m = scriptable_map.find( prop_name );
    if (property_scriptable_m == scriptable_map.end())
    {
        old_scriptable = ((prop_desc->scriptable >> 5) & 1);
    }
    else
    {
        old_scriptable = property_scriptable_m->second;
    }

    qyvex::g_Environment->scriptable_map_setprop(inst, prop_name, scriptable_set);

    lua_pushboolean(ls, old_scriptable);
    return 1;
}

static int isscriptable(lua_State* ls)
{
    LOG_FUNC_CALL();
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    
    const auto prop_desc = header_get_property_desc(ls).second;
    if (prop_desc == nullptr)
    {
        lua_pushnil(ls);
        return 1;
    }
    
    const auto inst = *rbx::reflection::instances::get<int64_t*>(ls, 1);
    const auto prop_name = lua_tostring(ls, 2);
    
    auto scriptable_map = qyvex::g_Environment->scriptable_map_getprops(inst);
    
    bool scriptable{ false };
    
    const auto property_scriptable_m = scriptable_map.find( prop_name );
    if (property_scriptable_m == scriptable_map.end())
    {
        scriptable = ((prop_desc->scriptable >> 5) & 1);
        qyvex::g_Environment->scriptable_map_setprop(inst, prop_name, scriptable);
    }
    else
    {
        scriptable = property_scriptable_m->second;
    }
    
    lua_pushboolean(ls, scriptable);
    return 1;
}

static int getinstances(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    int idx = 1;
    lua_newtable(ls);
    
    if ( !rbx::reflection::instances::get_instance_list(ls) ) return 0;
    
    lua_pushnil(ls);
    while ( lua_next(ls, -2) )
    {
        if (rbx::reflection::types::get_lua_type(ls, -1) != PH_O("Instance"))
        {
            lua_pop(ls, 1);
        }
        else
        {
            lua_rawseti(ls, -4, idx++);
        }
    }
    lua_pop(ls, 1);
    
    return 1;
}

static int getnilinstances(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    int idx = 1;
    lua_newtable(ls);
    
    if ( !rbx::reflection::instances::get_instance_list(ls) ) return 0;
    
    lua_pushnil(ls);
    while ( lua_next(ls, -2) )
    {
        const auto tt = lua_getfield(ls, -1, PH_O("Parent"));
        lua_pop(ls, 1);
        
        if ( rbx::reflection::types::get_lua_type(ls, -1) != PH_O("Instance") || tt )
            lua_pop(ls, 1);
        else
            lua_rawseti(ls, -4, idx++);
    }
    lua_pop(ls, 1);
    
    return 1;
}

static int getscripts(lua_State* ls)
{
    LOG_FUNC_CALL();
    
    int idx = 1;
    lua_newtable(ls);
    
    lua_pushcclosure(ls, getinstances, nullptr, 0);
    lua_call(ls, 0, 1);
    
    lua_pushnil(ls);
    while ( lua_next(ls, -2) )
    {
        const auto inst = *reinterpret_cast<rbx::reflection::instances::Instance_t**>(lua_touserdata(ls, -1));
        
        if (!inst->isA(PH_O("ModuleScript")) && !inst->isA(PH_O("LocalScript")))
        {
            lua_pop(ls, 1);
        }
        else
        {
            lua_rawseti(ls, -4, idx++);
        }
    }
    lua_pop(ls, 1);
    
    return 1;
}

static int getmodules(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    int idx = 1;
    lua_newtable(ls);
    
    lua_pushcclosure(ls, getinstances, nullptr, 0);
    lua_call(ls, 0, 1);

    lua_pushnil(ls);
    while ( lua_next(ls, -2) )
    {
        const auto inst = *reinterpret_cast<rbx::reflection::instances::Instance_t**>(lua_touserdata(ls, -1));
        
        if (!inst->isA(PH_O("ModuleScript")))
            lua_pop(ls, 1);
        else
        {
            lua_rawseti(ls, -4, idx++);
        }
    }
    lua_pop(ls, 1);

    return 1;
}

static int getloadedmodules(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto excludeCore = luaL_optboolean(ls, 1, false);
    
    int idx = 1;
    lua_newtable(ls);
    
    lua_pushcclosure(ls, getinstances, nullptr, 0);
    lua_call(ls, 0, 1);
    
    lua_pushnil(ls);
    while (lua_next(ls, -2))
    {
        const auto inst = *reinterpret_cast<rbx::reflection::instances::Instance_t**>(lua_touserdata(ls, -1));
        
        if ( !inst->isA(PH_O("ModuleScript")) ||
            ( excludeCore &&
            (rbx::reflection::types::is_descendant_of_service(ls, -1, PH_O("CoreGui")) ||
             rbx::reflection::types::is_descendant_of_service(ls, -1, PH_O("CorePackages"))) ))
            lua_pop(ls, 1);
        else
            lua_rawseti(ls, -4, idx++);
    }
    lua_pop(ls, 1);
    
    return 1;
}

static int fireclickdetector(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    rbx::reflection::types::check_class_name(ls, 1, PH_O("ClickDetector"));
    
    const auto detector = *rbx::reflection::instances::get<int64_t*>(ls, 1);
    float distance = 0.0;
    const char* event = PH_O("MouseClick");

    if (lua_isnumber(ls, 2))
    {
        distance = static_cast<float>(luaL_optnumber(ls, 2, 0));
        event = luaL_optstring(ls, 3, PH_O("MouseClick"));
    }
    else if (lua_isstring(ls, 2))
    {
        event = luaL_optstring(ls, 3, PH_O("MouseClick"));
    }
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("Players")))
    {
        luaL_error(ls, "%s", PH_O("Failed to get Players!"));
    }
    
    const auto tt = lua_getfield(ls, -1, PH_O("LocalPlayer"));
    if (tt != LUA_TUSERDATA)
    {
        luaL_error(ls, "%s", PH_O("Failed to get LocalPlayer!"));
    }
    
    const auto player = *rbx::reflection::instances::get<int64_t*>(ls, -1);
    lua_pop(ls, 2);
    
    // FILL: click functions come from stale android_dump fallbacks; guard null.
    if ( strcmp(event, PH_O("MouseClick")) == 0 )
    {
        if (rbx::reflection::functions::clickdtc_mouseclick)
            rbx::reflection::functions::clickdtc_mouseclick(detector, distance, player);
    }
    else if ( strcmp(event, PH_O("MouseHoverLeave")) == 0 )
    {
        if (rbx::reflection::functions::clickdtc_mousehoverleave)
            rbx::reflection::functions::clickdtc_mousehoverleave(detector, player);
    }
    else if ( strcmp(event, PH_O("MouseHoverEnter")) == 0 )
    { // Haven't found
        if (rbx::reflection::functions::clickdtc_mouseclick)
            rbx::reflection::functions::clickdtc_mouseclick(detector, distance, player);
    }
    else if ( strcmp(event, PH_O("RightMouseClick")) == 0 )
    { // havent found
        if (rbx::reflection::functions::clickdtc_mouseclick)
            rbx::reflection::functions::clickdtc_mouseclick(detector, distance, player);
    }
    
    return 0;
}

static int fireproximityprompt(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    rbx::reflection::types::check_class_name(ls, 1, PH_O("ProximityPrompt"));
    
    const auto prompt = *rbx::reflection::instances::get<int64_t*>(ls, 1);
    if (!rbx::reflection::functions::fire_proximity_prompt)
        luaL_error(ls, "%s", PH_O("fire_proximity_prompt unresolved (FILL)"));
    rbx::reflection::functions::fire_proximity_prompt(prompt);
    
    return 0;
}

static int firetouchinterest(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TUSERDATA);
   
    const auto p1 = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto p2 = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 2);
    const auto untouch = lua_isboolean(ls, 3) ? luaL_optboolean(ls, 3, false) : luaL_optnumber(ls, 3, 0);

    if (!p1->isA(PH_O("BasePart")) || !p2->isA(PH_O("BasePart")))
    {
        luaL_error(ls, "%s", PH_O("Both Instances must inherit from BasePart"));
    }
    
    const auto primitive_a = *reinterpret_cast<int64_t*>(p1->cast<int64_t>() + rbx::update::offsets::primitive);
    const auto primitive_b = *reinterpret_cast<int64_t*>(p2->cast<int64_t>() + rbx::update::offsets::primitive);
    
    if ( !primitive_a || !primitive_b )
    {
        luaL_error(ls, "%s", PH_O("No Primitives found for BaseParts passed to firetouchtransmitter!"));
    }
    
    // FILL: primitive->world offset is unconfirmed (0); fail closed.
    if (!rbx::update::offsets::world)
        luaL_error(ls, "%s", PH_O("primitive world offset unresolved (FILL)"));
    if (!rbx::reflection::functions::fire_touch_interest)
        luaL_error(ls, "%s", PH_O("fire_touch_interest unresolved (FILL)"));

    const auto world = *reinterpret_cast<int64_t*>(primitive_a + rbx::update::offsets::world);
    if ( !world )
    {
        luaL_error(ls, "%s", PH_O("Failed to get world!"));
    }
    
    rbx::reflection::functions::fire_touch_interest(world, primitive_a, primitive_b, untouch, 0);
    return 0;
}

// id put this in rbx::reflection::classes but its better here
/*
    MeshPart : { "PhysicsData", "InitialSize" }
    UnionOperation : { "AssetId", "ChildData", "FormFactor", "InitialSize", "MeshData", "PhysicsData" }
    Terrain : { "SmoothGrid", "MaterialColors" }
*/
std::map< std::string, std::list<std::string> > SpecialInfo_Map = {
    { "MeshPart", { "PhysicsData", "InitialSize" } },

    { "UnionOperation", { "AssetId", "ChildData",
                                        "FormFactor", "InitialSize",
                                        "MeshData", "PhysicsData" } },

    { "Terrain", { "SmoothGrid", "MaterialColors" } }
};

static int getspecialinfo(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    
    const auto inst = *rbx::reflection::instances::get<rbx::reflection::instances::Instance_t**>(ls, 1);
    const auto classname = inst->class_descriptor->name;
    
    int idx = 1;
    lua_newtable(ls);
    {
        lua_pushcclosure(ls, gethiddenproperty, nullptr, 0);
        
        const auto info = SpecialInfo_Map[classname];
        for ( const auto& key : info )
        {
            lua_pushvalue(ls, -1);
            {
                lua_pushvalue(ls, 1);
                lua_pushlstring(ls, key.c_str( ), key.size( ));
            }
            lua_call(ls, 2, 1);
            
            lua_rawseti(ls, -3, idx++);
        }
        
        lua_pop(ls, 1);
    }
    
    return 1;
}

static int setsimulationradius(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TNUMBER);
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("Players")))
    {
        luaL_error(ls, "%s", PH_O("Failed to Get Players!"));
    }
    
    const auto tt = lua_getfield(ls, -1, PH_O("LocalPlayer"));
    if (tt != LUA_TUSERDATA)
    {
        luaL_error(ls, "%s", PH_O("Failed to get LocalPlayer!"));
    }
    
    lua_pushcclosure(ls, sethiddenproperty, nullptr, 0);
    {
        lua_pushvalue(ls, -2); // LocalPlayer
        lua_pushstring(ls, PH_O("SimulationRadius"));
        lua_pushvalue(ls, 1);
    }
    lua_call(ls, 3, 0);
    
    if (lua_isnumber(ls, 2))
    {
        lua_pushcclosure(ls, sethiddenproperty, nullptr, 0);
        {
            lua_pushvalue(ls, -2); // LocalPlayer
            lua_pushstring(ls, PH_O("MaximumSimulationRadius"));
            lua_pushvalue(ls, 2);
        }
        lua_call(ls, 3, 0);
    }
    
    return 0;
}

static int isnetworkowner(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("Players")))
    {
        luaL_error(ls, "%s", PH_O("Failed to get Players!"));
    }
    
    const auto tt = lua_getfield(ls, -1, PH_O("LocalPlayer"));
    if (tt != LUA_TUSERDATA)
    {
        luaL_error(ls, "%s", PH_O("Failed to get LocalPlayer!"));
    }
    
    const auto localplayer = *rbx::reflection::instances::get<int64_t*>(ls, -1);
    lua_pop(ls, 2);
    
    // FILL: script_context/get_datamodel_from_instance and the old DataModel
    // servercheck offset (2552) are unverified in 2.750.0.2046; call the method
    // without toggling memory and compare the result.
    lua_getfield(ls, 1, PH_O("GetNetworkOwner"));
    {
        lua_pushvalue(ls, 1);
    }
    lua_call(ls, 1, 1);
    
    const auto netowner_slot = rbx::reflection::instances::get<int64_t*>(ls, -1);
    const auto netowner = netowner_slot ? *netowner_slot : 0;
    
    lua_pushboolean(ls, netowner == localplayer);
    return 1;
}

auto reflection(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, gethui, PH_O("gethui"));
        
        add_member(ls, getcallbackvalue, PH_O("getcallbackvalue"));
        add_member(ls, setscriptable, PH_O("setscriptable"));
        add_member(ls, isscriptable, PH_O("isscriptable"));
        
        add_member(ls, getproperties, PH_O("getproperties"));
        add_member(ls, gethiddenproperties, PH_O("gethiddenproperties"));
        
        add_member(ls, gethiddenproperty, PH_O("gethiddenproperty"));
        add_member(ls, sethiddenproperty, PH_O("sethiddenproperty"));
        
        add_member(ls, getinstances, PH_O("getinstances"));
        add_member(ls, getnilinstances, PH_O("getnilinstances"));
        add_member(ls, getscripts, PH_O("getscripts"));
        add_member(ls, getmodules, PH_O("getmodules"));
        add_member(ls, getloadedmodules, PH_O("getloadedmodules"));
        
        add_member(ls, fireclickdetector, PH_O("fireclickdetector"));
        add_member(ls, fireproximityprompt, PH_O("fireproximityprompt"));
        add_member(ls, firetouchinterest, PH_O("firetouchinterest"));
        
        add_member(ls, getspecialinfo, PH_O("getspecialinfo"));
        add_member(ls, setsimulationradius, PH_O("setsimulationradius"));
        //add_member(ls, isnetworkowner, PH_O("isnetworkowner"));
        
        //make_alias(ls, PH_O("getcallbackvalue"), { PH_O("getcallbackmember") });
        make_alias(ls, PH_O("gethui"), { PH_O("get_hidden_ui"), PH_O("get_hidden_gui") });
        make_alias(ls, PH_O("fireclickdetector"), { PH_O("fire_click_detector") });
        make_alias(ls, PH_O("fireproximityprompt"), { PH_O("fire_proximity_prompt") });
        make_alias(ls, PH_O("firetouchinterest"), { PH_O("firetouchtransmitter"), PH_O("fire_touch_transmitter"), PH_O("fire_touch_interest") });
    });
}