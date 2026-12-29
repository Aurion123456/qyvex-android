#include "../registry.hpp"
#include "include.hpp"

#include "../../environment.hpp"
#include "../../../roblox/reflection/types.hpp"
#include <lapi.h>
#include <lstate.h>
#include <set>
#include <mutex>
#include <dobby/dobby.h>

static std::int64_t game_userdata = 0;
static std::int64_t marketplace_service = 0;
static std::int64_t messagebus_service = 0;
static std::int64_t browser_service = 0;
static std::int64_t gui_service = 0;
static std::int64_t scriptcontext_service = 0;
static std::int64_t players_service = 0;
static std::int64_t http_service = 0;
static std::int64_t httprbxapi_service = 0;
static std::int64_t OmniRecommendations_service = 0;
static std::int64_t coregui_service = 0;
static std::int64_t OpenCloud_service = 0;
static std::int64_t LinkingService = 0;

static const std::set<std::string> datamodel_service_blacklisted = {
    "OpenScreenshotsFolder", "OpenVideosFolder", "Load"
};

static const std::set<std::string> marketplace_service_blacklisted = {
    "PromptGamePassPurchase", "PerformPurchase", "PerformPurchaseV2",
    "PromptRobloxPurchase", "PromptBundlePurchase", "PromptProductPurchase",
    "PromptSubscriptionPurchase", "PerformSubscriptionPurchase", "GetRobuxBalance",
    "PromptPurchase", "PromptThirdPartyPurchase", "PromptNativePurchase"
};

static const std::set<std::string> messagebus_service_blacklisted = {
    "GetMessageId", "Publish", "Call", "GetLast", "GetProtocolMethodRequestMessageId",
    "GetProtocolMethodResponseMessageId", "MakeRequest", "PublishProtocolMethodRequest",
    "PublishProtocolMethodResponse", "Subscribe", "SubscribeToProtocolMethodRequest",
    "SubscribeToProtocolMethodResponse"
};

static const std::set<std::string> browser_service_blacklisted = {
    "ExecuteJavaScript", "CopyAuthCookie", "CloseBrowserWindow", "OpenBrowserWindow",
    "OpenNativeOverlay", "OpenWeChatAuthWindow", "EmitHybridEvent", "ReturnToJavaScript",
    "SendCommand"
};

static const std::set<std::string> scriptcontext_service_blacklisted = {
    "SaveScriptProfilingData", "AddCoreScriptLocal"
};

static const std::set<std::string> players_service_blacklisted = {
    "ReportAbuse", "ReportAbuseV3"
};

static const std::set<std::string> gui_service_blacklisted = {
    "SetPurchasePromptIsShown", "OpenBrowserWindow", "OpenNativeOverlay"
};

static const std::set<std::string> http_service_blacklisted = {
    "RequestInternal"
};

static const std::set<std::string> httprbxapiservice_blacklisted = {
    "RequestInternal", "PostAsync", "PostAsyncFullUrl",
    "GetAsync", "GetAsyncFullUrl", "RequestAsync"
};

static const std::set<std::string> omnirecoms_service_blacklisted = {
    "MakeRequest"
};

static const std::set<std::string> coregui_service_blacklisted = {
    "OpenScreenshotsFolder", "OpenVideosFolder",
    "ToggleRecording", "TakeScreenshot"
};

static const std::set<std::string> OpenCloud_service_blacklisted = {
    "HttpRequestAsync"
};

static const std::set<std::string> LinkingService_blacklisted = {
    "openURL"
};

// maybe string_view is better?
auto blocked_methods_check(int64_t self, const std::string& method) -> bool
{
    if (self == game_userdata)
    {
        for (const auto& ext : datamodel_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == marketplace_service)
    {
        for (const auto& ext : marketplace_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == messagebus_service)
    {
        for (const auto& ext : messagebus_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == browser_service)
    {
        for (const auto& ext : browser_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == gui_service)
    {
        for (const auto& ext : gui_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == scriptcontext_service)
    {
        for (const auto& ext : scriptcontext_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == players_service)
    {
        for (const auto& ext : players_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == http_service)
    {
        for (const auto& ext : http_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == httprbxapi_service)
    {
        for (const auto& ext : httprbxapiservice_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == OmniRecommendations_service)
    {
        for (const auto& ext : omnirecoms_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == coregui_service)
    {
        for (const auto& ext : coregui_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }

    if (self == OpenCloud_service)
    {
        for (const auto& ext : OpenCloud_service_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }
    
    if (self == LinkingService)
    {
        for (const auto& ext : LinkingService_blacklisted)
        {
            if (method == ext)
            {
                return false;
            }
        }
    }
    
    return true;
}

auto is_qyvex_caller(lua_State* ls) -> bool
{
    if ( qyvex::g_Environment->is_qyvex_thread(ls) && qyvex::g_Environment->is_active( ) )
    {
        return true;
    }
    return false;
}

lua_CFunction index_orig = 0x0;
static int index_hook(lua_State* ls)
{
    if ( is_qyvex_caller(ls) )
    {
        const auto self = *reinterpret_cast<int64_t*>(lua_touserdata(ls, 1));
        const auto key = lua_tostring(ls, 2);
        
        if ( !blocked_methods_check(self, key) )
        {
            luaL_error(ls, PH_O("Blocked method %s"), key);
        }
        
        if (reinterpret_cast<rbx::reflection::instances::Instance_t*>(self)->isA("DataModel"))
        {
            if ( strcmp(key, "HttpGet") == 0 || strcmp(key, "HttpGetAsync") == 0 )
            {
                lua_pushcclosure(ls, HttpGetAsync, "HttpGetAsync", 0);
                return 1;
            }
            
            if ( strcmp(key, "HttpPost") == 0 || strcmp(key, "HttpPostAsync") == 0 )
            {
                lua_pushcclosure(ls, HttpPostAsync, "HttpPostAsync", 0);
                return 1;
            }
            
            if ( strcmp(key, "GetObjects") == 0 )
            {
                lua_pushcclosure(ls, GetObjects, "GetObjects", 0);
                return 1;
            }
        }
        
        const auto scriptable_map = qyvex::g_Environment->scriptable_map_getprops(self);
        const auto property_scriptable_m = scriptable_map.find( key );
        
        if ( property_scriptable_m != scriptable_map.end( ) )
        {
            const auto is_scriptable = property_scriptable_m->second;
            if ( is_scriptable )
            {
                const auto class_desc = reinterpret_cast<rbx::reflection::instances::Instance_t*>(self)->class_descriptor;
                const auto descs = class_desc->TypedPropertyDescriptorsContainer.descriptors;
                for ( const auto& desc : descs )
                {
                    if ( desc->name == key )
                    {
                        const auto old_scriptable = desc->scriptable;
                        desc->scriptable = (true << 5);

                        const auto nres = index_orig(ls);
                        
                        desc->scriptable = old_scriptable;
                        return nres;
                    } // if ( desc->name == key )
                } // for ( const auto& desc : descs )
            } // if ( is_scriptable )
        } // if ( property_scriptable_m != scriptable_map.end( ) )
    } // if ( is_qyvex_caller(ls) )
    
    return index_orig(ls);
}

lua_CFunction newindex_orig = 0x0;
static int newindex_hook(lua_State* ls)
{
    if ( is_qyvex_caller(ls) )
    {
        const auto self = *reinterpret_cast<int64_t*>(lua_touserdata(ls, 1));
        const auto key = lua_tostring(ls, 2);
        
        if (!blocked_methods_check(self, key))
        {
            luaL_error(ls, PH_O("Blocked method %s"), key);
        }
        
        const auto scriptable_map = qyvex::g_Environment->scriptable_map_getprops(self);
        const auto property_scriptable_m = scriptable_map.find( key );
        
        if ( property_scriptable_m != scriptable_map.end( ) )
        {
            const auto is_scriptable = property_scriptable_m->second;
            if ( is_scriptable )
            {
                const auto class_desc = reinterpret_cast<rbx::reflection::instances::Instance_t*>(self)->class_descriptor;
                const auto descs = class_desc->TypedPropertyDescriptorsContainer.descriptors;
                
                for ( const auto& desc : descs )
                {
                    if ( desc->name == key )
                    {
                        const auto old_scriptable = desc->scriptable;
                        desc->scriptable = (true << 5);
                    
                        const auto nres = newindex_orig(ls);
                        
                        desc->scriptable = old_scriptable;
                        return nres;
                    } // if ( desc->name == key )
                } // for ( const auto& desc : descs )
            } // if ( is_scriptable )
        } // if ( property_scriptable_m != scriptable_map.end( ) )
    } // if ( is_qyvex_caller(ls) )
    
    return newindex_orig(ls);
}

lua_CFunction namecall_orig = 0x0;
static int namecall_hook(lua_State* ls)
{
    if (is_qyvex_caller(ls))
    {
        const auto self = *reinterpret_cast<int64_t*>(lua_touserdata(ls, 1));
        const auto method = lua_namecallatom(ls, nullptr);
        
        if (!blocked_methods_check(self, method))
        {
            luaL_error(ls, PH_O("Blocked method %s"), method);
        }
        
        if (reinterpret_cast<rbx::reflection::instances::Instance_t*>(self)->isA("DataModel"))
        {
            if ( strcmp(method, "HttpGet") == 0 || strcmp(method, "HttpGetAsync") == 0 )
            {
                return HttpGetAsync(ls);
            }
            
            if ( strcmp(method, "HttpPost") == 0 || strcmp(method, "HttpPostAsync") == 0 )
            {
                return HttpPostAsync(ls);
            }
            
            if ( strcmp(method, "GetObjects") == 0 )
            {
                return GetObjects(ls);
            }
        }
    }
    
    return namecall_orig(ls);
}

auto metamethods(lua_State* ls) -> void {
    LOG_FUNC_CALL();
    
    // These shouldnt fail, but if they do then shit.
    marketplace_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("MarketplaceService"));
    messagebus_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("MessageBusService"));
    browser_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("BrowserService"));
    gui_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("GuiService"));
    scriptcontext_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("ScriptContext"));
    players_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("Players"));
    http_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("HttpService"));
    httprbxapi_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("HttpRbxApiService"));
    OmniRecommendations_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("OmniRecommendationsService"));
    coregui_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("CoreGui"));
    OpenCloud_service = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("OpenCloudService"));
    LinkingService = *rbx::reflection::instances::get_service<std::int64_t*>(ls, PH_O("LinkingService"));
    LOGD("Obtained Services.");

    lua_getglobal(ls, PH_O("game"));
    game_userdata = *reinterpret_cast<int64_t*>(lua_touserdata(ls, -1));
    lua_getmetatable(ls, -1);

    lua_rawgetfield(ls, -1, PH_O("__index"));
    const auto index = clvalue(luaA_toobject(ls, -1));
    index_orig = index->c.f;
    lua_pop(ls, 1);
    
    lua_rawgetfield(ls, -1, PH_O("__newindex"));
    const auto newindex = clvalue(luaA_toobject(ls, -1));
    newindex_orig = newindex->c.f;
    lua_pop(ls, 1);

    lua_rawgetfield(ls, -1, PH_O("__namecall"));
    const auto namecall = clvalue(luaA_toobject(ls, -1));
    namecall_orig = namecall->c.f;
    lua_pop(ls, 1);
    
    index->c.f = index_hook;
    newindex->c.f = newindex_hook;
    namecall->c.f = namecall_hook;
    
    // letsbbe safe with yields
    const auto stub_cont = ([ ](lua_State* ls, int status) -> int
    {
        if (status) return 0;
        return lua_gettop(ls); 
    });
    
    index->c.cont = stub_cont;
    newindex->c.cont = stub_cont;
    namecall->c.cont = stub_cont;

    lua_pop(ls, 2);
    
    static std::once_flag kill_flag;
    std::call_once(kill_flag, [&index, &namecall, &newindex]( )
    {
        LOG_FUNC_CALL();
        /*
        DobbyHook((void*)index->c.f, (void*)index_hook, (void**)&index_orig);
        DobbyHook((void*)newindex->c.f, (void*)newindex_hook, (void**)&newindex_orig);
        DobbyHook((void*)namecall->c.f, (void*)namecall_hook, (void**)&namecall_orig);
        */
        qyvex::g_Environment->on_death.add([ ]( )
        {
            LOG_FUNC_CALL();
            
            game_userdata = 0;
            marketplace_service = 0;
            messagebus_service = 0;
            browser_service = 0;
            gui_service = 0;
            scriptcontext_service = 0;
            players_service = 0;
            http_service = 0;
            httprbxapi_service = 0;
            OmniRecommendations_service = 0;
            coregui_service = 0;
            OpenCloud_service = 0;
            LinkingService = 0;
        });
    });
}