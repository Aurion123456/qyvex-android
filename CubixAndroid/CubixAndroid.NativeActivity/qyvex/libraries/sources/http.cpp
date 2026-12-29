#include "../registry.hpp"
#include "include.hpp"

#include <set>
#include "../../yielding.hpp"
#include "../../environment.hpp"
#include <HttpStatus.hpp>
#include "../../../helpers/jni/jni.hpp"
#include "../../../helpers/http/http.hpp"
#include "../../../roblox/reflection/types.hpp"
#include "../../../roblox/reflection/functions.hpp"
#include "../../../roblox/security/security.hpp"
#include "../../../roblox/api/functions.hpp"
#include "../../../roblox/classes.hpp"
#include "../../../roblox/game.hpp"
#include <config.hpp>
#include <json.hpp>

static const std::set< std::string > blacklisted_urls = {
    "auth.roblox.com", "advertise.roblox.com", "billing.roblox.com",
    "catalog.roblox.com", "apis.roblox.com/contacts-api", "develop.roblox.com",
    "economy.roblox.com", "groups.roblox.com", "inventory.roblox.com",
    "apis.roblox.com/pass-product-purchasing", "apis.roblox.com/bundles-product-purchasing",
    "publish.roblox.com", "trades.roblox.com", "twostepverification.roblox.com",
    "users.roblox.com", "friends.roblox.com", "locale.roblox.com"
};

auto check_blocked_url(const std::string& url) -> bool
{
    auto url_copy = std::string(url);
    std::transform(url_copy.begin( ), url_copy.end( ), url_copy.begin( ), [ ](unsigned char c){ return std::tolower(c); });
    
    for (const auto& ext : blacklisted_urls)
    {
        if (url_copy.find(ext) != std::string::npos)
        {
            return false;
        }    
    }
    
    return true;
}

auto make_roblox_headers(int64_t datamodel, std::shared_ptr<helpers::http::request_t> req) -> void
{
    if (!datamodel)
        return;

    const auto placeid = rbx::game::get_placeid(datamodel);
    const auto sessionid = rbx::game::get_jobid(datamodel);
    
    req->insert_header(PH_O("Roblox-Game-Id"), sessionid);
    req->insert_header(PH_O("Roblox-Place-Id"), std::to_string(placeid));
    req->insert_header(PH_O("Roblox-Id"), std::to_string(placeid));
    
    nlohmann::json j;
    j[PH_O("SessionId")] = sessionid;
    j[PH_O("PlaceId")] = placeid;
    j[PH_O("GameId")] = sessionid;
    req->insert_header(PH_O("Roblox-Session-Id"), j.dump());
}

auto HttpGetAsync(lua_State* ls) -> int
{
    LOG_FUNC_CALL();
    
    luaL_checktype(ls, 1, LUA_TUSERDATA); // game
    luaL_checktype(ls, 2, LUA_TSTRING);
    
    rbx::reflection::types::check_class_name(ls, 1, PH_O("DataModel"));
    
    const std::string url = lua_tostring(ls, 2);
    const auto block_cache = luaL_optboolean(ls, 3, false);

    LOGD("HttpGetAsync Url is %s", url.c_str());
    
    if (url.find("http") != 0)
    {
        luaL_error(ls, "%s", PH_O("Invalid protocol specified (expected 'http://' or 'https://')"));
    }
    
    if (!check_blocked_url(url))
    {
        luaL_error(ls, "%s", PH_O("Malicious url."));
    }
    
    auto request_obj = std::make_shared< helpers::http::request_t >( url, helpers::http::H_GET, !block_cache );
    
    // FILL: script_context/get_datamodel_from_instance unresolved; headers omitted.
    if (const auto sc = rbx::security::get_script_context(ls);
        sc && rbx::reflection::functions::get_datamodel_from_instance)
        make_roblox_headers(rbx::reflection::functions::get_datamodel_from_instance(sc), request_obj);

    return qyvex::yielding::begin_yield(ls, [request_obj]( ) -> qyvex::yielding::yielded_t
    {
        const auto opt = request_obj->perform( );
        if ( !opt )
        {
            return [ ](lua_State* ls) -> int
            {
                qyvex::yielding::resume_error(ls, "%s", PH_O("An internal error occured in 'HttpGetAsync', likely due to an invalid request method which shouldn't occur with this function. Please report this."));
            };
        }
        
        const auto response = opt.value( );
        return [response](lua_State* ls)
        {
            if (response.status_code == 0)
            {
                const auto err = "HTTP ERR: " + std::to_string(response.status_code) + " - " + response.error.message;
                qyvex::yielding::resume_error(ls, "%s", err.c_str( ));
            }

            if (HttpStatus::isError(response.status_code))
            {
                const auto err = "HTTP ERR: " + std::to_string(response.status_code) + " - " + HttpStatus::reasonPhrase(response.status_code);
                qyvex::yielding::resume_error(ls, "%s", err.c_str( ));
            }
            
            if (response.text.empty())
            { // stupid fix.
                lua_pushstring(ls, "");
            }
            else
            {
                lua_pushlstring(ls, response.text.data( ), response.text.size( ));
            }
            return 1;
        };
    });
}

auto HttpPostAsync(lua_State* ls) -> int
{
    LOG_FUNC_CALL();
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    luaL_checktype(ls, 3, LUA_TSTRING);
    
    rbx::reflection::types::check_class_name(ls, 1, PH_O("DataModel"));
    
    const std::string url = lua_tostring(ls, 2);
    size_t body_sz;
    const auto body_cstr = lua_tolstring(ls, 3, &body_sz);
    
    if ( url.find("http") != 0 )
    {
        luaL_error(ls, "%s", PH_O("Invalid protocol specified (expected 'http://' or 'https://')"));
    }
    
    if (!check_blocked_url(url))
    {
        luaL_error(ls, "%s", PH_O("Malicious url."));
    }
    
    auto request_obj = std::make_shared< helpers::http::request_t >(url, helpers::http::H_POST);

    // FILL: script_context/get_datamodel_from_instance unresolved; headers omitted.
    if (const auto sc = rbx::security::get_script_context(ls);
        sc && rbx::reflection::functions::get_datamodel_from_instance)
        make_roblox_headers(rbx::reflection::functions::get_datamodel_from_instance(sc), request_obj);

    request_obj->set_body( std::string(body_cstr, body_sz) );
    
    // Handle both cases of what 4th argument can be, blame conventions.
    if (lua_type(ls, 4) == LUA_TSTRING)
    { // Content Type
        const auto content_type = lua_tostring(ls, 4);
        request_obj->insert_header(PH_O("Content-Type"), content_type);
    }
    else if (lua_type(ls, 4) == LUA_TTABLE)
    { // Headers
        lua_pushvalue(ls, 4);
        lua_pushnil(ls);
        while ( lua_next(ls, -2) )
        {
            if (lua_type(ls, -2) != LUA_TSTRING || lua_type(ls, -1) != LUA_TSTRING)
            {
                luaL_error(ls, "%s", PH_O("'Headers' table must contain keys/values of type 'string'."));
            }
            
            const auto key = lua_tostring(ls, -2);
            const auto value = lua_tostring(ls, -1);
            
            auto key_copy = std::string(key);
            std::transform(key_copy.begin( ), key_copy.end( ), key_copy.begin( ), tolower);

            if ( key_copy == "content-length" )
            {
                luaL_error(ls, "%s", PH_O("Headers['Content-Length'] cannot be overwritten."));
            }
            
            request_obj->insert_header(key, value);
            lua_pop(ls, 1);
        }
        lua_pop(ls, 1);
    }
    
    return qyvex::yielding::begin_yield(ls, [request_obj]( ) -> qyvex::yielding::yielded_t
    {
        const auto opt = request_obj->perform( );
        if ( !opt )
        {
            return [ ](lua_State* ls) -> int
            {
                qyvex::yielding::resume_error(ls, "%s", PH_O("An internal error occured in 'HttpPostAsync', likely due to an invalid request method which shouldn't happen with this function. Please report this."));
            };
        }
        
        const auto response = opt.value( );
        return [response](lua_State* ls)
        {
            if ( response.status_code == 0 )
            {
                auto err = "HTTP ERR: " + std::to_string(response.status_code) + " - " + response.error.message;
                qyvex::yielding::resume_error(ls, "%s", err.c_str( ));
            }
            
            if ( HttpStatus::isError(response.status_code) )
            {
                auto err = "HTTP ERR: " + std::to_string(response.status_code) + " - " + HttpStatus::reasonPhrase(response.status_code);
                qyvex::yielding::resume_error(ls, "%s", err.c_str( ));
            }
            
            if (response.text.empty())
            { // stupid fix.
                lua_pushstring(ls, "");
            }
            else
            {
                lua_pushlstring(ls, response.text.data( ), response.text.size( ));
            }
            return 1;
        };
    });
}

static int http_request(lua_State* ls)
{
    LOG_FUNC_CALL();
    
    luaL_checktype(ls, 1, LUA_TTABLE);
    
    lua_getfield(ls, 1, "Url");
    if (lua_type(ls, -1) != LUA_TSTRING)
    {
        luaL_error(ls, "%s", PH_O("Invalid or no 'Url' field specified in request table"));
    }
    
    const std::string url = lua_tostring(ls, -1);
    LOGD("Request Url is %s", url.c_str());
    if (url.find("http") != 0)
    {
        luaL_error(ls, "%s", PH_O("request[Url]: Invalid protocol specified (expected 'http://' or 'https://')"));
    }
    lua_pop(ls, 1);
    
    if (!check_blocked_url(url))
    {
        luaL_error(ls, "%s", PH_O("request[Url]: Malicious url."));
    }
    
    auto method = helpers::http::H_GET;
    
    lua_getfield(ls, 1, "Method");
    if (lua_type(ls, -1) == LUA_TSTRING)
    {
        std::string str_method = lua_tostring(ls, -1);
        std::transform(str_method.begin( ), str_method.end( ), str_method.begin( ), tolower);
        
        method = helpers::http::str_to_enum[str_method.c_str( )];
    }
    lua_pop(ls, 1);
    
    auto request_obj = std::make_shared< helpers::http::request_t >(url, method, false, false);

    // FILL: script_context/get_datamodel_from_instance unresolved; headers omitted.
    if (const auto sc = rbx::security::get_script_context(ls);
        sc && rbx::reflection::functions::get_datamodel_from_instance)
        make_roblox_headers(rbx::reflection::functions::get_datamodel_from_instance(sc), request_obj);

    // Headers
    {
        lua_getfield(ls, 1, "Headers");
        if ( lua_type(ls, -1) == LUA_TTABLE )
        {
            lua_pushnil(ls);
            while ( lua_next(ls, -2) )
            {
                if ( lua_type(ls, -2) != LUA_TSTRING || lua_type(ls, -1) != LUA_TSTRING )
                {
                    luaL_error(ls, "%s", PH_O("'Headers' table must contain keys/values of type 'string'."));
                }
                
                const auto key = lua_tostring(ls, -2);
                const auto value = lua_tostring(ls, -1);
                
                auto key_copy = std::string(key);
                std::transform(key_copy.begin( ), key_copy.end( ), key_copy.begin( ), tolower);
                
                if (key_copy == "content-length")
                {
                    luaL_error(ls, "%s", PH_O("Headers['Content-Length'] cannot be overwritten."));
                }
                
                request_obj->insert_header(key, value);
                lua_pop(ls, 1);
            }
        }
        lua_pop(ls, 1);
    }
    
    // Cookies
    {
        lua_getfield(ls, 1, "Cookies");
        if ( lua_type(ls, -1) == LUA_TTABLE )
        {
            lua_pushnil(ls);
            while ( lua_next(ls, -2) )
            {
                if (lua_type(ls, -2) != LUA_TSTRING || lua_type(ls, -1) != LUA_TSTRING)
                {
                    luaL_error(ls, "%s", PH_O("'Cookies' table must contain keys/values of type 'string'."));
                }
                
                const auto key = lua_tostring(ls, -2);
                const auto value = lua_tostring(ls, -1);
                
                request_obj->insert_cookie(key, value);
                lua_pop(ls, 1);
            }
        }
        lua_pop(ls, 1);
    }
    
    // Body
    {
        lua_getfield(ls, 1, "Body");
        if (lua_type(ls, -1) == LUA_TSTRING)
        {
            size_t body_sz;
            const auto body_cstr = lua_tolstring(ls, -1, &body_sz);
            
            request_obj->set_body( std::string(body_cstr, body_sz) );
        }
        else if (lua_istable(ls, -1))
        {
            nlohmann::json j;
            
            lua_pushnil(ls);
            while ( lua_next(ls, -2) )
            {
                if (lua_type(ls, -2) != LUA_TSTRING || lua_type(ls, -1) != LUA_TSTRING)
                {
                    luaL_error(ls, "%s", PH_O("'Body' table must contain keys/values of type 'string'."));
                }
                
                const auto key = lua_tostring(ls, -2);
                const auto value = lua_tostring(ls, -1);
                
                j[key] = value;
                
                lua_pop(ls, 1);
            }
            
            request_obj->set_body(j.dump());
        }
        lua_pop(ls, 1);
    }
    
    // HWID
    {
        const auto hwid = helpers::jni::get_hwid( );
        
        request_obj->insert_header(config::identifier, hwid);
        request_obj->insert_header(config::fingerprint, hwid);
        request_obj->insert_header(config::agent, hwid);
    }
    
    return qyvex::yielding::begin_yield(ls, [request_obj]( ) -> qyvex::yielding::yielded_t
    {
        const auto opt = request_obj->perform( );
        if ( !opt )
        {
            return [ ](lua_State* ls) -> int
            {
                qyvex::yielding::resume_error(ls, "%s", PH_O("An internal error occured in 'http_request', likely due to an invalid request method."));
            };
        }
        
        const auto response = opt.value( );
        return [response](lua_State* ls)
        {
            lua_newtable(ls);
            {
                lua_pushboolean(ls, HttpStatus::isSuccessful(response.status_code));
                lua_setfield(ls, -2, "Success");
                
                lua_pushinteger(ls, response.status_code);
                lua_setfield(ls, -2, "StatusCode");
                
                const std::string phrase = HttpStatus::reasonPhrase(response.status_code);
                lua_pushlstring(ls, phrase.c_str(), phrase.size());
                lua_setfield(ls, -2, "StatusMessage");
                
                lua_newtable(ls);
                {
                    for (auto& header : response.header)
                    {
                        lua_pushlstring(ls, header.first.c_str( ), header.first.size( ));
                        lua_pushlstring(ls, header.second.c_str( ), header.second.size( ));
                        
                        lua_settable(ls, -3);
                    }
                }
                lua_setfield(ls, -2, "Headers");
                
                lua_newtable(ls);
                {
                    for (auto& cookie : response.cookies.map_)
                    {
                        lua_pushlstring(ls, cookie.first.c_str( ), cookie.first.size( ));
                        lua_pushlstring(ls, cookie.second.c_str( ), cookie.second.size( ));
                        
                        lua_settable(ls, -3);
                    }
                }
                lua_setfield(ls, -2, "Cookies");
                
                lua_pushlstring(ls, response.text.c_str( ), response.text.size( ));
                lua_setfield(ls, -2, "Body");
            }
            return 1;
        };
    });
}

auto http(lua_State* ls) -> void
{
    LOG_FUNC_CALL();
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, http_request, PH_O("http_request"));
        make_alias(ls, PH_O("http_request"), { PH_O("request") });
    });
    
    make_lib(ls, PH_O("http"), [=]( ) {
        make_alias(ls, PH_O("http_request"), { PH_O("request") }, false);
    });
}