#include "http.hpp"
#include <config.hpp>

helpers::http::request_t::request_t(const std::string& url, request_methods method, bool cache, bool roblox_http) : url(url), method(method), cache(cache)
{
    if ( roblox_http )
    {
        headers.insert({ "User-Agent", config::rbx_useragent });
    }
    else
    {
        headers.insert({ "User-Agent", config::agent });
    }
    
    if ( method != H_GET && method != H_HEAD )
    {
        body = "";
    }
}

auto helpers::http::request_t::perform( ) -> std::optional< cpr::Response >
{
    cpr::Response response;
        
    switch ( method )
    {
        case H_GET:
        {
            response = cpr::Get(
                cpr::Url{ url },
                cookies,
                headers
            );
            

            break;
        }
        
        case H_HEAD:
        {
            response = cpr::Head(
                cpr::Url{ url },
                cookies,
                headers
            );
            
            break;
        }
        
        case H_POST:
        {
            response = cpr::Post(
                cpr::Url{ url },
                cpr::Body{ body },
                cookies,
                headers
            );
            
            break;
        }
        
        case H_PUT:
        {
            response = cpr::Put(
                cpr::Url{ url },
                cpr::Body{ body },
                cookies,
                headers
            );
            
            break;
        }
        
        case H_DELETE:
        {
            response = cpr::Delete(
                cpr::Url{ url },
                cpr::Body{ body },
                cookies,
                headers
            );
            
            break;
        }
        
        case H_OPTIONS:
        {
            response = cpr::Options(
                cpr::Url{ url },
                cpr::Body{ body },
                cookies,
                headers
            );
            
            break;
        }
        
        default:
        {
            return std::nullopt;
        }
    }
    
    return response;
}