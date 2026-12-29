#pragma once

#include <string>
#include <map>
#include <cpr/cpr.h>
#include <optional>

namespace helpers::http {
    // wrapper funcs around CPR
    enum request_methods
    {
        H_GET,
        H_HEAD,
        H_PATCH,
        H_POST,
        H_PUT,
        H_DELETE,
        H_OPTIONS
    };
    
    // convertion map
    static std::map< const char*, request_methods > str_to_enum = {
        { "get", H_GET },
        { "head", H_HEAD },
        { "post", H_POST },
        { "put", H_PUT },
        { "delete", H_DELETE },
        { "options", H_OPTIONS }
    };
    
    class request_t {
        private:
        std::string url; // Url were requesting from
        bool cache; // should we implement this?
        
        cpr::Header headers; // request headers
        cpr::Cookies cookies; // request cookies
        std::string body; // shouldn't be present in GET or HEAD, maybe add an assert?
        
        request_methods method; // request method
        
        public:
        // if roblox_http is true, then Roblox/WinInet
        request_t(const std::string& url, request_methods method, bool cache = false, bool roblox_http = true);
        //~request_t( );
        
        // Do the request, will return a null object if the method was invalid or something else issued.
        // Otherwise for a http error just check the response.
        auto perform( ) -> std::optional< cpr::Response >;
        
        // wrapper functions
        auto set_body(const std::string& str) -> void
        { this->body = str; }
        
        auto insert_header(std::string_view key, std::string_view value) -> void
        { this->headers.insert({key.data( ), value.data( )}); }
        
        auto insert_cookie(std::string_view key, std::string_view value) -> void
        { this->cookies[key.data( )] = value.data( ); }
    };
}