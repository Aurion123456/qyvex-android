#pragma once

#include <functional>
#include <vector>
#include <cstdint>

namespace utilities {
    template <class T>
    class event_t {
    private:
        using callback_t = std::function< T >;
        std::vector< callback_t > callbacks{ };
        
    public:
        auto add( callback_t cb ) -> void
        {
            callbacks.push_back(cb);
        }
        
        template <class... arg_t>
        auto operator( )( arg_t&&... args ) -> void
        {
            for ( const auto& callback : callbacks )
                callback(std::forward< arg_t >( args )...);
        }
    };
}