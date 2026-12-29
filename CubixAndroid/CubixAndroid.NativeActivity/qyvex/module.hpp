#pragma once

#include "../utilities/singleton.hpp"
#include <cstdint>

namespace qyvex {
    class c_module {
    private:
        bool m_handle_teleports;
        std::int64_t m_datamodel;
        std::int64_t m_scriptcontext;
        
    public:
        auto setup() -> void;
    };

    inline const auto g_Qyvex = std::make_unique<c_module>();
}