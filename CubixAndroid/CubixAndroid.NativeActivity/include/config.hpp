#pragma once

#include <cstdint>
#include <map>
#include <oxorany/oxorany_include.h>

namespace config {
    constexpr const char* roblox_lib = "libroblox.so";
    constexpr const char* pairip_lib = "libpairipcore.so";
    constexpr const char* agent = "FrostWare";
    constexpr const char* version = "Android";
    constexpr const char* rbx_useragent = "FrostWare";
    constexpr const char* identifier = ("FrostWare-User-Identifier");
    constexpr const char* fingerprint = ("FrostWare-Fingerprint");
    
    const std::map<const char*, const char*> ui_map = {
        {
            PH_O("Qyvex"),
            PH_O("https://raw.githubusercontent.com/AnyaHubsV2/CMDXCBX/main/qyvexandroid.lua")
        },
        
        {
            PH_O("CMDX"),
            PH_O("https://raw.githubusercontent.com/AnyaHubsV2/CMDXCBX/main/CommanderX.lua")
        },
        
        {
            PH_O("Feather"),
            PH_O("")
        }
    };
    
    inline int64_t roblox_base = 0x0;
}