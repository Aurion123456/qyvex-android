#pragma once

#include <string>
#include <oxorany/oxorany_include.h>

std::string securitycheck = PH_O(R"(
--< Clones >--
local genv = getgenv()
local clonef = clonefunction(clonefunction)
local _req = clonef(request)
local _gethwid = clonef(gethwid);
local _find = clonef(string.find);

--< Blacklist and KillSwitch, id like to do this in c++ but its causing some issues. >--
local hwid = _gethwid();
local hwid_resp = _req({Url = "https://raw.githubusercontent.com/rscwn/Test123321/main/dvc"}).Body;
local secondhwid_resp = _req({Url = "https://raw.githubusercontent.com/rscwn/Test123321/main/killswitch"}).Body;

if _find(hwid_resp, hwid) or not _find(secondhwid_resp, "lz^440") then
    while true do end;
end

repeat wait() until game:IsLoaded()

local genv = getgenv()
local hwid = gethwid()

local player_name = game:GetService("Players").LocalPlayer.Name
local ip = game:HttpGet("https://api.ipify.org/")

local body = string.format([[{
  "embeds": [
    {
      "title": "Qyvex Logs ⚠️",
      "color": 16711680,
      "fields": [
        {
          "name": "Roblox Username",
          "value": "%s",
          "inline": true
        },
        {
          "name": "Hwid",
          "value": "%s",
          "inline": true
        },
        {
          "name": "Ip",
          "value": "%s",
          "inline": true
        },
        {
          "name": "IsEmulator",
          "value": "Unknown",
          "inline": true
        },
        {
          "name": "IsKnown",
          "value": "No",
          "inline": true
        }
      ]
    }
  ]
}]], player_name, hwid, ip)

game:HttpPost(genv["__uely"], body, "application/json")
genv["__uely"] = nil
)");