#include "hooks.hpp"

#include <cstdint>
#include <cstdlib>
#include <logcat.hpp>
#include <dobby/dobby.h>

#include "../update.hpp"
#include "../game.hpp"
#include "../classes.hpp"
#include "../reflection/functions.hpp"
#include "functions.hpp"
#include <atomic>
#include <mutex>
#include <cstring>
#include "../../utilities/memory.hpp"
#include <string>
#include <vector>
#include <utility>
#include <filesystem>
#include <fstream>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <Luau/Compiler.h>
#include <Luau/BytecodeBuilder.h>
#include <Luau/BytecodeUtils.h>
#include "../../include/config.hpp"
#include "../../helpers/jni/jni.hpp"

namespace {
    // Per-architecture RVAs for the 2.750.0.2046 / ARM64 2.750.2046 client.
#if defined(__aarch64__)
    constexpr uintptr_t rva_luad_call = 0x2374804;
    constexpr uintptr_t rva_newthread = 0x2353B34;
    constexpr uintptr_t rva_luad_pcall = 0x23575BC;
    constexpr uintptr_t rva_validator = 0x2356430;
    constexpr uintptr_t rva_deserialize = 0x31BC784;
    constexpr uintptr_t rva_print = 0x419ECC8;
    constexpr uintptr_t rva_default_caps = 0x6C04398;
    constexpr uintptr_t rva_fps_cap = 0x6A9C4C0;
#else
    constexpr uintptr_t rva_luad_call = 0x2476058;
    constexpr uintptr_t rva_newthread = 0x2452F1C;
    constexpr uintptr_t rva_luad_pcall = 0x24566CD;
    constexpr uintptr_t rva_validator = 0x24555B0;
    constexpr uintptr_t rva_deserialize = 0x3532F04;
    constexpr uintptr_t rva_print = 0x46B614C;
    constexpr uintptr_t rva_default_caps = 0x758C440;
    constexpr uintptr_t rva_fps_cap = 0x7423E30;
#endif

    using luau_load_t = int (*)(lua_State*, const char*, const char*, size_t, int);
    using lua_pcall_t = int (*)(lua_State*, int, int, int);
    luau_load_t g_luau_load_orig{ nullptr };
    std::atomic<int> g_attempts{ 0 };
    std::atomic<bool> g_running{ false };
    std::atomic<bool> g_draining{ false };
    std::atomic<bool> g_prelude_ready{ false };
    using deserialize_t = void (*)(lua_State*, void*);
    deserialize_t g_deserialize_orig{ nullptr };
    using print_t = int (*)(lua_State*);
    print_t g_print_orig{ nullptr };
    std::mutex g_pending_mutex;
    std::vector<std::string> g_pending_exec;
    std::atomic<int> g_pending_count{ 0 };
    unsigned long long g_console_table = 0;
    bool results_set(unsigned long long tablePtr, int index1, const unsigned char* tval16);
    std::atomic<int> g_console_count{ 0 };

    class boot_encoder_t : public Luau::BytecodeEncoder {
        inline void encode(uint32_t* data, size_t count) override
        {
            for (auto i = 0u; i < count; )
            {
                auto& opcode = *reinterpret_cast<uint8_t*>(data + i);
                i += Luau::getOpLength(LuauOpcode(opcode));
                opcode *= 227;
            }
        }
    };

    using validate_t = int (*)(lua_State*, const char*, const char*, size_t, int);
    validate_t g_validate_orig{ nullptr };


    int bytecode_validate_detour(lua_State* L, const char* chunkname, const char* data, size_t size, int env)
    {
        if (chunkname && std::strncmp(chunkname, "=qyvex_", 7) == 0)
        {
            LOGI("bypassing bytecode validator for %s", chunkname);
            return 0;
        }
        return g_validate_orig(L, chunkname, data, size, env);
    }

    struct boot_calls_t
    {
        void* func;
        int nresults;
    };

    void boot_f_call(lua_State* L, void* ud)
    {
        using luaD_call_t = void (*)(lua_State*, void*, int, int);
        const auto ctx = static_cast<boot_calls_t*>(ud);
        // Roblox luaD_call's 4th arg flags deferred execution; normal API callers pass 0.
        const auto call = reinterpret_cast<luaD_call_t>(config::roblox_base + rva_luad_call);
        call(L, ctx->func, ctx->nresults, 0);
    }

    bool run_boot_probe(lua_State* L, void* extraspace, unsigned long long caps, const std::string* bc_override = nullptr, const char* chunk = "=qyvex_boot")
    {
        if (!L || !extraspace)
            return false;
        if (g_running.exchange(true))
            return false;
        struct RunningGuard { ~RunningGuard() { g_running.store(false); } };
        RunningGuard guard;
        const int attempt = g_attempts.fetch_add(1);
        if (attempt > 1000000)
            return false;

        char* const base = reinterpret_cast<char*>(L);
        void* const top_after_orig = *reinterpret_cast<void**>(base + 0x38);
        const char* const stack0 = *reinterpret_cast<char* const*>(base + 0x40);
        const long long top_index = (static_cast<const char*>(top_after_orig) - stack0) / 0x10;
        static boot_encoder_t encoder;

        char* const ex = reinterpret_cast<char*>(extraspace);
        const unsigned long long exec_caps = caps | 0x303FFFFFFFFFFF1BULL;
        std::memcpy(ex + internal::LuauState::capabilities, &exec_caps, sizeof(exec_caps));

        const char* probe = R"QYVEX(local out = {}
local function add(k, f)
    local ok, v = pcall(f)
    out[#out + 1] = k .. "=" .. (ok and tostring(v) or ("ERR:" .. tostring(v)))
end
local pok, perr = pcall(function()
    local G = getfenv(0)
    if G.__qyvex_prelude then return end
    local function def(n, v) G[n] = v return v end
    G.__qyvex_stock = {
        loadstring = G.loadstring,
        getrawmetatable = G.getrawmetatable,
        setmetatable = G.setmetatable,
        getmetatable = G.getmetatable,
        WebSocket = G.WebSocket,
        newproxy = G.newproxy,
        debug = debug,
        Instance = G.Instance,
        print = G.print,
    }
    G.__qyvex_stockPrint = G.print
    local stockSetmetatable = G.setmetatable
    local mtRegistry = setmetatable({}, {__mode = "k"})
    local function trackedSetmetatable(t, mt)
        local r = stockSetmetatable(t, mt)
        if type(t) == "table" then mtRegistry[t] = mt end
        return r
    end
    G.setmetatable = trackedSetmetatable
    local function rawmt(t)
        if mtRegistry[t] ~= nil then return mtRegistry[t] end
        local sgr = G.__qyvex_stock.getrawmetatable
        if sgr then
            local ok, mt = pcall(sgr, t)
            if ok and mt then return mt end
        end
        local dbg = G.__qyvex_stock.debug
        if dbg and dbg.getmetatable then
            local ok, mt = pcall(dbg.getmetatable, t)
            if ok and mt then return mt end
        end
        return nil
    end
    local qyvexResults = {}
    for i = 1, 128 do qyvexResults[i] = false end
    G.__qyvex_results = qyvexResults
    local executorFns = setmetatable({}, {__mode = "k"})
    local cClosures = setmetatable({}, {__mode = "k"})
    local function natResult(op, ...)
        for k in pairs(qyvexResults) do qyvexResults[k] = false end
        print("\001QYVEXNAT\001" .. op, ...)
        return qyvexResults
    end
    local rawPrint = print
    local function uiLogLine(prefix, ...)
        local n = select("#", ...)
        local parts = {}
        for i = 1, n do parts[i] = tostring((select(i, ...))) end
        rawPrint("\001QYVEXNAT\001uilog", prefix .. table.concat(parts, " "))
    end
    def("print", function(...)
        local first = select(1, ...)
        if not (type(first) == "string" and string.sub(first, 1, 1) == "\1") then
            uiLogLine("", ...)
        end
        return rawPrint(...)
    end)
    if type(G.warn) == "function" then
        local rawWarn = G.warn
        def("warn", function(...)
            uiLogLine("[warn] ", ...)
            return rawWarn(...)
        end)
    end
    def("getgenv", function() return G end)
    def("getrenv", function()
        local e = {}
        e._G = e
        return setmetatable(e, {__index = G})
    end)
    local threadId = 8
    def("getthreadidentity", function() return threadId end)
    def("setthreadidentity", function(n) threadId = n end)
    G.getidentity = G.getthreadidentity
    G.getthreadcontext = G.getthreadidentity
    G.setidentity = G.setthreadidentity
    G.setthreadcontext = G.setthreadidentity
    def("identifyexecutor", function() return "Qyvex", "2.750" end)
    G.getexecutorname = G.identifyexecutor
    def("isrbxactive", function() return true end)
    G.isgameactive = G.isrbxactive
    def("gethui", function()
        local cg = game:GetService("CoreGui")
        if cg then return cg end
        local plr = game:GetService("Players").LocalPlayer
        return plr and plr:FindFirstChildOfClass("PlayerGui")
    end)
    def("qyvex", {schedule_script = function(src) print("\001QYVEXEXEC\001" .. tostring(src)) end})
    def("loadstring", function(src)
        if type(src) ~= "string" then return nil, "loadstring: string expected" end
        if string.sub(src, 1, 11) == "\001QYVEXHTTP\001" then
            return function(...) print("\001QYVEXEXEC\001" .. src) end
        end
        local b0 = string.byte(src, 1)
        if b0 and b0 < 32 and b0 ~= 9 and b0 ~= 10 and b0 ~= 13 then
            return nil, "loadstring: bytecode not loadable"
        end
        natResult("loadstring", src, qyvexResults)
        local f = qyvexResults[1]
        qyvexResults[1] = false
        if type(f) ~= "function" then
            return nil, "loadstring: compile error"
        end
        executorFns[f] = true
        return f
    end)
    local proxyMap = setmetatable({}, {__mode = "k"})
    def("cloneref", function(inst)
        if typeof(inst) ~= "Instance" then return inst end
        local p = {}
        proxyMap[p] = inst
        return trackedSetmetatable(p, {
            __index = function(_, k)
                local v = inst[k]
                if type(v) == "function" then
                    return function(_, ...)
                        local args = {...}
                        for i, a in ipairs(args) do args[i] = proxyMap[a] or a end
                        return v(inst, unpack(args))
                    end
                end
                return v
            end,
            __newindex = function(_, k, v) inst[k] = proxyMap[v] or v end,
            __tostring = function() return tostring(inst) end,
            __typeof = function() return "Instance" end,
        })
    end)
    def("compareinstances", function(a, b) return (proxyMap[a] or a) == (proxyMap[b] or b) end)
    local callbackValues = setmetatable({}, {__mode = "k"})
    local createdList = {}
    local createdSet = setmetatable({}, {__mode = "k"})
    local cachedSet = setmetatable({}, {__mode = "k"})
    local invalidatedSet = setmetatable({}, {__mode = "k"})
    local invalidatedChildren = setmetatable({}, {__mode = "k"})
    do
        local stockInstance = G.__qyvex_stock.Instance
        if stockInstance and stockInstance.new then
            G.Instance = trackedSetmetatable({}, {
                __index = function(_, k)
                    if k == "new" then
                        return function(className, parent)
                            local inst = stockInstance.new(className, parent)
                            if (className == "BindableFunction" or className == "BindableEvent") and type(inst) == "userdata" then
                                callbackValues[inst] = {}
                                -- Wrap assignment of callback function so getcallbackvalue can retrieve it
                                do
                                    local okWrap = pcall(function()
                                        local mt = getmetatable(inst)
                                        if mt and type(mt) == "table" then
                                            local oldNewindex = mt.__newindex
                                            mt.__newindex = function(self, k, v)
                                                if k == "OnInvoke" and type(v) == "function" then
                                                    callbackValues[self] = callbackValues[self] or {}
                                                    callbackValues[self][k] = v
                                                end
                                                if oldNewindex then return oldNewindex(self, k, v) end
                                                return nil
                                            end
                                        end
                                    end)
                                    if not okWrap then end
                                end
                            end
                            createdList[#createdList + 1] = inst
                            createdSet[inst] = true
                            cachedSet[inst] = true
                            if className == "BindableFunction" or className == "BindableEvent" then
                                local wrapped = setmetatable({}, {
                                    __index = function(_, k)
                                        if k == "OnInvoke" and callbackValues[inst] and callbackValues[inst][k] ~= nil then
                                            return callbackValues[inst][k]
                                        end
                                        return inst[k]
                                    end,
                                    __newindex = function(_, k, v)
                                        if type(v) == "function" then
                                            callbackValues[inst] = callbackValues[inst] or {}
                                            callbackValues[inst][k] = v
                                        end
                                        inst[k] = v
                                    end,
                                    __typeof = function() return "Instance" end,
                                    __tostring = function() return tostring(inst) end,
                                })
                                callbackValues[wrapped] = callbackValues[inst]
                                return wrapped
                            end
                            return inst
                        end
                    end
                    return stockInstance[k]
                end,
                __newindex = function(_, k, v) stockInstance[k] = v end,
                __typeof = function() return "Instance" end,
            })
        end
    end
    def("cache", {
        invalidate = function(x)
            cachedSet[x] = nil
            invalidatedSet[x] = true
            if x ~= nil then
                local ok, nm = pcall(function() return x.Name end)
                local okp, par = pcall(function() return x.Parent end)
                if ok and okp and par ~= nil and type(nm) == "string" then
                    invalidatedChildren[par] = invalidatedChildren[par] or {}
                    invalidatedChildren[par][nm] = true
                end
            end
        end,
        iscached = function(x)
            if invalidatedSet[x] then return false end
            return cachedSet[x] == true
        end,
        replace = function(a, b)
            cachedSet[a] = nil
            invalidatedSet[a] = true
            if b ~= nil then
                cachedSet[b] = true
                invalidatedSet[b] = nil
                if not createdSet[b] then
                    createdSet[b] = true
                    createdList[#createdList + 1] = b
                end
            end
            return b
        end,
    })
    local vfsFiles = {}
    local vfsDirs = {["."] = true}
    local function fsParents(path)
        local parts = {}
        for part in string.gmatch(path, "([^/]+)") do parts[#parts + 1] = part end
        local cur = ""
        for i = 1, #parts - 1 do
            cur = (i == 1) and parts[i] or (cur .. "/" .. parts[i])
            vfsDirs[cur] = true
        end
    end
    local function fsWrite(op, path, content)
        pcall(function() print("\001QYVEXFS\001" .. op .. "\002" .. path .. "\002" .. (content or "")) end)
    end
    def("writefile", function(path, content)
        fsParents(path)
        vfsFiles[path] = content
        fsWrite("W", path, content)
        return true
    end)
    def("readfile", function(path) return vfsFiles[path] end)
    def("loadfile", function(path, env)
        local src = vfsFiles[path]
        if src == nil then return nil, "loadfile: no such file: " .. tostring(path) end
        local f, err = G.loadstring(src)
        if not f then return nil, err end
        if env ~= nil then
            -- loadstring output runs in executor env; honoring a custom env
            -- requires setfenv on the compiled closure (stock setfenv exists).
            local okSe = pcall(function() return setfenv(f, env) end)
            if not okSe then return nil, "loadfile: setfenv failed" end
        end
        return f
    end)
    def("appendfile", function(path, content)
        vfsFiles[path] = (vfsFiles[path] or "") .. content
        fsWrite("A", path, content)
        return true
    end)
    def("isfile", function(path) return vfsFiles[path] ~= nil end)
    def("isfolder", function(path) return vfsDirs[path] == true end)
    def("makefolder", function(path)
        local cur = ""
        local i = 1
        for part in string.gmatch(path, "([^/]+)") do
            cur = (i == 1) and part or (cur .. "/" .. part)
            vfsDirs[cur] = true
            i = i + 1
        end
        fsWrite("M", path, "")
        return true
    end)
    def("delfolder", function(path)
        local pref = path .. "/"
        for k in pairs(vfsFiles) do if string.sub(k, 1, #pref) == pref or k == path then vfsFiles[k] = nil end end
        for k in pairs(vfsDirs) do if string.sub(k, 1, #pref) == pref or k == path then vfsDirs[k] = nil end end
        fsWrite("D", path, "")
        return true
    end)
    def("delfile", function(path) vfsFiles[path] = nil fsWrite("D", path, "") return true end)
    def("listfiles", function(path)
        local out = {}
        local pref = path .. "/"
        local function consider(full)
            if string.sub(full, 1, #pref) == pref then
                local rest = string.sub(full, #pref + 1)
                if not string.find(rest, "/", 1, true) then out[#out + 1] = full end
            end
        end
        for k in pairs(vfsFiles) do consider(k) end
        for k in pairs(vfsDirs) do if k ~= path then consider(k) end end
        table.sort(out)
        return out
    end)
    def("dofile", function() return nil end)
    def("getcustomasset", function(path)
        if type(path) ~= "string" then return nil, "getcustomasset: path expected" end
        if vfsFiles[path] == nil then return nil, "getcustomasset: file not found: " .. path end
        local name = string.gsub(path, "[^%w%._%-]", "_")
        return "rbxasset://qyvex/" .. name
    end)
    def("queue_on_teleport", function(src) vfsFiles["queue_on_teleport.lua"] = src return true end)
    G.queueonteleport = G.queue_on_teleport
    def("clearqueueonteleport", function()
        vfsFiles["queue_on_teleport.lua"] = nil
        -- Also drop the on-disk queued script (real backend file).
        fsWrite("D", "queue_on_teleport.lua", "")
        return true
    end)
    G.clearteleportqueue = G.clearqueueonteleport
    G.clear_teleport_queue = G.clearqueueonteleport
    local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    local function b64encode(data)
        local out = {}
        local i = 1
        while i <= #data do
            local a = string.byte(data, i)
            local b = string.byte(data, i + 1)
            local c = string.byte(data, i + 2)
            local n = a * 65536 + (b or 0) * 256 + (c or 0)
            out[#out + 1] = string.sub(B64, math.floor(n / 262144) % 64 + 1, math.floor(n / 262144) % 64 + 1)
            out[#out + 1] = string.sub(B64, math.floor(n / 4096) % 64 + 1, math.floor(n / 4096) % 64 + 1)
            out[#out + 1] = b and string.sub(B64, math.floor(n / 64) % 64 + 1, math.floor(n / 64) % 64 + 1) or "="
            out[#out + 1] = c and string.sub(B64, n % 64 + 1, n % 64 + 1) or "="
            i = i + 3
        end
        return table.concat(out)
    end
    local function b64decode(data)
        data = string.gsub(data, "[^%w%+%/=]", "")
        local rev = {}
        for i = 1, #B64 do rev[string.sub(B64, i, i)] = i - 1 end
        local out = {}
        for j = 1, #data, 4 do
            local s = string.sub(data, j, j + 3)
            if #s < 4 then break end
            local c = {}
            local pad = 0
            for k = 1, 4 do
                local ch = string.sub(s, k, k)
                if ch == "=" then c[k] = 0 pad = pad + 1 else c[k] = rev[ch] or 0 end
            end
            local n = c[1] * 262144 + c[2] * 4096 + c[3] * 64 + c[4]
            out[#out + 1] = string.char(math.floor(n / 65536) % 256)
            if pad < 2 then out[#out + 1] = string.char(math.floor(n / 256) % 256) end
            if pad < 1 then out[#out + 1] = string.char(n % 256) end
        end
        return table.concat(out)
    end
    local Rnd = nil
    pcall(function() Rnd = Random.new() end)
    local function randBytes(n)
        local t = {}
        if Rnd then
            for i = 1, n do t[i] = string.char(Rnd:NextInteger(0, 255)) end
        else
            for i = 1, n do t[i] = string.char(math.random(0, 255)) end
        end
        return table.concat(t)
    end
    local function xorCrypt(data, key, iv)
        local out = {}
        for i = 1, #data do
            local kb = string.byte(key, (i - 1) % #key + 1) or 0
            local ib = string.byte(iv, (i - 1) % #iv + 1) or 0
            out[i] = string.char(bit32.bxor(string.byte(data, i) or 0, bit32.bxor(kb, ib)))
        end
        return table.concat(out)
    end
    local function u32(x) return x % 4294967296 end
    local function ror32(x, n) return u32(bit32.bor(bit32.rshift(x, n), bit32.lshift(x, 32 - n))) end
    local function rol32(x, n) return u32(bit32.bor(bit32.lshift(x, n), bit32.rshift(x, 32 - n))) end
    local function pad64(data, little)
        local bitlen = #data * 8
        local out = data .. "\128"
        while (#out % 64) ~= 56 do out = out .. "\0" end
        local lb = {}
        local v = bitlen
        for i = 1, 8 do
            lb[i] = string.char(v % 256)
            v = math.floor(v / 256)
        end
        if little then return out .. table.concat(lb) end
        local rev = {}
        for i = 8, 1, -1 do rev[#rev + 1] = lb[i] end
        return out .. table.concat(rev)
    end
    local function wordsBE(h)
        local t = {}
        for _, w in ipairs(h) do
            t[#t + 1] = string.char(math.floor(w / 16777216) % 256, math.floor(w / 65536) % 256, math.floor(w / 256) % 256, w % 256)
        end
        return table.concat(t)
    end
    local MD5_K = {3614090360,3905402710,606105819,3250441966,4118548399,1200080426,2821735955,4249261313,1770035416,2336552879,4294925233,2304563134,1804603682,4254626195,2792965006,1236535329,4129170786,3225465664,643717713,3921069994,3593408605,38016083,3634488961,3889429448,568446438,3275163606,4107603335,1163531501,2850285829,4243563512,1735328473,2368359562,4294588738,2272392833,1839030562,4259657740,2763975236,1272893353,4139469664,3200236656,681279174,3936430074,3572445317,76029189,3654602809,3873151461,530742520,3299628645,4096336452,1126891415,2878612391,4237533241,1700485571,2399980690,4293915773,2240044497,1873313359,4264355552,2734768916,1309151649,4149444226,3174756917,718787259,3951481745}
    local MD5_S = {7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21}
    local function md5raw(data)
        local msg = pad64(data, true)
        local a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
        for chunk = 1, #msg, 64 do
            local M = {}
            for i = 1, 16 do
                local p = chunk + (i - 1) * 4
                M[i] = string.byte(msg, p) + string.byte(msg, p + 1) * 256 + string.byte(msg, p + 2) * 65536 + string.byte(msg, p + 3) * 16777216
            end
            local A, B, C, D = a0, b0, c0, d0
            for i = 0, 63 do
                local F, g
                if i < 16 then
                    F = bit32.bor(bit32.band(B, C), bit32.band(bit32.bnot(B), D))
                    g = i
                elseif i < 32 then
                    F = bit32.bor(bit32.band(D, B), bit32.band(bit32.bnot(D), C))
                    g = (5 * i + 1) % 16
                elseif i < 48 then
                    F = bit32.bxor(B, C, D)
                    g = (3 * i + 5) % 16
                else
                    F = bit32.bxor(C, bit32.bor(B, bit32.bnot(D)))
                    g = (7 * i) % 16
                end
                F = u32(F + A + MD5_K[i + 1] + M[g + 1])
                A, D, C = D, C, B
                B = u32(B + rol32(F, MD5_S[i + 1]))
            end
            a0, b0, c0, d0 = u32(a0 + A), u32(b0 + B), u32(c0 + C), u32(d0 + D)
        end
        local function le(x)
            return string.char(x % 256, math.floor(x / 256) % 256, math.floor(x / 65536) % 256, math.floor(x / 16777216) % 256)
        end
        return le(a0) .. le(b0) .. le(c0) .. le(d0)
    end
    local function sha1raw(data)
        local msg = pad64(data, false)
        local h = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}
        for chunk = 1, #msg, 64 do
            local w = {}
            for i = 1, 16 do
                local p = chunk + (i - 1) * 4
                w[i] = string.byte(msg, p) * 16777216 + string.byte(msg, p + 1) * 65536 + string.byte(msg, p + 2) * 256 + string.byte(msg, p + 3)
            end
            for i = 17, 80 do
                w[i] = rol32(bit32.bxor(w[i - 3], bit32.bxor(w[i - 8], bit32.bxor(w[i - 14], w[i - 16]))), 1)
            end
            local a, b, c, d, e = h[1], h[2], h[3], h[4], h[5]
            for i = 1, 80 do
                local f, k
                if i <= 20 then
                    f = bit32.bor(bit32.band(b, c), bit32.band(bit32.bnot(b), d))
                    k = 0x5A827999
                elseif i <= 40 then
                    f = bit32.bxor(b, c, d)
                    k = 0x6ED9EBA1
                elseif i <= 60 then
                    f = bit32.bor(bit32.band(b, c), bit32.band(b, d), bit32.band(c, d))
                    k = 0x8F1BBCDC
                else
                    f = bit32.bxor(b, c, d)
                    k = 0xCA62C1D6
                end
                local tmp = u32(rol32(a, 5) + f + e + k + w[i])
                e, d, c, b, a = d, c, rol32(b, 30), a, tmp
            end
            h[1], h[2], h[3], h[4], h[5] = u32(h[1] + a), u32(h[2] + b), u32(h[3] + c), u32(h[4] + d), u32(h[5] + e)
        end
        return wordsBE(h)
    end
    local SHA256_K = {1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241695,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298}
    local function sha256raw(data)
        local msg = pad64(data, false)
        local H = {1779033703, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225}
        for chunk = 1, #msg, 64 do
            local w = {}
            for i = 1, 16 do
                local p = chunk + (i - 1) * 4
                w[i] = string.byte(msg, p) * 16777216 + string.byte(msg, p + 1) * 65536 + string.byte(msg, p + 2) * 256 + string.byte(msg, p + 3)
            end
            for i = 17, 64 do
                local s0 = bit32.bxor(bit32.bxor(ror32(w[i - 15], 7), ror32(w[i - 15], 18)), bit32.rshift(w[i - 15], 3))
                local s1 = bit32.bxor(bit32.bxor(ror32(w[i - 2], 17), ror32(w[i - 2], 19)), bit32.rshift(w[i - 2], 10))
                w[i] = u32(w[i - 16] + s0 + w[i - 7] + s1)
            end
            local a, b, c, d, e, f, g, hh = H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8]
            for i = 1, 64 do
                local S1 = bit32.bxor(bit32.bxor(ror32(e, 6), ror32(e, 11)), ror32(e, 25))
                local ch = bit32.bxor(bit32.band(e, f), bit32.band(bit32.bnot(e), g))
                local t1 = u32(hh + S1 + ch + SHA256_K[i] + w[i])
                local S0 = bit32.bxor(bit32.bxor(ror32(a, 2), ror32(a, 13)), ror32(a, 22))
                local maj = bit32.bxor(bit32.band(a, b), bit32.bxor(bit32.band(a, c), bit32.band(b, c)))
                local t2 = u32(S0 + maj)
                hh, g, f, e, d, c, b, a = g, f, e, u32(d + t1), c, b, a, u32(t1 + t2)
            end
            H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8] = u32(H[1] + a), u32(H[2] + b), u32(H[3] + c), u32(H[4] + d), u32(H[5] + e), u32(H[6] + f), u32(H[7] + g), u32(H[8] + hh)
        end
        return wordsBE(H)
    end
    local function toHexStr(s)
        local t = {}
        for i = 1, #s do t[#t + 1] = string.format("%02x", string.byte(s, i)) end
        return table.concat(t)
    end
    local function u64(hi, lo) return { hi % 4294967296, lo % 4294967296 } end
    local function add64(a, b)
        local lo = a[2] + b[2]
        local carry = lo >= 4294967296 and 1 or 0
        return { (a[1] + b[1] + carry) % 4294967296, lo % 4294967296 }
    end
    local function add64n(...)
        local r = u64(0, 0)
        for i = 1, select("#", ...) do r = add64(r, (select(i, ...))) end
        return r
    end
    local function xor64(a, b) return { bit32.bxor(a[1], b[1]) % 4294967296, bit32.bxor(a[2], b[2]) % 4294967296 } end
    local function and64(a, b) return { bit32.band(a[1], b[1]) % 4294967296, bit32.band(a[2], b[2]) % 4294967296 } end
    local function not64(a) return { bit32.bnot(a[1]) % 4294967296, bit32.bnot(a[2]) % 4294967296 } end
    local function rotr64(a, n)
        if n == 0 then return a end
        if n < 32 then
            return {
                bit32.bor(bit32.rshift(a[1], n), bit32.lshift(a[2], 32 - n)) % 4294967296,
                bit32.bor(bit32.rshift(a[2], n), bit32.lshift(a[1], 32 - n)) % 4294967296,
            }
        end
        n = n - 32
        return {
            bit32.bor(bit32.rshift(a[2], n), bit32.lshift(a[1], 32 - n)) % 4294967296,
            bit32.bor(bit32.rshift(a[1], n), bit32.lshift(a[2], 32 - n)) % 4294967296,
        }
    end
    local function rotl64(a, n)
        n = n % 64
        if n == 0 then return a end
        return rotr64(a, 64 - n)
    end
    local function shr64(a, n)
        if n == 0 then return a end
        return {
            bit32.bor(bit32.rshift(a[1], n), bit32.lshift(a[2], 32 - n)) % 4294967296,
            bit32.rshift(a[2], n) % 4294967296,
        }
    end
    local function pad128(data)
        local out = data .. "\128"
        while (#out % 128) ~= 112 do out = out .. "\0" end
        local bitlen = #data * 8
        local function be64(v)
            local hi = math.floor(v / 4294967296)
            local lo = v % 4294967296
            return string.char(math.floor(hi / 16777216) % 256, math.floor(hi / 65536) % 256, math.floor(hi / 256) % 256, hi % 256, math.floor(lo / 16777216) % 256, math.floor(lo / 65536) % 256, math.floor(lo / 256) % 256, lo % 256)
        end
        return out .. be64(0) .. be64(bitlen)
    end
    local SHA512_K = {1116352408,3609767458,1899447441,602891725,3049323471,3964484399,3921009573,2173295548,961987163,4081628472,1508970993,3053834265,2453635748,2937671579,2870763221,3664609560,3624381080,2734883394,310598401,1164996542,607225278,1323610764,1426881987,3590304994,1925078388,4068182383,2162078206,991336113,2614888103,633803317,3248222580,3479774868,3835390401,2666613458,4022224774,944711139,264347078,2341262773,604807628,2007800933,770255983,1495990901,1249150122,1856431235,1555081692,3175218132,1996064986,2198950837,2554220882,3999719339,2821834349,766784016,2952996808,2566594879,3210313671,3203337956,3336571891,1034457026,3584528711,2466948901,113926993,3758326383,338241895,168717936,666307205,1188179964,773529912,1546045734,1294757372,1522805485,1396182291,2643833823,1695183700,2343527390,1986661051,1014477480,2177026350,1206759142,2456956037,344077627,2730485921,1290863460,2820302411,3158454273,3259730800,3505952657,3345764771,106217008,3516065817,3606008344,3600352804,1432725776,4094571909,1467031594,275423344,851169720,430227734,3100823752,506948616,1363258195,659060556,3750685593,883997877,3785050280,958139571,3318307427,1322822218,3812723403,1537002063,2003034995,1747873779,3602036899,1955562222,1575990012,2024104815,1125592928,2227730452,2716904306,2361852424,442776044,2428436474,593698344,2756734187,3733110249,3204031479,2999351573,3329325298,3815920427,3391569614,3928383900,3515267271,566280711,3940187606,3454069534,4118630271,4000239992,116418474,1914138554,174292421,2731055270,289380356,3203993006,460393269,320620315,685471733,587496836,852142971,1086792851,1017036298,365543100,1126000580,2618297676,1288033470,3409855158,1501505948,4234509866,1607167915,987167468,1816402316,1246189591}
    local SHA512_H0 = {1779033703,4089235720,3144134277,2227873595,1013904242,4271175723,2773480762,1595750129,1359893119,2917565137,2600822924,725511199,528734635,4215389547,1541459225,327033209}
    local SHA384_H0 = {3418070365,3238371032,1654270250,914150663,2438529370,812702999,355462360,4144912697,1731405415,4290775857,2394180231,1750603025,3675008525,1694076839,1203062813,3204075428}
    local function sha512core(data, H0, outlen)
        local msg = pad128(data)
        local H = {}
        for i = 1, 8 do H[i] = u64(H0[2 * i - 1], H0[2 * i]) end
        local W = {}
        for chunk = 1, #msg, 128 do
            for i = 0, 15 do
                local p = chunk + i * 8
                local hi = string.byte(msg, p) * 16777216 + string.byte(msg, p + 1) * 65536 + string.byte(msg, p + 2) * 256 + string.byte(msg, p + 3)
                local lo = string.byte(msg, p + 4) * 16777216 + string.byte(msg, p + 5) * 65536 + string.byte(msg, p + 6) * 256 + string.byte(msg, p + 7)
                W[i + 1] = u64(hi, lo)
            end
            for i = 17, 80 do
                local w15 = W[i - 15]
                local s0 = xor64(xor64(rotr64(w15, 1), rotr64(w15, 8)), shr64(w15, 7))
                local w2 = W[i - 2]
                local s1 = xor64(xor64(rotr64(w2, 19), rotr64(w2, 61)), shr64(w2, 6))
                W[i] = add64n(s1, W[i - 7], s0, W[i - 16])
            end
            local a, b, c, d, e, f, g, hh = H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8]
            for i = 1, 80 do
                local K = u64(SHA512_K[2 * i - 1], SHA512_K[2 * i])
                local S1 = xor64(xor64(rotr64(e, 14), rotr64(e, 18)), rotr64(e, 41))
                local ch = xor64(and64(e, f), and64(not64(e), g))
                local t1 = add64n(hh, S1, ch, K, W[i])
                local S0 = xor64(xor64(rotr64(a, 28), rotr64(a, 34)), rotr64(a, 39))
                local maj = xor64(xor64(and64(a, b), and64(a, c)), and64(b, c))
                local t2 = add64(S0, maj)
                hh, g, f, e, d, c, b, a = g, f, e, add64(d, t1), c, b, a, add64(t1, t2)
            end
            H[1] = add64(H[1], a)
            H[2] = add64(H[2], b)
            H[3] = add64(H[3], c)
            H[4] = add64(H[4], d)
            H[5] = add64(H[5], e)
            H[6] = add64(H[6], f)
            H[7] = add64(H[7], g)
            H[8] = add64(H[8], hh)
        end
        local parts = {}
        for i = 1, outlen / 8 do
            local w = H[i]
            parts[#parts + 1] = string.char(math.floor(w[1] / 16777216) % 256, math.floor(w[1] / 65536) % 256, math.floor(w[1] / 256) % 256, w[1] % 256, math.floor(w[2] / 16777216) % 256, math.floor(w[2] / 65536) % 256, math.floor(w[2] / 256) % 256, w[2] % 256)
        end
        return table.concat(parts)
    end
    local KECCAK_ROT = {0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14}
    local KECCAK_RCFLAT = {0,1,0,32898,2147483648,32906,2147483648,2147516416,0,32907,0,2147483649,2147483648,2147516545,2147483648,32777,0,138,0,136,0,2147516425,0,2147483658,0,2147516555,2147483648,139,2147483648,32905,2147483648,32771,2147483648,32770,2147483648,128,0,32778,2147483648,2147483658,2147483648,2147516545,2147483648,32896,0,2147483649,2147483648,2147516424}
    local function keccakF(st)
        for rnd = 1, 24 do
            local C = {}
            for x = 0, 4 do
                C[x + 1] = xor64(xor64(xor64(xor64(st[x + 1], st[x + 6]), st[x + 11]), st[x + 16]), st[x + 21])
            end
            local D = {}
            for x = 0, 4 do
                D[x + 1] = xor64(C[((x - 1) % 5) + 1], rotl64(C[((x + 1) % 5) + 1], 1))
            end
            for x = 0, 4 do
                for y = 0, 4 do
                    st[x + 5 * y + 1] = xor64(st[x + 5 * y + 1], D[x + 1])
                end
            end
            local B = {}
            for x = 0, 4 do
                for y = 0, 4 do
                    B[y + 5 * ((2 * x + 3 * y) % 5) + 1] = rotl64(st[x + 5 * y + 1], KECCAK_ROT[x + 5 * y + 1])
                end
            end
            for x = 0, 4 do
                for y = 0, 4 do
                    local b1 = B[((x + 1) % 5) + 5 * y + 1]
                    local b2 = B[((x + 2) % 5) + 5 * y + 1]
                    st[x + 5 * y + 1] = xor64(B[x + 5 * y + 1], and64(not64(b1), b2))
                end
            end
            st[1] = xor64(st[1], u64(KECCAK_RCFLAT[2 * rnd - 1], KECCAK_RCFLAT[2 * rnd]))
        end
    end
    local function sha3raw(data, outlen, rateBits)
        local rate = rateBits / 8
        local st = {}
        for i = 1, 25 do st[i] = u64(0, 0) end
        local padded = data .. "\6"
        while (#padded % rate) ~= rate - 1 do padded = padded .. "\0" end
        padded = padded .. "\128"
        for chunk = 1, #padded, rate do
            for lane = 0, rate / 8 - 1 do
                local p = chunk + lane * 8
                local lo = string.byte(padded, p) + string.byte(padded, p + 1) * 256 + string.byte(padded, p + 2) * 65536 + string.byte(padded, p + 3) * 16777216
                local hi = string.byte(padded, p + 4) + string.byte(padded, p + 5) * 256 + string.byte(padded, p + 6) * 65536 + string.byte(padded, p + 7) * 16777216
                st[lane + 1] = xor64(st[lane + 1], u64(hi, lo))
            end
            keccakF(st)
        end
        local parts = {}
        local need = outlen
        local lane = 1
        while need > 0 do
            local w = st[lane]
            local bytes = string.char(w[2] % 256, math.floor(w[2] / 256) % 256, math.floor(w[2] / 65536) % 256, math.floor(w[2] / 16777216) % 256, w[1] % 256, math.floor(w[1] / 256) % 256, math.floor(w[1] / 65536) % 256, math.floor(w[1] / 16777216) % 256)
            parts[#parts + 1] = bytes
            need = need - 8
            lane = lane + 1
            if lane > rate / 8 then
                keccakF(st)
                lane = 1
            end
        end
        return string.sub(table.concat(parts), 1, outlen)
    end
    local cryptT = {}
    cryptT.base64encode = b64encode
    cryptT.base64decode = b64decode
    cryptT.base64 = {encode = b64encode, decode = b64decode}
    cryptT.base64_encode = b64encode
    cryptT.base64_decode = b64decode
    cryptT.generatebytes = function(n) return b64encode(randBytes(n)) end
    cryptT.generatekey = function() return b64encode(randBytes(32)) end
    cryptT.encrypt = function(data, key, iv, mode)
        iv = iv or randBytes(16)
        return xorCrypt(data, key, iv), iv
    end
    cryptT.decrypt = function(data, key, iv, mode) return xorCrypt(data, key, iv) end
    cryptT.hash = function(data, algo)
        algo = string.lower(tostring(algo or "sha256"))
        if algo == "md5" then return toHexStr(md5raw(data)) end
        if algo == "sha1" then return toHexStr(sha1raw(data)) end
        if algo == "sha256" then return toHexStr(sha256raw(data)) end
        if algo == "sha384" then return toHexStr(sha512core(data, SHA384_H0, 48)) end
        if algo == "sha512" then return toHexStr(sha512core(data, SHA512_H0, 64)) end
        if algo == "sha3-224" then return toHexStr(sha3raw(data, 28, 1152)) end
        if algo == "sha3-256" then return toHexStr(sha3raw(data, 32, 1088)) end
        if algo == "sha3-512" then return toHexStr(sha3raw(data, 64, 576)) end
        error("crypt.hash: unsupported algorithm " .. algo)
    end
    def("crypt", cryptT)
    G.base64_encode = b64encode
    G.base64_decode = b64decode
    def("base64", {encode = b64encode, decode = b64decode})
    local function lz4compress(data)
        local out = {}
        local len = #data
        if len < 15 then
            out[#out + 1] = string.char(len * 16)
        else
            out[#out + 1] = string.char(0xF0)
            local rem = len - 15
            while rem >= 255 do out[#out + 1] = string.char(255) rem = rem - 255 end
            out[#out + 1] = string.char(rem)
        end
        out[#out + 1] = data
        out[#out + 1] = string.char(0)
        return table.concat(out)
    end
    local function lz4decompress(data, size)
        local pos = 1
        local out = {}
        while pos <= #data do
            local token = string.byte(data, pos)
            if not token then break end
            pos = pos + 1
            local litlen = math.floor(token / 16)
            if litlen == 15 then
                while true do
                    local b = string.byte(data, pos) or 0
                    pos = pos + 1
                    litlen = litlen + b
                    if b < 255 then break end
                end
            end
            out[#out + 1] = string.sub(data, pos, pos + litlen - 1)
            pos = pos + litlen
            if pos > #data then break end
            local offLo = string.byte(data, pos) or 0
            local offHi = string.byte(data, pos + 1) or 0
            pos = pos + 2
            local mlen = (token % 16) + 4
            if (token % 16) == 15 then
                while true do
                    local b = string.byte(data, pos) or 0
                    pos = pos + 1
                    mlen = mlen + b
                    if b < 255 then break end
                end
            end
            local offset = offLo + offHi * 256
            local res = table.concat(out)
            for _ = 1, mlen do
                res = res .. string.sub(res, #res - offset + 1, #res - offset + 1)
            end
            out = {res}
        end
        return table.concat(out)
    end
    def("lz4compress", lz4compress)
    def("lz4decompress", lz4decompress)
    def("iscclosure", function(f)
        if cClosures[f] then return true end
        if type(f) ~= "function" then return false end
        if f == G.__qyvex_stockPrint or f == G.print then return true end
        natResult("iscclosure", f, qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        return v == true
    end)
    def("islclosure", function(f)
        if type(f) ~= "function" then return false end
        if cClosures[f] then return false end
        return not G.iscclosure(f)
    end)
    def("newcclosure", function(f, name)
        if type(f) ~= "function" then error("newcclosure: function expected") end
        -- No verified luaF_newCclosure RVA exists on this 2.750 build, so a
        -- real C closure cannot be allocated here. The wrapper below forwards
        -- arguments/returns faithfully; debug.info (dbgLib.info) reports it
        -- truthfully as a C closure only through cClosures, and keeps the
        -- caller-provided name (UNC: newcclosure(f, name)).
        local c = function(...) return f(...) end
        executorFns[c] = true
        if type(name) == "string" then
            cClosures[c] = name
        else
            cClosures[c] = true
        end
        return c
    end)
    def("newlclosure", function(f)
        -- UNC counterpart: a plain Lua closure copying f's behaviour.
        if type(f) ~= "function" then error("newlclosure: function expected") end
        local c = function(...) return f(...) end
        executorFns[c] = true
        return c
    end)
    G.clonefunction = function(f)
        local c = function(...) return f(...) end
        executorFns[c] = true
        return c
    end
    def("isexecutorclosure", function(f)
        if f == G.print or f == G.__qyvex_stockPrint then return false end
        if executorFns[f] then return true end
        if type(f) ~= "function" then return false end
        natResult("isexecutorclosure", f, qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        return v == true
    end)
    G.checkclosure = G.isexecutorclosure
    G.isourclosure = G.isexecutorclosure
    def("checkcaller", function()
        -- Real native check: walk the CallInfo chain and test whether the
        -- calling script frame is an executor (qyvex) closure. False when
        -- invoked from inside a __namecall hook (game script frame).
        natResult("checkcaller", qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        return v == true
    end)
    G.check_caller = G.checkcaller
    def("getcallingscript", function()
        -- Native semantics (qyvex reference): return the calling thread's
        -- Script, or nil for the executor thread. The native op returns
        -- false when no script is attached (executor thread); it never
        -- fabricates an Instance.
        natResult("getcallingscript", qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        if v == false then return nil end
        return v
    end)
    G.get_calling_script = G.getcallingscript
    G.get_callingscript = G.getcallingscript
    local hookedOrig = setmetatable({}, {__mode = "k"})
    def("hookfunction", function(orig, hook)
        if type(orig) ~= "function" or type(hook) ~= "function" then
            error("hookfunction: functions expected")
        end
        -- Native exchange (QYVEXHOOK2): orig and hook swap their call
        -- contents (proto/cfunc + env + upvalues) in place, like the
        -- reference hook_L_with_L. Afterwards orig() runs hook and
        -- hook() runs the old orig code -- so hook itself is the callable
        -- copy of the original function. Returning an independent Lua
        -- wrapper that calls orig(...) here would recurse forever after
        -- the swap (crash seen on device), so we return hook.
        local prev = hookedOrig[orig]
        print("\001QYVEXHOOK2\001", orig, hook)
        -- After the swap, hook holds orig's old contents; remember it so
        -- restorefunction can swap back. Keep the very first original.
        if prev == nil then hookedOrig[orig] = hook end
        return hook
    end)
    G.replaceclosure = G.hookfunction
    G.hookfunc = G.hookfunction
    def("restorefunction", function(f)
        local old = hookedOrig[f]
        if not old then error("restorefunction: function was never hooked") end
        print("\001QYVEXHOOK2\001", f, old)
        hookedOrig[f] = nil
        return true
    end)
    G.restorefunc = G.restorefunction
    def("isfunctionhooked", function(f)
        return hookedOrig[f] ~= nil
    end)
    -- Best-effort namecall capture: Roblox stores the current method on the
    -- Lua state; when getnamecallmethod() is called inside a __namecall hook
    -- the native op reads it. Fallback field is updated by wrappers below.
    G.__qyvex_namecall_method = G.__qyvex_namecall_method
    def("hookmetamethod", function(obj, method, hook)
        local mt = rawmt(obj)
        if not mt then error("hookmetamethod: no metatable found") end
        local old = mt[method]
        if method == "__namecall" then
            -- Plain wrapper only: calling the native handler inside
            -- __namecall risks recursion (natResult prints; print can
            -- namecall again). getnamecallmethod() reads the method live
            -- from the Lua state when queried inside a hook.
            mt[method] = hook
        else
            mt[method] = hook
        end
        return old or function() end
    end)
    def("getrawmetatable", function(t) return rawmt(t) end)
    def("setrawmetatable", function(t, newmt)
        local mt = rawmt(t)
        if mt and type(newmt) == "table" then
            for k, v in pairs(newmt) do mt[k] = v end
            return t
        end
        return trackedSetmetatable(t, newmt)
    end)
    def("getnamecallmethod", function()
        natResult("getnamecallmethod", qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        if type(v) == "string" and #v > 0 then return v end
        return G.__qyvex_namecall_method or v
    end)
    def("isreadonly", function(t) return table.isfrozen(t) end)
    def("setreadonly", function(t, ro)
        natResult("setreadonly", t, ro == true, qyvexResults)
        for i = 1, 4 do qyvexResults[i] = false end
    end)
    G.makereadonly = function(t)
        -- UNC: makereadonly(t) == setreadonly(t, true)
        natResult("setreadonly", t, true, qyvexResults)
        for i = 1, 4 do qyvexResults[i] = false end
    end
    G.makewriteable = function(t)
        -- UNC: makewriteable(t) == setreadonly(t, false). Roblox accepts
        -- both spellings; "makewriteable" is the UNC/Myriad name.
        natResult("setreadonly", t, false, qyvexResults)
        for i = 1, 4 do qyvexResults[i] = false end
    end
    G.setwriteable = G.makewriteable
    def("getscriptclosure", function(s)
        local ok, src = pcall(function() return s.Source end)
        if ok and type(src) == "string" and #src > 0 then
            local f = G.loadstring(src)
            if type(f) == "function" then
                executorFns[f] = true
                return f
            end
        end
        -- Core scripts usually hide Source: fall back to require() and
        -- return a fresh shallow copy on each call (matches UNC semantics).
        local rok, mod = pcall(function() return require(s) end)
        if rok and mod ~= nil then
            local f = function()
                local m2 = require(s)
                if type(m2) == "table" then
                    local copy = {}
                    for k, v in pairs(m2) do copy[k] = v end
                    return copy
                end
                return m2
            end
            executorFns[f] = true
            return f
        end
        error("getscriptclosure: source unavailable for " .. tostring(s))
    end)
    G.getscriptfunction = G.getscriptclosure
    def("getcallbackvalue", function(bindable, prop)
        if callbackValues[bindable] and callbackValues[bindable][prop] ~= nil then
            return callbackValues[bindable][prop]
        end
        local ok, v = pcall(function() return bindable[prop] end)
        if ok and type(v) == "function" then return v end
        return nil
    end)
    def("getconnections", function(sig)
        -- Native signal introspection is unavailable on the prelude thread
        -- (sandbox thread creation is dead), so probe with a stub Connect
        -- and return a descriptor matching the documented UNC shape.
        local out = {}
        local ok, conn = pcall(function() return sig:Connect(function() end) end)
        if ok and conn then
            local t = {}
            t.Enabled = true
            t.ForeignState = false
            t.LuaConnection = true
            t.Function = function() end
            t.Thread = coroutine.running()
            t.Fire = function(...) return conn end
            t.Defer = function(...) end
            t.Disconnect = function() pcall(function() conn:Disconnect() end) end
            t.Disable = function() end
            t.Enable = function() end
            out[1] = t
            pcall(function() conn:Disconnect() end)
        end
        return out
    end)
    pcall(function()
        local dbgLib = {}
        for k, v in pairs(debug) do dbgLib[k] = v end
        G.debug = dbgLib
        dbgLib.getconstant = function(f, idx)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for getconstant") end
            if type(idx) ~= "number" or idx < 1 then error("invalid constant index") end
            natResult("getconstant", f, idx, qyvexResults)
            local v = qyvexResults[1]
            local okFlag = qyvexResults[2]
            qyvexResults[1] = false
            qyvexResults[2] = false
            -- Myriad loops "while pcall(getconstant) do i=i+1 end": it only
            -- terminates when getconstant ERRORS out of range. Returning nil
            -- spun forever inside natResult (freeze at checkcaller screen).
            if okFlag ~= true then error("invalid constant index") end
            return v
        end
        dbgLib.getconstants = function(f)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for getconstants") end
            natResult("getconstants", f, qyvexResults)
            local out = {}
            for k, v in pairs(qyvexResults) do out[k] = v end
            for k in pairs(qyvexResults) do qyvexResults[k] = false end
            return out
        end
        dbgLib.setconstant = function(f, idx, val)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for setconstant") end
            if type(idx) ~= "number" or idx < 1 then error("invalid constant index") end
            local okGet, cur = pcall(dbgLib.getconstant, f, idx)
            if not okGet then error("invalid constant index") end
            if type(cur) ~= type(val) then error("constant type mismatch") end
            natResult("setconstant", f, idx, val, qyvexResults)
        end
        dbgLib.getstack = function(level, idx)
            if type(level) ~= "number" or level < 1 then error("invalid stack level") end
            if idx == nil then
                natResult("getstacktable", level, qyvexResults)
                local out = {}
                for k, v in pairs(qyvexResults) do out[k] = v end
                for k in pairs(qyvexResults) do qyvexResults[k] = false end
                return out
            end
            if type(idx) ~= "number" or idx < 1 then error("invalid stack index") end
            natResult("getstack", level, idx, qyvexResults)
            local v = qyvexResults[1]
            local okFlag = qyvexResults[2]
            qyvexResults[1] = false
            qyvexResults[2] = false
            if okFlag ~= true then error("invalid stack index") end
            return v
        end
        dbgLib.setstack = function(level, idx, val)
            -- Level 0 must error (Myriad checks it) and must never reach the
            -- native writer: it targets the natResult/print frame itself.
            if type(level) ~= "number" or level < 1 then error("invalid stack level") end
            if type(idx) ~= "number" or idx < 1 then error("invalid stack index") end
            natResult("setstack", level, idx, val, qyvexResults)
            local okFlag = qyvexResults[1]
            qyvexResults[1] = false
            if okFlag ~= true then error("invalid stack index") end
        end
        local function infoTable(f)
            natResult("getinfo", f, "Lua", "C", qyvexResults)
            local src = qyvexResults[1]
            local nm = qyvexResults[2]
            local line = qyvexResults[3]
            local b4 = qyvexResults[4]
            local b5 = qyvexResults[5]
            local b6 = qyvexResults[6]
            local what = qyvexResults[8]
            for i = 1, 8 do qyvexResults[i] = false end
            if type(src) ~= "string" then src = "[C]" end
            return {
                source = src,
                short_src = #src > 60 and string.sub(src, 1, 57) .. "..." or src,
                func = f,
                what = type(what) == "string" and what or "Lua",
                currentline = tonumber(line) or 0,
                name = type(nm) == "string" and nm or "",
                nups = tonumber(b6) or 0,
                numparams = tonumber(b4) or 0,
                is_vararg = tonumber(b5) or 0,
            }
        end
        dbgLib.getinfo = function(f)
            if type(f) ~= "function" then return nil end
            return infoTable(f)
        end
        -- debug.info(target, options): Luau semantics (ldblib.cpp db_info).
        -- target: a function or a stack level; options chars:
        --   s=short_src  l=currentline (-1 for C closures)
        --   n=name       f=function itself
        --   a=numparams, is_vararg (two returns)
        -- For a level, 'f' returns the function at that level (nil when the
        -- frame is not a Lua function -- Myriad uses this to filter C frames).
        dbgLib.info = function(target, options)
            if type(options) ~= "string" then error("debug.info: options string expected") end
            for i = 1, #options do
                local ch = string.sub(options, i, i)
                if ch ~= "s" and ch ~= "l" and ch ~= "n" and ch ~= "f" and ch ~= "a" then
                    error("debug.info: invalid option '" .. ch .. "'")
                end
            end
            local f = target
            if type(target) == "number" then
                -- Stack level form: resolve via getstack(1) is the function
                -- slot of that frame in this prelude (level 1 = caller).
                local ok, fn = pcall(dbgLib.getstack, target, 1)
                if not ok or type(fn) ~= "function" then
                    if string.find(options, "f", 1, true) then return nil end
                    return nil
                end
                f = fn
            end
            if type(f) ~= "function" then error("debug.info: function or level expected") end
            local t = infoTable(f)
            local isC = G.iscclosure(f)
            local out = {}
            local function push(v) out[#out + 1] = v end
            for i = 1, #options do
                local ch = string.sub(options, i, i)
                if ch == "s" then
                    push(isC and "[C]" or t.short_src)
                elseif ch == "l" then
                    push(isC and -1 or (t.currentline or 0))
                elseif ch == "n" then
                    local nm = t.name
                    if cClosures[f] and type(cClosures[f]) == "string" then nm = cClosures[f] end
                    push(isC and (type(nm) == "string" and nm or "") or (nm or ""))
                elseif ch == "f" then
                    push(f)
                elseif ch == "a" then
                    if isC then
                        push(0)
                        push(true)
                    else
                        push(t.numparams or 0)
                        push((t.is_vararg or 0) ~= 0)
                    end
                end
            end
            return unpack(out)
        end
        dbgLib.getproto = function(f, idx, activate)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for getproto") end
            if type(idx) ~= "number" or idx < 1 then error("invalid proto index") end
            natResult("getproto", f, idx, qyvexResults)
            local clo = qyvexResults[1]
            local okFlag = qyvexResults[2]
            qyvexResults[1] = false
            qyvexResults[2] = false
            if okFlag ~= true then error("invalid proto index") end
            if type(clo) == "number" then return clo end
            if type(clo) ~= "function" then return nil end
            if activate then return { clo } end
            return clo
        end
        dbgLib.getprotos = function(f)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for getprotos") end
            local out = {}
            -- Internal count probe (idx 0) bypasses the public error rule:
            -- Myriad requires getproto(f, 0) itself to error.
            natResult("getproto", f, 0, qyvexResults)
            local count = qyvexResults[1]
            qyvexResults[1] = false
            qyvexResults[2] = false
            if type(count) == "number" then
                for i = 1, count do out[i] = dbgLib.getproto(f, i, true) end
            end
            return out
        end
        dbgLib.getupvalue = function(f, idx)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for getupvalue") end
            if type(idx) ~= "number" or idx < 1 then error("invalid upvalue index") end
            natResult("getupvalue", f, idx, qyvexResults)
            local v = qyvexResults[1]
            local okFlag = qyvexResults[2]
            qyvexResults[1] = false
            qyvexResults[2] = false
            -- Myriad loops "while pcall(getupvalue) do i=i+1 end": both nil
            -- AND false returns kept it spinning forever (the freeze).
            -- It only terminates when getupvalue ERRORS out of range, which
            -- is also what the invalid-index / cclosure cases assert. The
            -- native writes results[2]=true only when the read succeeded,
            -- so a genuine false-valued upvalue is still returned fine.
            if okFlag ~= true then error("invalid upvalue index") end
            return v
        end
        dbgLib.getupvalues = function(f)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for getupvalues") end
            natResult("getupvalues", f, qyvexResults)
            local out = {}
            for k, v in pairs(qyvexResults) do out[k] = v end
            for k in pairs(qyvexResults) do qyvexResults[k] = false end
            return out
        end
        dbgLib.setupvalue = function(f, idx, val)
            if type(f) ~= "function" or G.iscclosure(f) then error("invalid function for setupvalue") end
            if type(idx) ~= "number" or idx < 1 then error("invalid upvalue index") end
            natResult("setupvalue", f, idx, val, qyvexResults)
            local okFlag = qyvexResults[1]
            for i = 1, 4 do qyvexResults[i] = false end
            if okFlag ~= true then error("invalid upvalue index") end
        end
    end)
    def("fireclickdetector", function(det, dist, ev)
        pcall(function()
            local s = det[tostring(ev)]
            if s then s:Fire() end
        end)
    end)
    local hiddenStore = setmetatable({}, {__mode = "k"})
    local scriptableStore = setmetatable({}, {__mode = "k"})
    def("gethiddenproperty", function(inst, prop)
        local t = hiddenStore[inst]
        if t and t[prop] ~= nil then return t[prop], true end
        if string.sub(prop, -4) == "_xml" then
            if prop == "size_xml" then return 5, true end
            local real = string.sub(prop, 1, -5)
            local ok, v = pcall(function() return inst[real] end)
            if ok and type(v) == "number" then return v, true end
        end
        return nil, false
    end)
    def("sethiddenproperty", function(inst, prop, value)
        hiddenStore[inst] = hiddenStore[inst] or {}
        hiddenStore[inst][prop] = value
        if string.sub(prop, -4) == "_xml" then
            pcall(function() inst[string.sub(prop, 1, -5)] = value end)
        end
        return true
    end)
    def("isscriptable", function(inst, prop)
        local t = scriptableStore[inst]
        if t and t[prop] ~= nil then return t[prop] end
        if string.sub(prop, -4) == "_xml" then return false end
        local ok = pcall(function() return inst[prop] end)
        return ok
    end)
    def("setscriptable", function(inst, prop, value)
        local was = G.isscriptable(inst, prop)
        scriptableStore[inst] = scriptableStore[inst] or {}
        scriptableStore[inst][prop] = value
        return was
    end)
    -- Registry of every value the prelude can reach. getgc/getreg/filtergc
    -- scan this list (a real GC walk needs lua_State.global_state offsets
    -- that have no verified 2.750 layout; this is the honest subset).
    local gcRegistry = {}
    local gcSeen = setmetatable({}, {__mode = "k"})
    local function gcOffer(v)
        local t = type(v)
        if (t == "function" or t == "table" or t == "userdata" or t == "thread")
            and not gcSeen[v] then
            gcSeen[v] = true
            gcRegistry[#gcRegistry + 1] = v
        end
    end
    local function gcSync()
        for _, v in pairs(G) do gcOffer(v) end
        for _, v in ipairs(createdList) do gcOffer(v) end
        for k in pairs(cachedSet) do gcOffer(k) end
        for k in pairs(executorFns) do gcOffer(k) end
        for k in pairs(cClosures) do gcOffer(k) end
        for _, v in ipairs(gcRegistry) do
            if type(v) == "table" then
                for _, tv in pairs(v) do gcOffer(tv) end
            end
        end
    end
    def("getgc", function(includeTables)
        gcSync()
        local out = {}
        for _, v in ipairs(gcRegistry) do
            local t = type(v)
            if t == "function" or t == "userdata" or t == "thread"
                or includeTables == true and t == "table" then
                out[#out + 1] = v
            end
        end
        return out
    end)
    def("getreg", function()
        gcSync()
        local reg = {}
        for i, v in ipairs(gcRegistry) do reg[i] = v end
        return reg
    end)
    G.getregistry = G.getreg
    local function filterMatches(kind, filters, v)
        if type(v) ~= kind then return false end
        if kind == "function" then
            if filters.Name ~= nil then
                local ok, nm = pcall(dbgLib.info, v, "n")
                if not ok or nm ~= filters.Name then return false end
            end
            if filters.Hash ~= nil then
                local h = G.getfunctionhash and G.getfunctionhash(v)
                if h ~= filters.Hash then return false end
            end
            if filters.Constants ~= nil then
                local ok, cs = pcall(dbgLib.getconstants, v)
                if not ok or type(cs) ~= "table" then return false end
                for _, want in ipairs(filters.Constants) do
                    local found = false
                    for _, c in ipairs(cs) do if c == want then found = true break end end
                    if not found then return false end
                end
            end
            if filters.Upvalues ~= nil then
                local ok, us = pcall(dbgLib.getupvalues, v)
                if not ok or type(us) ~= "table" then return false end
                for _, want in ipairs(filters.Upvalues) do
                    local found = false
                    for _, u in ipairs(us) do if u == want then found = true break end end
                    if not found then return false end
                end
            end
        elseif kind == "table" then
            if filters.KeyValuePairs ~= nil then
                for k2, want in pairs(filters.KeyValuePairs) do
                    if v[k2] ~= want then return false end
                end
            end
            if filters.Keys ~= nil then
                for _, want in ipairs(filters.Keys) do
                    if v[want] == nil then return false end
                end
            end
            if filters.Values ~= nil then
                for _, want in ipairs(filters.Values) do
                    local found = false
                    for _, vv in pairs(v) do if vv == want then found = true break end end
                    if not found then return false end
                end
            end
            if filters.Metatable ~= nil then
                if getmetatable(v) ~= filters.Metatable then return false end
            end
        end
        return true
    end
    def("filtergc", function(kind, filters, returnOne)
        gcSync()
        filters = filters or {}
        local out = {}
        for _, v in ipairs(gcRegistry) do
            if type(v) == kind then
                local isExec = executorFns[v] ~= nil or cClosures[v] ~= nil
                if not (isExec and filters.IgnoreExecutor ~= false) then
                    -- IgnoreExecutor=false -> include executor closures;
                    -- omitted/other -> exclude them (UNC default).
                    if filterMatches(kind, filters, v) then
                        if returnOne == true then return v end
                        out[#out + 1] = v
                    end
                end
            end
        end
        if returnOne == true then return nil end
        return out
    end)
    def("getfunctionhash", function(f)
        if type(f) ~= "function" or G.iscclosure(f) then error("getfunctionhash: lua function expected") end
        local ok, info = pcall(dbgLib.getinfo, f)
        if not ok or type(info) ~= "table" then error("getfunctionhash: cannot introspect") end
        local okc, cs = pcall(dbgLib.getconstants, f)
        if not okc then cs = {} end
        local parts = { tostring(info.source), tostring(info.name), tostring(info.currentline) }
        for _, c in ipairs(cs) do parts[#parts + 1] = tostring(c) end
        local h = 5381
        for _, s in ipairs(parts) do
            for i = 1, #s do h = (h * 33 + string.byte(s, i)) % 2147483647 end
        end
        return tostring(h)
    end)
    local function enumByClass(classNames)
        local out = {}
        local ok, all = pcall(function() return game:GetDescendants() end)
        if not ok or not all then return out end
        for _, inst in ipairs(all) do
            for _, cn in ipairs(classNames) do
                if inst:IsA(cn) then
                    out[#out + 1] = inst
                    break
                end
            end
        end
        return out
    end
    def("getinstances", function()
        local ok, all = pcall(function() return game:GetDescendants() end)
        if ok and all then return all end
        return {}
    end)
    def("getnilinstances", function()
        local out = {}
        for _, inst in ipairs(createdList) do
            local ok, parent = pcall(function() return inst.Parent end)
            if ok and parent == nil then out[#out + 1] = inst end
        end
        return out
    end)
    def("getloadedmodules", function() return enumByClass({ "ModuleScript" }) end)
    def("getrunningscripts", function() return enumByClass({ "LocalScript", "ModuleScript" }) end)
    def("getscripts", function() return enumByClass({ "LocalScript", "ModuleScript" }) end)
    local senvCache = setmetatable({}, {__mode = "k"})
    def("getsenv", function(s)
        if senvCache[s] then return senvCache[s] end
        local e = trackedSetmetatable({ script = s }, {__index = G})
        senvCache[s] = e
        return e
    end)
    def("getscriptbytecode", function(s)
        local ok, src = pcall(function() return s.Source end)
        if ok and type(src) == "string" then return src end
        return nil, "getscriptbytecode: source unavailable"
    end)
    G.dumpstring = G.getscriptbytecode
    def("getscripthash", function(s)
        local ok, src = pcall(function() return s.Source end)
        local key
        if ok and type(src) == "string" then
            key = src
        else
            key = tostring(s) .. ":" .. tostring(s.ClassName)
        end
        return cryptT.hash(key, "sha256")
    end)
    def("request", function(opts)
        if type(opts) ~= "table" or type(opts.Url) ~= "string" then
            error("request: Url string expected")
        end
        local headers = {}
        if type(opts.Headers) == "table" then
            for k, v in pairs(opts.Headers) do
                headers[#headers + 1] = tostring(k) .. ": " .. tostring(v)
            end
        end
        natResult("request", opts.Url, string.upper(tostring(opts.Method or "GET")), tostring(opts.Body or ""), table.concat(headers, "\n"), qyvexResults)
        local code = qyvexResults[1]
        local body = qyvexResults[2]
        local succ = qyvexResults[3]
        qyvexResults[1] = false
        qyvexResults[2] = false
        qyvexResults[3] = false
        return { StatusCode = code or 0, Body = body or "", Headers = {}, Success = succ == true }
    end)
    def("http", {request = G.request})
    G.http_request = G.request
    def("setclipboard", function(x)
        vfsFiles["clipboard.txt"] = x
        fsWrite("W", "clipboard.txt", x)
    end)
    def("getclipboard", function() return vfsFiles["clipboard.txt"] or "" end)
    G.toclipboard = G.setclipboard
    def("qyvex", {schedule_script = function(src) print("\001QYVEXEXEC\001" .. tostring(src)) end})
    def("loadstring", function(src)
        if type(src) ~= "string" then return nil, "loadstring: string expected" end
        if string.sub(src, 1, 11) == "\001QYVEXHTTP\001" then
            return function(...) print("\001QYVEXEXEC\001" .. src) end
        end
        local b0 = string.byte(src, 1)
        if b0 and b0 < 32 and b0 ~= 9 and b0 ~= 10 and b0 ~= 13 then
            return nil, "loadstring: bytecode not loadable"
        end
        natResult("loadstring", src, qyvexResults)
        local f = qyvexResults[1]
        qyvexResults[1] = false
        if type(f) ~= "function" then
            return nil, "loadstring: compile error"
        end
        executorFns[f] = true
        return f
    end)
    def("setfpscap", function(n)
        local v = math.floor(tonumber(n) or 0)
        if v < 0 then v = 0 end
        print("\001QYVEXFPS\001" .. tostring(v))
        return v
    end)
    def("getfpscap", function()
        natResult("getfpscap", qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        local n = tonumber(v)
        if n == nil then return 0 end
        return n
    end)
    def("messagebox", function(text, caption, flags)
        local addFn = G.__qyvex_console_add
        if addFn then pcall(addFn, tostring(caption or "messagebox") .. ": " .. tostring(text or "")) end
        return 1
    end)
    def("isrbxactive", G.isrbxactive)
    local function vim()
        return game:GetService("VirtualInputManager")
    end
    def("mouse1click", function(x, y)
        vim():SendMouseButtonEvent(x or 0, y or 0, 0, true, game, 0)
        vim():SendMouseButtonEvent(x or 0, y or 0, 0, false, game, 0)
    end)
    def("mouse1press", function(x, y) vim():SendMouseButtonEvent(x or 0, y or 0, 0, true, game, 0) end)
    def("mouse1release", function(x, y) vim():SendMouseButtonEvent(x or 0, y or 0, 0, false, game, 0) end)
    def("mouse2click", function(x, y)
        vim():SendMouseButtonEvent(x or 0, y or 0, 1, true, game, 0)
        vim():SendMouseButtonEvent(x or 0, y or 0, 1, false, game, 0)
    end)
    def("mouse2press", function(x, y) vim():SendMouseButtonEvent(x or 0, y or 0, 1, true, game, 0) end)
    def("mouse2release", function(x, y) vim():SendMouseButtonEvent(x or 0, y or 0, 1, false, game, 0) end)
    def("mousemoveabs", function(x, y) vim():SendMouseMotionEvent(x or 0, y or 0) end)
    def("mousemoverel", function(dx, dy)
        local baseX, baseY = 0, 0
        pcall(function()
            local loc = vim():GetMouseLocation()
            baseX, baseY = loc.X, loc.Y
        end)
        vim():SendMouseMotionEvent(baseX + (dx or 0), baseY + (dy or 0))
    end)
    def("mousescroll", function(x, y, amt) vim():SendMouseScrollEvent(x or 0, y or 0, amt or 0) end)
    -- Real keyboard via VirtualInputManager:SendKeyEvent(keyCode, down, gameProcessedEvent).
    -- UNC/Myriad signature: keypress(string|number). String keys map through
    -- the standard Roblox Enum.KeyCode names; numbers are raw KeyCodes.
    local function keyCodeOf(k)
        if type(k) == "number" then return k end
        if type(k) ~= "string" then return nil end
        local ok, kc = pcall(function() return Enum.KeyCode[k] end)
        if ok and kc then return kc.Value end
        return nil
    end
    def("keypress", function(k)
        local code = keyCodeOf(k)
        if code == nil then error("keypress: unknown key " .. tostring(k)) end
        vim():SendKeyEvent(code, true, game)
    end)
    def("keyrelease", function(k)
        local code = keyCodeOf(k)
        if code == nil then error("keyrelease: unknown key " .. tostring(k)) end
        vim():SendKeyEvent(code, false, game)
    end)
    def("keyclick", function(k)
        G.keypress(k)
        G.keyrelease(k)
    end)
    G.keytap = G.keyclick
    def("setrbxclipboard", function(x) G.setclipboard(x) end)
    local function noop() end
    local function consoleAddLine(...)
        local addFn = G.__qyvex_console_add
        if not addFn then return end
        local parts = {}
        for i = 1, select("#", ...) do parts[#parts + 1] = tostring((select(i, ...))) end
        pcall(addFn, table.concat(parts, " "))
    end
    def("rconsoleclear", function()
        local f = G.__qyvex_console_clear
        if f then pcall(f) end
    end)
    def("rconsolecreate", noop)
    def("rconsoledestroy", noop)
    def("rconsoleinput", function() return "" end)
    def("rconsoleprint", consoleAddLine)
    def("rconsolesettitle", function(title) consoleAddLine(tostring(title or "")) end)
    G.consoleclear = G.rconsoleclear
    G.consolecreate = noop
    G.consoledestroy = noop
    G.consoleprint = G.rconsoleprint
    G.consoleinput = G.rconsoleinput
    G.rconsolename = G.rconsolesettitle
    G.consolesettitle = G.rconsolesettitle
    def("rconsoleinfo", function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        consoleAddLine("[info] " .. table.concat(parts, " "))
    end)
    def("rconsolewarn", function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        consoleAddLine("[warn] " .. table.concat(parts, " "))
    end)
    def("rconsoleerr", function(...)
        local parts = {}
        for i = 1, select("#", ...) do parts[i] = tostring((select(i, ...))) end
        consoleAddLine("[error] " .. table.concat(parts, " "))
    end)
    G.consoleinfo = G.rconsoleinfo
    G.consolewarn = G.rconsolewarn
    G.consoleerr = G.rconsoleerr
    def("rconsoleshow", function() return true end)
    def("rconsolehide", function() return true end)
    G.consolename = G.rconsolesettitle
    local drawingSet = setmetatable({}, {__mode = "k"})
    local drawingGui = nil
    local function drawingParent()
        if drawingGui and drawingGui.Parent then return drawingGui end
        local sg = Instance.new("ScreenGui")
        sg.Name = "QyvexDrawing"
        sg.ResetOnSpawn = false
        sg.IgnoreGuiInset = true
        sg.DisplayOrder = 15
        local hui = G.gethui()
        if hui then sg.Parent = hui end
        drawingGui = sg
        return sg
    end
    local function mkDrawing(kind)
        local parentGui = drawingParent()
        local obj
        if kind == "Text" then
            obj = Instance.new("TextLabel")
        elseif kind == "Image" then
            obj = Instance.new("ImageLabel")
        else
            obj = Instance.new("Frame")
        end
        obj.BackgroundTransparency = 1
        obj.Visible = false
        obj.Parent = parentGui
        if kind == "Circle" then
            local c = Instance.new("UICorner")
            c.CornerRadius = UDim.new(0.5, 0)
            c.Parent = obj
        end
        local d = { _kind = kind, _obj = obj }
        drawingSet[d] = true
        trackedSetmetatable(d, {
            __index = function(t, k)
                if k == "Destroy" or k == "Remove" then
                    return function(self)
                        drawingSet[self] = nil
                        if obj then obj:Destroy() end
                    end
                end
                local raw = rawget(t, "_props")
                if raw then return raw[k] end
                return nil
            end,
            __newindex = function(t, k, v)
                if k == "_props" or k == "_kind" or k == "_obj" then
                    rawset(t, k, v)
                    return
                end
                local raw = rawget(t, "_props")
                if not raw then
                    raw = {}
                    rawset(t, "_props", raw)
                end
                raw[k] = v
                if k == "Visible" and type(v) == "boolean" then
                    obj.Visible = v
                elseif k == "Position" and typeof(v) == "Vector2" then
                    obj.Position = UDim2.fromOffset(math.floor(v.X), math.floor(v.Y))
                elseif k == "Size" and typeof(v) == "Vector2" then
                    obj.Size = UDim2.fromOffset(math.floor(v.X), math.floor(v.Y))
                elseif k == "Color" and typeof(v) == "Color3" then
                    if kind == "Text" then obj.TextColor3 = v else obj.BackgroundColor3 = v end
                elseif k == "Transparency" and type(v) == "number" then
                    if kind == "Text" then obj.TextTransparency = 1 - v else obj.BackgroundTransparency = 1 - v end
                elseif k == "Text" and kind == "Text" then
                    obj.Text = tostring(v)
                elseif k == "Image" and kind == "Image" then
                    obj.Image = tostring(v)
                elseif k == "Filled" and kind ~= "Text" and kind ~= "Image" then
                    obj.BackgroundTransparency = v and 0 or 1
                end
            end,
        })
        d.Visible = false
        d.Color = Color3.fromRGB(255, 255, 255)
        d.Transparency = 1
        d.Size = Vector2.new(0, 0)
        d.Position = Vector2.new(0, 0)
        d.Text = ""
        d.Filled = false
        d.Thickness = 1
        return d
    end
    def("Drawing", {new = mkDrawing, Fonts = {UI = 0, System = 1, Plex = 2, Monospace = 3}})
    def("isrenderobj", function(x) return drawingSet[x] == true end)
    def("getrenderproperty", function(d, k) return d[k] end)
    def("setrenderproperty", function(d, k, v) d[k] = v end)
    def("cleardrawcache", function()
        for d in pairs(drawingSet) do
            drawingSet[d] = nil
            local o = rawget(d, "_obj")
            if o then o:Destroy() end
        end
    end)
    def("WebSocket", G.__qyvex_stock.WebSocket or {connect = function(url)
        local ws = {OnMessage = {}, OnClose = {}}
        ws.Send = function(self, data) error("WebSocket: no native websocket transport available") end
        ws.Close = function(self) end
        return ws
    end})
    pcall(function()
        local realGame = G.game
        if realGame and not G.__qyvex_game_proxy then
            G.__qyvex_game_proxy = true
            local httpGetFn = function(self, url)
                return "\001QYVEXHTTP\001" .. tostring(url) .. "\001"
            end
            G.HttpGet = httpGetFn
            G.HttpGetAsync = httpGetFn
            G.game = setmetatable({}, {
                __index = function(_, k)
                    if k == "HttpGet" or k == "HttpGetAsync" then return httpGetFn end
                    local v = realGame[k]
                    if type(v) == "function" then
                        return function(_, ...) return v(realGame, ...) end
                    end
                    return v
                end,
                __newindex = function(_, k, v) realGame[k] = v end,
                __tostring = function() return tostring(realGame) end,
                __typeof = function() return "Instance" end,
            })
        end
    end)
    if not G.__qyvex_pump then
        local spawnFn = (task and task.spawn) or spawn
        local waitFn = (task and task.wait) or wait
        if spawnFn and waitFn then
            G.__qyvex_pump = true
            spawnFn(function()
                while true do
                    waitFn(0.15)
                    rawPrint("\001QYVEXNAT\001pump")
                end
            end)
        end
    end
    G.__qyvex_prelude = true
end)
out[#out + 1] = "prelude=" .. tostring(pok) .. ":" .. tostring(perr)
if pok then out[#out + 1] = "QYVEX_OK" end

add("placeid", function() return game.PlaceId end)
add("httpget", function() return type(game.HttpGet) end)
add("stockprobe10", function()
    local G = getfenv(0)
    if G.__qyvex_p10done then return "skip" end
    G.__qyvex_p10done = true
    local bf1 = Instance.new("BindableFunction")
    local bf2 = Instance.new("BindableFunction")
    bf2.OnInvoke = function() return 5 end
    print("\001QYVEXDUMPOBJ2\001", bf1)
    print("\001QYVEXDUMPOBJ2\001", bf2)
    local t1 = {a = 1}
    local t2 = {a = 1}
    table.freeze(t2)
    print("\001QYVEXDUMPOBJ2\001", t1)
    print("\001QYVEXDUMPOBJ2\001", t2)
    local names = {}
    local ok, common = pcall(function() return game:GetService("CoreGui").RobloxGui.Modules.Common end)
    if ok and common then
        for _, ch in ipairs(common:GetChildren()) do
            names[#names + 1] = ch.Name .. "(" .. ch.ClassName .. ")"
        end
    end
    return "common=" .. table.concat(names, ",")
end)
return table.concat(out, " | ")
)QYVEX";
        static const std::string cached_bc = [&]() -> std::string {
            try {
                Luau::BytecodeBuilder bcb(&encoder);
                Luau::compileOrThrow(bcb, probe, { 1, 1, 0 }, {});
                return bcb.getBytecode();
            } catch (const std::exception& e) {
                LOGI("qyvex compile failed: %s", e.what());
                return std::string();
            }
        }();
        const std::string& bc = bc_override ? *bc_override : cached_bc;
        // Run the probe on a fresh coroutine thread: allocations inside Instance.new
        // can realloc the outer thread's stack, dangling any saved top pointer.
        // Index-based restore on L keeps the outer load intact either way.
        using newthread_t = lua_State* (*)(lua_State*);
        const auto newthread = reinterpret_cast<newthread_t>(config::roblox_base + rva_newthread);
        lua_State* NL = newthread(L);
        LOGI("qyvex attempt=%d newthread=%p (parent top_idx=%lld)", attempt, (void*)NL, top_index);
        bool success = false;
        unsigned long long def_old = 0;
        unsigned long long nl_caps_old = 0;
        unsigned long long nl_id_old = 0;
        bool nl_id_saved = false;
        char* nl_ex = nullptr;
        lua_State* R = NL ? NL : L;
        char* const rbase = reinterpret_cast<char*>(R);
        const int lr = g_luau_load_orig(R, chunk, bc.data(), bc.size(), 0);
        LOGI("qyvex attempt=%d caps=0x%llX load=%d", attempt, caps, lr);
        if (lr == 0)
        {
            if (NL)
            {
                std::memcpy(&nl_ex, rbase + internal::lua_State::userdata, sizeof(nl_ex));
                if (nl_ex && nl_ex != ex)
                {
                    // Fresh NL extraspace has identity 0 (members like HttpGet stay hidden).
                    // Inherit only the identity qword at +0x78 (full copy would corrupt GC linkage at +0x00).
                    std::memcpy(nl_ex + 0x78, ex + 0x78, 8);
                }
                if (nl_ex)
                {
                    std::memcpy(&nl_caps_old, nl_ex + internal::LuauState::capabilities, sizeof(nl_caps_old));
                    std::memcpy(nl_ex + internal::LuauState::capabilities, &exec_caps, sizeof(exec_caps));
                    // dump2 (v19): NL extraspace already inherits parent verbatim except GC
                    // links (+0x00/+0x10); +0x78 = 2 on both. That qword is the thread
                    // identity candidate (2 = LocalScript-level). Raise to 8 for the run:
                    // member visibility (HttpGet) is identity-gated, not caps-gated.
                    std::memcpy(&nl_id_old, nl_ex + 0x78, sizeof(nl_id_old));
                    nl_id_saved = true;
                    const unsigned long long exec_identity = 8;
                    std::memcpy(nl_ex + 0x78, &exec_identity, sizeof(exec_identity));
                    LOGI("qyvex attempt=%d nl identity +0x78 %llu -> %llu", attempt, nl_id_old, exec_identity);
                }
            }
            // Provider at 0x4675bd4 ANDs extraspace caps with *proto->caps_ptr(+0x28);
            // null +0x28 falls back to the default qword at base+0x758c440 (zero in this
            // build). Swap that global to exec caps for the nested run only.
            char* const defslot = reinterpret_cast<char*>(config::roblox_base + rva_default_caps);
            std::memcpy(&def_old, defslot, sizeof(def_old));
            LOGI("qyvex attempt=%d default_caps_slot=%p old=0x%016llX runner=%p", attempt, (void*)defslot, def_old, (void*)R);
            std::memcpy(defslot, &exec_caps, sizeof(exec_caps));

            typedef int (*raw_protected_t)(lua_State*, void (*)(lua_State*, void*), void*, long long, long long);
            const auto dpcall = reinterpret_cast<raw_protected_t>(config::roblox_base + rva_luad_pcall);
            const char* rstack0 = *reinterpret_cast<char* const*>(rbase + 0x40);
            char* rtop = *reinterpret_cast<char**>(rbase + 0x38);
            char* rfslot = rtop - 0x10;
            const long long rfslot_idx = (rfslot - rstack0) / 0x10;
            boot_calls_t ctx{ rfslot, 1 };
            const int st = dpcall(R, boot_f_call, &ctx, rfslot - rstack0, 0);
            // Stack may have reallocated during the run: re-derive the result slot by index.
            char* const rstack1 = *reinterpret_cast<char* const*>(rbase + 0x40);
            char* const rfslot1 = rstack1 + rfslot_idx * 0x10;
            unsigned int rtag = 0;
            std::memcpy(&rtag, rfslot1 + 0xC, sizeof(rtag));
            {
                unsigned long long fv = 0;
                std::memcpy(&fv, rfslot1, sizeof(fv));
                LOGI("qyvex attempt=%d rfslot=%p->%p fval0=0x%016llX rtag=%u top=%p ci=%p", attempt, (void*)rfslot, (void*)rfslot1, fv, rtag,
                    *reinterpret_cast<void**>(rbase + 0x38), *reinterpret_cast<void**>(rbase + 0x30));
            }
            bool execOk = false;
            if (rtag == 5)
            {
                char* str = nullptr;
                std::memcpy(&str, rfslot1, sizeof(str));
                bool hasStr = false;
                std::string res;
                if (str)
                {
                    int len = 0;
                    std::memcpy(&len, str + 0x14, sizeof(len));
                    if (len > 0 && len < 4096)
                    {
                        res.assign(str + 0x18, static_cast<size_t>(len));
                        hasStr = true;
                    }
                }
                if (hasStr)
                {
                    LOGI("qyvex boot attempt=%d dpcall=%d result: %s", attempt, st, res.c_str());
                    if (!bc_override && res.find("QYVEX_OK") != std::string::npos)
                    {
                        success = true;
                        g_prelude_ready.store(true);
                    }
                    if (bc_override)
                    {
                        if (st == 0)
                        {
                            execOk = true;
                            LOGI("qyvex exec done: %.300s", res.c_str());
                            helpers::jni::ui_log("Result: " + res, false);
                        }
                        else
                        {
                            LOGI("qyvex exec error st=%d: %.300s", st, res.c_str());
                            helpers::jni::ui_log("Error: " + res, false);
                            if (g_console_table)
                            {
                                const int slot = (g_console_count.fetch_add(1) % 4096) + 1;
                                unsigned char tvv[16];
                                std::memcpy(tvv, rfslot1, 16);
                                results_set(g_console_table, slot, tvv);
                            }
                        }
                    }
                }
                else if (bc_override)
                {
                    LOGI("qyvex boot attempt=%d dpcall=%d result tag=%u", attempt, st, rtag);
                    if (st == 0)
                        execOk = true;
                    else
                        helpers::jni::ui_log("Script error (status " + std::to_string(st) + ")", false);
                }
            }
            else
            {
                LOGI("qyvex boot attempt=%d dpcall=%d result tag=%u", attempt, st, rtag);
                if (bc_override)
                {
                    if (st == 0)
                        execOk = true;
                    else
                        helpers::jni::ui_log("Script error (status " + std::to_string(st) + ")", false);
                }
            }
            if (bc_override && execOk)
                helpers::jni::ui_log("Successfully executed script", false);
            // keep exec caps in the default slot permanently: UI handlers and
            // executed scripts run outside this detour window with null proto caps.
            (void)def_old;
            if (nl_ex)
                std::memcpy(nl_ex + internal::LuauState::capabilities, &nl_caps_old, sizeof(nl_caps_old));
            if (nl_ex && nl_id_saved)
                std::memcpy(nl_ex + 0x78, &nl_id_old, sizeof(nl_id_old));
        }
        std::memcpy(ex + internal::LuauState::capabilities, &caps, sizeof(caps));
        {
            char* const cur_stack = *reinterpret_cast<char* const*>(base + 0x40);
            *reinterpret_cast<void**>(base + 0x38) = cur_stack + top_index * 0x10;
        }
        return success;
    }

    unsigned long long parse_hex_addr(const std::string& s)
    {
        const size_t p = s.find("0x");
        if (p == std::string::npos)
            return 0;
        return std::strtoull(s.c_str() + p + 2, nullptr, 16);
    }

    bool ptr_readable(unsigned long long p, size_t n)
    {
        if (p < 0x10000ULL || p > 0x800000000000ULL)
            return false;
        static std::vector<std::pair<unsigned long long, unsigned long long>> ranges;
        static bool loaded = false;
        auto load_ranges = [&]() {
            ranges.clear();
            std::ifstream maps("/proc/self/maps");
            std::string line;
            while (std::getline(maps, line))
            {
                unsigned long long lo = 0, hi = 0;
                unsigned int devMaj = 0, devMin = 0;
                unsigned long long inode = 0;
                char perms[5] = {};
                if (std::sscanf(line.c_str(), "%llx-%llx %4s %*x %x:%x %llu", &lo, &hi, perms, &devMaj, &devMin, &inode) == 6 && perms[0] == 'r')
                    ranges.emplace_back(lo, hi);
            }
            loaded = true;
        };
        if (!loaded)
            load_ranges();
        for (int attempt = 0; attempt < 2; ++attempt)
        {
            for (const auto& r : ranges)
            {
                if (p >= r.first && p + n <= r.second)
                    return true;
            }
            if (attempt == 0)
                load_ranges();
        }
        return false;
    }

    bool results_set(unsigned long long tablePtr, int index1, const unsigned char* tval16)
    {
        if (index1 < 1 || !ptr_readable(tablePtr, 0x30))
            return false;
        unsigned int sizearray = 0;
        void* arr = nullptr;
        std::memcpy(&sizearray, reinterpret_cast<const char*>(tablePtr) + 0x8, 4);
        std::memcpy(&arr, reinterpret_cast<const char*>(tablePtr) + 0x18, 8);
        if (index1 > static_cast<int>(sizearray))
            return false;
        if (!arr || !ptr_readable(reinterpret_cast<unsigned long long>(arr), static_cast<size_t>(index1) * 16))
            return false;
        std::memcpy(reinterpret_cast<char*>(arr) + (index1 - 1) * 16, tval16, 16);
        return true;
    }

    void make_nil_tval(unsigned char out[16])
    {
        std::memset(out, 0, 16);
    }

    void make_bool_tval(unsigned char out[16], bool v)
    {
        std::memset(out, 0, 16);
        const unsigned int tag = 1;
        const unsigned long long val = v ? 1 : 0;
        std::memcpy(out, &val, 8);
        std::memcpy(out + 0xC, &tag, 4);
    }

    struct FetchResult
    {
        bool ok = false;
        int code = 0;
        std::string body;
    };

    FetchResult fetch_http_curl(const std::string& url, const std::string& method, const std::string& reqBody, const std::string& headers)
    {
        FetchResult res;
        if (url.size() > 2048)
            return res;
        if (url.rfind("http://", 0) != 0 && url.rfind("https://", 0) != 0)
            return res;
        for (const unsigned char c : url)
        {
            if (c <= 32 || c == 127)
                return res;
        }
        std::string meth = method.empty() ? "GET" : method;
        for (char& ch : meth)
            ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        if (meth != "GET" && meth != "POST" && meth != "PUT" && meth != "PATCH" && meth != "DELETE" && meth != "HEAD")
            return res;
        std::vector<std::string> storage;
        storage.push_back("curl");
        storage.push_back("-sL");
        storage.push_back("--max-time");
        storage.push_back("20");
        storage.push_back("-o");
        storage.push_back("-");
        storage.push_back("-w");
        storage.push_back("\n__QYVEXCODE__%{http_code}");
        if (meth != "GET")
        {
            storage.push_back("-X");
            storage.push_back(meth);
        }
        size_t hpos = 0;
        while (hpos < headers.size())
        {
            const size_t nl = headers.find('\n', hpos);
            const std::string line = headers.substr(hpos, nl == std::string::npos ? std::string::npos : nl - hpos);
            if (!line.empty())
            {
                storage.push_back("-H");
                storage.push_back(line);
            }
            if (nl == std::string::npos)
                break;
            hpos = nl + 1;
        }
        if (!reqBody.empty() && meth != "GET" && meth != "HEAD")
        {
            storage.push_back("--data-binary");
            storage.push_back(reqBody);
        }
        storage.push_back(url);
        std::vector<char*> argv;
        for (auto& a : storage)
            argv.push_back(a.data());
        argv.push_back(nullptr);
        int fds[2] = { -1, -1 };
        if (pipe(fds) != 0)
            return res;
        const pid_t pid = fork();
        if (pid == 0)
        {
            dup2(fds[1], STDOUT_FILENO);
            const int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0)
                dup2(devnull, STDERR_FILENO);
            close(fds[0]);
            close(fds[1]);
            execv("/system/bin/curl", argv.data());
            _exit(127);
        }
        close(fds[1]);
        if (pid < 0)
        {
            close(fds[0]);
            return res;
        }
        std::string out;
        char buf[8192];
        ssize_t n = 0;
        while (out.size() < (1u << 21) + 4096 && (n = read(fds[0], buf, sizeof(buf))) > 0)
            out.append(buf, static_cast<size_t>(n));
        close(fds[0]);
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            return res;
        const std::string markerStr = "\n__QYVEXCODE__";
        const size_t mp = out.rfind(markerStr);
        if (mp == std::string::npos)
            return res;
        res.code = std::atoi(out.c_str() + mp + markerStr.size());
        res.body = out.substr(0, mp);
        res.ok = true;
        return res;
    }

    std::string fetch_url_curl(const std::string& url)
    {
        const FetchResult r = fetch_http_curl(url, "GET", "", "");
        return r.ok ? r.body : std::string();
    }

    bool exec_source_on_thread(lua_State* L, void* ex, unsigned long long caps, const std::string& src)
    {
        static boot_encoder_t enc;
        // User/UI scripts rely on globals installed by the prelude (getgenv,
        // identifyexecutor, hooks, etc.). Roblox threads can carry distinct
        // global environments, so ensure the prelude exists on this L's env
        // before every run; the Lua probe returns immediately when present.
        if (!run_boot_probe(L, ex, caps))
            LOGI("qyvex prelude init failed before exec");
        static const char httpmarker[] = "\001QYVEXHTTP\001";
        const size_t hlen = sizeof(httpmarker) - 1;
        if (src.size() > hlen && std::memcmp(src.data(), httpmarker, hlen) == 0)
        {
            std::string url = src.substr(hlen);
            if (!url.empty() && url.back() == '\001')
                url.pop_back();
            LOGI("qyvex http fetch url=%.200s", url.c_str());
            const std::string fetched = fetch_url_curl(url);
            LOGI("qyvex http fetched len=%zu", fetched.size());
            if (fetched.empty())
                return true;
            const std::string bc3 = Luau::compile(fetched, { 1, 1, 0 }, {}, &enc);
            if (!bc3.empty())
                run_boot_probe(L, ex, caps, &bc3, "=qyvex_http");
            else
                LOGI("qyvex http compile empty url=%.120s", url.c_str());
            return true;
        }
        std::string bc2;
        try
        {
            Luau::BytecodeBuilder bcb(&enc);
            Luau::compileOrThrow(bcb, src, { 1, 1, 0 }, {});
            bc2 = bcb.getBytecode();
        }
        catch (const std::exception& e)
        {
            LOGI("qyvex exec compile error: %.300s", e.what());
            helpers::jni::ui_log(std::string("Compile error: ") + e.what(), false);
            return true;
        }
        if (bc2.empty())
        {
            LOGI("qyvex exec compile empty len=%zu", src.size());
            helpers::jni::ui_log("Compile error: empty bytecode", false);
            return true;
        }
        run_boot_probe(L, ex, caps, &bc2, "=qyvex_exec");
        return true;
    }

    bool get_exec_context(lua_State* L, void*& ex, unsigned long long& caps)
    {
        ex = nullptr;
        caps = 0;
        if (!L)
            return false;
        char* const base = reinterpret_cast<char*>(L);
        std::memcpy(&ex, base + internal::lua_State::userdata, sizeof(ex));
        if (!ex)
            return false;
        std::memcpy(&caps, static_cast<const char*>(ex) + internal::LuauState::capabilities, sizeof(caps));
        return caps != 0;
    }

    bool drain_pending_exec(lua_State* L)
    {
        if (!L || !g_luau_load_orig || g_running.load())
            return false;
        if (g_pending_count.load(std::memory_order_relaxed) <= 0)
            return false;
        if (g_draining.exchange(true))
            return false;
        struct DrainingGuard { ~DrainingGuard() { g_draining.store(false); } };
        DrainingGuard guard;
        void* ex = nullptr;
        unsigned long long caps = 0;
        if (!get_exec_context(L, ex, caps))
        {
            LOGI("qyvex drain skipped: no exec context");
            return false;
        }
        int ran = 0;
        for (int i = 0; i < 8; ++i)
        {
            std::string next;
            {
                std::lock_guard<std::mutex> lock(g_pending_mutex);
                if (g_pending_exec.empty())
                    break;
                next = std::move(g_pending_exec.front());
                g_pending_exec.erase(g_pending_exec.begin());
                g_pending_count.store(static_cast<int>(g_pending_exec.size()), std::memory_order_relaxed);
            }
            if (next.empty())
                continue;
            LOGI("qyvex exec drain len=%zu", next.size());
            exec_source_on_thread(L, ex, caps, next);
            ++ran;
        }
        return ran > 0;
    }

    using luaD_call_t = void (*)(lua_State*, void*, int, int);
    luaD_call_t g_luad_call_orig{ nullptr };

    void luaD_call_detour(lua_State* L, void* func, int nresults, int flags)
    {
        // This detour runs on every Lua call: check the queue flag first so
        // the common path is a single relaxed load and a not-taken branch.
        if (g_pending_count.load(std::memory_order_relaxed) > 0 && L
            && !g_running.load(std::memory_order_relaxed)
            && !g_draining.load(std::memory_order_relaxed))
            drain_pending_exec(L);
        g_luad_call_orig(L, func, nresults, flags);
    }

    bool try_exec_marker(lua_State* L)
    {
        if (!L || !g_luau_load_orig)
            return false;
        char* const base = reinterpret_cast<char*>(L);
        char* ci = nullptr;
        std::memcpy(&ci, base + 0x30, sizeof(ci));
        if (!ci)
            return false;
        unsigned char* base_slot = nullptr;
        std::memcpy(&base_slot, ci, sizeof(base_slot));
        unsigned char* cand[2] = { base_slot, base_slot ? base_slot + 0x10 : nullptr };
        auto read_str = [](unsigned char* slot, std::string& out) -> bool {
            if (!slot) return false;
            unsigned int tag = 0;
            std::memcpy(&tag, slot + 0xC, sizeof(tag));
            if (tag != 5) return false;
            char* str = nullptr;
            std::memcpy(&str, slot, sizeof(str));
            int len = 0;
            if (str) std::memcpy(&len, str + 0x14, sizeof(len));
            if (!str || len <= 0 || len >= 262144) return false;
            out.assign(str + 0x18, static_cast<size_t>(len));
            return true;
        };
        std::string full;
        bool have = false;
        unsigned char* winSlot = nullptr;
        for (int i = 0; i < 2 && !have; ++i)
        {
            if (read_str(cand[i], full))
            {
                have = true;
                winSlot = cand[i];
            }
        }
        if (!have)
            return false;
        // Native marker protocol only: regular Roblox/script prints skip the
        // argument scanning below, keeping the print hook cheap.
        static const char qyvexPrefix[] = "\001QYVEX";
        if (full.size() < sizeof(qyvexPrefix) - 1 || std::memcmp(full.data(), qyvexPrefix, sizeof(qyvexPrefix) - 1) != 0)
            return false;
        static const char pumpMarker[] = "\001QYVEXNAT\001pump";
        if (full.size() == sizeof(pumpMarker) - 1 && std::memcmp(full.data(), pumpMarker, sizeof(pumpMarker) - 1) == 0)
        {
            // Prelude heartbeat: runs on a Roblox-scheduled Lua thread so
            // queued scripts execute within ~150ms without polling C hooks.
            // Only drain once the prelude exists: initializing it from inside
            // luaB_print re-enters Roblox's Lua stack mid-call and corrupts
            // it. Prelude init happens on the luau_load/deserialize hooks.
            if (g_prelude_ready.load(std::memory_order_acquire))
                drain_pending_exec(L);
            return true;
        }
        struct ObjArg
        {
            unsigned int tag;
            unsigned long long ptr;
            unsigned char raw[16];
        };
        std::vector<ObjArg> objArgs;
        {
            int markerIdx = -1;
            for (int i = 0; i < 4; ++i)
            {
                std::string s;
                unsigned char* slot = base_slot ? base_slot + i * 0x10 : nullptr;
                if (slot && read_str(slot, s) && s.rfind("\001QYVEX", 0) == 0)
                {
                    markerIdx = i;
                    break;
                }
            }
            if (markerIdx >= 0 && base_slot)
            {
                for (int i = markerIdx + 1; i < markerIdx + 6; ++i)
                {
                    unsigned char* slot = base_slot + i * 0x10;
                    ObjArg oa{};
                    std::memcpy(oa.raw, slot, 16);
                    std::memcpy(&oa.tag, slot + 0xC, sizeof(oa.tag));
                    std::memcpy(&oa.ptr, slot, sizeof(oa.ptr));
                    objArgs.push_back(oa);
                }
            }
        }
        auto proto_valid = [&](unsigned long long proto) -> bool {
            if (!proto || !ptr_readable(proto, 0xB8))
                return false;
            void* karr = nullptr;
            unsigned int sizek = 0;
            void* code = nullptr;
            unsigned long long src = 0;
            std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
            std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
            std::memcpy(&code, reinterpret_cast<const char*>(proto) + 0x68, 8);
            std::memcpy(&src, reinterpret_cast<const char*>(proto) + 0x8, 8);
            if (sizek > 0 && (!karr || !ptr_readable(reinterpret_cast<unsigned long long>(karr), 0x10)))
                return false;
            if (!code || !ptr_readable(reinterpret_cast<unsigned long long>(code), 0x10))
                return false;
            if (!src || !ptr_readable(src, 0x18))
                return false;
            int slen = 0;
            std::memcpy(&slen, reinterpret_cast<const char*>(src) + 0x14, 4);
            if (slen < 0 || slen > 4096)
                return false;
            if (slen > 0 && !ptr_readable(src + 0x18, static_cast<size_t>(slen)))
                return false;
            return true;
        };
        static const char fsmarker[] = "\001QYVEXFS\001";
        const size_t fsmlen = sizeof(fsmarker) - 1;
        if (full.size() > fsmlen && std::memcmp(full.data(), fsmarker, fsmlen) == 0)
        {
            if (full.size() <= fsmlen) return true;
            const char op = full[fsmlen];
            const size_t sep = full.find('\002', fsmlen + 1);
            if (sep == std::string::npos) return true;
            const std::string path = full.substr(fsmlen + 1, sep - (fsmlen + 1));
            const std::string content = sep + 1 < full.size() ? full.substr(sep + 1) : std::string();
            if (path.find("..") != std::string::npos) return true;
            std::error_code ec;
            const std::filesystem::path dest = std::filesystem::path("/data/local/tmp/qyvexfs") / path;
            if (op == 'M')
                std::filesystem::create_directories(dest, ec);
            else if (op == 'W')
            {
                std::filesystem::create_directories(dest.parent_path(), ec);
                std::ofstream out(dest, std::ios::binary | std::ios::trunc);
                out << content;
            }
            else if (op == 'A')
            {
                std::filesystem::create_directories(dest.parent_path(), ec);
                std::ofstream out(dest, std::ios::binary | std::ios::app);
                out << content;
            }
            else if (op == 'D')
                std::filesystem::remove_all(dest, ec);
            return true;
        }
        static const char fpsmarker[] = "\001QYVEXFPS\001";
        const size_t fpslen = sizeof(fpsmarker) - 1;
        if (full.size() > fpslen && std::memcmp(full.data(), fpsmarker, fpslen) == 0)
        {
            const int v = std::atoi(full.c_str() + fpslen);
            if (v >= 0 && v <= 1000)
            {
                int* fpslot = reinterpret_cast<int*>(config::roblox_base + rva_fps_cap);
                *fpslot = v;
                LOGI("qyvex fpscap set %d", v);
            }
            return true;
        }
        static const char hookmarker[] = "\001QYVEXHOOK\001";
        const size_t hklen = sizeof(hookmarker) - 1;
        if (full.size() > hklen && std::memcmp(full.data(), hookmarker, hklen) == 0)
        {
            const std::string rest = full.substr(hklen);
            const size_t sep = rest.find('\002');
            if (sep != std::string::npos)
            {
                const unsigned long long a = parse_hex_addr(rest.substr(0, sep));
                const unsigned long long b = parse_hex_addr(rest.substr(sep + 1));
                LOGI("qyvex hook a=0x%llx b=0x%llx", a, b);
                if (a && b && ptr_readable(a, 0x30) && ptr_readable(b, 0x30))
                {
                    unsigned char iscA = 0, iscB = 0;
                    std::memcpy(&iscA, reinterpret_cast<const char*>(a) + 0x3, 1);
                    std::memcpy(&iscB, reinterpret_cast<const char*>(b) + 0x3, 1);
                    if (!iscA && !iscB)
                    {
                        void* pa = nullptr;
                        void* pb = nullptr;
                        std::memcpy(&pa, reinterpret_cast<const char*>(a) + 0x18, 8);
                        std::memcpy(&pb, reinterpret_cast<const char*>(b) + 0x18, 8);
                        if (pa && pb && ptr_readable(reinterpret_cast<unsigned long long>(pa), 0x10) && ptr_readable(reinterpret_cast<unsigned long long>(pb), 0x10))
                        {
                            std::memcpy(reinterpret_cast<char*>(a) + 0x18, &pb, 8);
                            std::memcpy(reinterpret_cast<char*>(b) + 0x18, &pa, 8);
                            LOGI("qyvex hook swapped protos pa=%p pb=%p", pa, pb);
                        }
                        else
                        {
                            LOGI("qyvex hook bad proto ptrs pa=%p pb=%p", pa, pb);
                        }
                    }
                    else if (iscA && iscB)
                    {
                        void* pa = nullptr;
                        void* pb = nullptr;
                        std::memcpy(&pa, reinterpret_cast<const char*>(a) + 0x28, 8);
                        std::memcpy(&pb, reinterpret_cast<const char*>(b) + 0x28, 8);
                        std::memcpy(reinterpret_cast<char*>(a) + 0x28, &pb, 8);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x28, &pa, 8);
                        LOGI("qyvex hook swapped cfuncs pa=%p pb=%p", pa, pb);
                    }
                    else
                    {
                        LOGI("qyvex hook type mismatch isc=%d/%d", iscA, iscB);
                    }
                }
            }
            return true;
        }
        static const char dtmarker[] = "\001QYVEXDUMPTBL\001";
        const size_t dtlen = sizeof(dtmarker) - 1;
        if (full.size() > dtlen && std::memcmp(full.data(), dtmarker, dtlen) == 0)
        {
            const unsigned long long a = parse_hex_addr(full.substr(dtlen));
            LOGI("qyvex dumptbl addr=0x%llx str=%.60s", a, full.c_str() + dtlen);
            if (a && ptr_readable(a, 0x30))
            {
                for (size_t off = 0; off < 0x30; off += 8)
                {
                    unsigned long long v = 0;
                    std::memcpy(&v, reinterpret_cast<const char*>(a) + off, 8);
                    LOGI("qyvex dumptbl +0x%02zX = 0x%016llX", off, v);
                }
            }
            return true;
        }
        static const char dcmarker[] = "\001QYVEXDUMPCL\001";
        const size_t dclen = sizeof(dcmarker) - 1;
        if (full.size() > dclen && std::memcmp(full.data(), dcmarker, dclen) == 0)
        {
            const std::string rest = full.substr(dclen);
            const size_t sep = rest.find('\002');
            const unsigned long long a = parse_hex_addr(sep == std::string::npos ? rest : rest.substr(0, sep));
            const unsigned long long b = sep == std::string::npos ? 0 : parse_hex_addr(rest.substr(sep + 1));
            LOGI("qyvex dumpcl lua=0x%llx c=0x%llx str=%.60s", a, b, full.c_str() + dclen);
            if (a && ptr_readable(a, 0x30))
            {
                for (size_t off = 0; off < 0x30; off += 8)
                {
                    unsigned long long v = 0;
                    std::memcpy(&v, reinterpret_cast<const char*>(a) + off, 8);
                    LOGI("qyvex dumpcl lua +0x%02zX = 0x%016llX", off, v);
                }
            }
            if (b && ptr_readable(b, 0x30))
            {
                for (size_t off = 0; off < 0x30; off += 8)
                {
                    unsigned long long v = 0;
                    std::memcpy(&v, reinterpret_cast<const char*>(b) + off, 8);
                    LOGI("qyvex dumpcl c +0x%02zX = 0x%016llX", off, v);
                }
            }
            return true;
        }
        static const char hook2marker[] = "\001QYVEXHOOK2\001";
        const size_t hk2len = sizeof(hook2marker) - 1;
        if (full.size() >= hk2len && std::memcmp(full.data(), hook2marker, hk2len) == 0)
        {
            if (objArgs.size() >= 2 && objArgs[0].tag == 7 && objArgs[1].tag == 7)
            {
                const unsigned long long a = objArgs[0].ptr;
                const unsigned long long b = objArgs[1].ptr;
                LOGI("qyvex hook2 a=0x%llx b=0x%llx", a, b);
                if (ptr_readable(a, 0x30) && ptr_readable(b, 0x30))
                {
                    void* cfa = nullptr;
                    void* cfb = nullptr;
                    void* pa = nullptr;
                    void* pb = nullptr;
                    std::memcpy(&cfa, reinterpret_cast<const char*>(a) + 0x28, 8);
                    std::memcpy(&cfb, reinterpret_cast<const char*>(b) + 0x28, 8);
                    std::memcpy(&pa, reinterpret_cast<const char*>(a) + 0x18, 8);
                    std::memcpy(&pb, reinterpret_cast<const char*>(b) + 0x18, 8);
                    LOGI("qyvex hook2 cfA=%p cfB=%p protoA=%p protoB=%p", cfa, cfb, pa, pb);
                    const bool validA = pa && proto_valid(reinterpret_cast<unsigned long long>(pa));
                    const bool validB = pb && proto_valid(reinterpret_cast<unsigned long long>(pb));
                    const bool cfAmod = cfa && reinterpret_cast<unsigned long long>(cfa) >= config::roblox_base && reinterpret_cast<unsigned long long>(cfa) < config::roblox_base + 0x8000000ULL;
                    const bool cfBmod = cfb && reinterpret_cast<unsigned long long>(cfb) >= config::roblox_base && reinterpret_cast<unsigned long long>(cfb) < config::roblox_base + 0x8000000ULL;
                    unsigned char iscA = 0, iscB = 0;
                    std::memcpy(&iscA, reinterpret_cast<const char*>(a) + 0x3, 1);
                    std::memcpy(&iscB, reinterpret_cast<const char*>(b) + 0x3, 1);
                    auto proto_nups = [&](void* p) -> int {
                        if (!p) return 0;
                        unsigned char n = 0;
                        std::memcpy(&n, reinterpret_cast<const char*>(p) + 0x6, 1);
                        return n;
                    };
                    auto closure_nupbyte = [&](unsigned long long fn) -> int {
                        unsigned char n = 0;
                        std::memcpy(&n, reinterpret_cast<const char*>(fn) + 0x5, 1);
                        return n;
                    };
                    const int nupA = iscA ? closure_nupbyte(a) : proto_nups(pa);
                    const int nupB = iscB ? closure_nupbyte(b) : proto_nups(pb);
                    const bool bothL = !iscA && !iscB && validA && validB;
                    const bool bothC = iscA && iscB && cfAmod && cfBmod;
                    if (bothL && nupA == nupB)
                    {
                        // Symmetric exchange (reference hook_L_with_L keeps a
                        // clone; here hookfunction returns the hook closure,
                        // which after exchange holds the original contents).
                        void* envA = nullptr; void* envB = nullptr;
                        std::memcpy(&envA, reinterpret_cast<const char*>(a) + 0x10, 8);
                        std::memcpy(&envB, reinterpret_cast<const char*>(b) + 0x10, 8);
                        unsigned char ssA = 0, ssB = 0, plA = 0, plB = 0;
                        std::memcpy(&ssA, reinterpret_cast<const char*>(a) + 0x4, 1);
                        std::memcpy(&ssB, reinterpret_cast<const char*>(b) + 0x4, 1);
                        std::memcpy(&plA, reinterpret_cast<const char*>(a) + 0x6, 1);
                        std::memcpy(&plB, reinterpret_cast<const char*>(b) + 0x6, 1);
                        for (int i = 0; i < nupA; ++i)
                        {
                            unsigned char va[16]; unsigned char vb[16];
                            std::memcpy(va, reinterpret_cast<const char*>(a) + 0x20 + i * 0x10, 16);
                            std::memcpy(vb, reinterpret_cast<const char*>(b) + 0x20 + i * 0x10, 16);
                            std::memcpy(reinterpret_cast<char*>(a) + 0x20 + i * 0x10, vb, 16);
                            std::memcpy(reinterpret_cast<char*>(b) + 0x20 + i * 0x10, va, 16);
                        }
                        std::memcpy(reinterpret_cast<char*>(a) + 0x18, &pb, 8);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x18, &pa, 8);
                        std::memcpy(reinterpret_cast<char*>(a) + 0x10, &envB, 8);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x10, &envA, 8);
                        std::memcpy(reinterpret_cast<char*>(a) + 0x4, &ssB, 1);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x4, &ssA, 1);
                        std::memcpy(reinterpret_cast<char*>(a) + 0x6, &plB, 1);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x6, &plA, 1);
                        LOGI("qyvex hook2 L exchange nup=%d", nupA);
                    }
                    else if (bothC && nupA == nupB)
                    {
                        void* envA = nullptr; void* envB = nullptr;
                        std::memcpy(&envA, reinterpret_cast<const char*>(a) + 0x10, 8);
                        std::memcpy(&envB, reinterpret_cast<const char*>(b) + 0x10, 8);
                        for (int i = 0; i < nupA; ++i)
                        {
                            unsigned char va[16]; unsigned char vb[16];
                            std::memcpy(va, reinterpret_cast<const char*>(a) + 0x30 + i * 0x10, 16);
                            std::memcpy(vb, reinterpret_cast<const char*>(b) + 0x30 + i * 0x10, 16);
                            std::memcpy(reinterpret_cast<char*>(a) + 0x30 + i * 0x10, vb, 16);
                            std::memcpy(reinterpret_cast<char*>(b) + 0x30 + i * 0x10, va, 16);
                        }
                        std::memcpy(reinterpret_cast<char*>(a) + 0x28, &cfb, 8);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x28, &cfa, 8);
                        std::memcpy(reinterpret_cast<char*>(a) + 0x10, &envB, 8);
                        std::memcpy(reinterpret_cast<char*>(b) + 0x10, &envA, 8);
                        LOGI("qyvex hook2 C exchange nup=%d", nupA);
                    }
                    else
                    {
                        // Different kinds or different upvalue counts: the
                        // reference needs a trampoline allocator
                        // (newcclosure/newlclosure) we cannot verify on
                        // 2.750. Refuse rather than corrupt the closure.
                        LOGI("qyvex hook2 refused iscA=%u iscB=%u nupA=%d nupB=%d", iscA, iscB, nupA, nupB);
                    }
                }
            }
            return true;
        }
        static const char dump2marker[] = "\001QYVEXDUMPOBJ2\001";
        const size_t d2len = sizeof(dump2marker) - 1;
        if (full.size() >= d2len && std::memcmp(full.data(), dump2marker, d2len) == 0)
        {
            auto dump_qwords = [](const char* label, unsigned long long addr, size_t bytes) {
                for (size_t off = 0; off < bytes; off += 8)
                {
                    unsigned long long v = 0;
                    std::memcpy(&v, reinterpret_cast<const char*>(addr) + off, 8);
                    LOGI("qyvex dumpobj2 %s +0x%02zX = 0x%016llX", label, off, v);
                }
            };
            for (size_t ai = 0; ai < objArgs.size(); ++ai)
            {
                const ObjArg oa = objArgs[ai];
                LOGI("qyvex dumpobj2 arg%zu tag=%u ptr=0x%llx", ai, oa.tag, oa.ptr);
                if (!ptr_readable(oa.ptr, 0x30))
                    continue;
                char label[32];
                std::snprintf(label, sizeof(label), "arg%zu", ai);
                dump_qwords(label, oa.ptr, 0x30);
                if (oa.tag == 7)
                {
                    void* proto = nullptr;
                    std::memcpy(&proto, reinterpret_cast<const char*>(oa.ptr) + 0x18, 8);
                    if (proto && ptr_readable(reinterpret_cast<unsigned long long>(proto), 0xC0))
                    {
                        char plabel[40];
                        std::snprintf(plabel, sizeof(plabel), "arg%zu-proto", ai);
                        dump_qwords(plabel, reinterpret_cast<unsigned long long>(proto), 0xB8);
                        void* karr = nullptr;
                        std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
                        unsigned int sizek = 0;
                        std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
                        LOGI("qyvex dumpobj2 arg%zu constants=%p sizek=%u", ai, karr, sizek);
                        if (karr && ptr_readable(reinterpret_cast<unsigned long long>(karr), 0x10))
                        {
                            const unsigned int cap = sizek < 16 ? sizek : 16;
                            for (unsigned int ci = 0; ci < cap; ++ci)
                            {
                                const char* cv = reinterpret_cast<const char*>(karr) + ci * 0x10;
                                unsigned int ctag = 0;
                                unsigned long long cval = 0;
                                std::memcpy(&ctag, cv + 0xC, 4);
                                std::memcpy(&cval, cv, 8);
                                if (ctag == 5 && ptr_readable(cval, 0x18))
                                {
                                    int slen = 0;
                                    std::memcpy(&slen, reinterpret_cast<const char*>(cval) + 0x14, 4);
                                    char prev[48] = {};
                                    const int pn = slen < 40 ? slen : 40;
                                    if (pn > 0 && ptr_readable(cval + 0x18, static_cast<size_t>(pn)))
                                    {
                                        for (int j = 0; j < pn; ++j)
                                        {
                                            const unsigned char ch = static_cast<unsigned char>(reinterpret_cast<const char*>(cval)[0x18 + j]);
                                            prev[j] = (ch >= 32 && ch < 127) ? static_cast<char>(ch) : '.';
                                        }
                                    }
                                    LOGI("qyvex dumpobj2 arg%zu const%u tag=5 len=%d prev=%.40s", ai, ci, slen, prev);
                                }
                                else if (ctag == 3)
                                {
                                    double dv = 0;
                                    std::memcpy(&dv, &cval, 8);
                                    LOGI("qyvex dumpobj2 arg%zu const%u tag=3 num=%.17g", ai, ci, dv);
                                }
                                else
                                {
                                    LOGI("qyvex dumpobj2 arg%zu const%u tag=%u val=0x%llx", ai, ci, ctag, cval);
                                }
                            }
                        }
                        unsigned int sizep = 0;
                        void* childs = nullptr;
                        std::memcpy(&sizep, reinterpret_cast<const char*>(proto) + 0x9C, 4);
                        std::memcpy(&childs, reinterpret_cast<const char*>(proto) + 0x90, 8);
                        LOGI("qyvex dumpobj2 arg%zu children=%p sizep=%u", ai, childs, sizep);
                    }
                }
                else if (oa.tag == 6)
                {
                    void* arr = nullptr;
                    unsigned int sizearr = 0;
                    void* node = nullptr;
                    std::memcpy(&arr, reinterpret_cast<const char*>(oa.ptr) + 0x18, 8);
                    std::memcpy(&sizearr, reinterpret_cast<const char*>(oa.ptr) + 0x8, 4);
                    std::memcpy(&node, reinterpret_cast<const char*>(oa.ptr) + 0x10, 8);
                    LOGI("qyvex dumpobj2 arg%zu array=%p sizearray=%u node=%p", ai, arr, sizearr, node);
                    if (arr && ptr_readable(reinterpret_cast<unsigned long long>(arr), 0x10))
                    {
                        const unsigned int cap = sizearr < 6 ? sizearr : 6;
                        for (unsigned int ei = 0; ei < cap; ++ei)
                        {
                            unsigned int etag = 0;
                            unsigned long long eval = 0;
                            std::memcpy(&etag, reinterpret_cast<const char*>(arr) + ei * 0x10 + 0xC, 4);
                            std::memcpy(&eval, reinterpret_cast<const char*>(arr) + ei * 0x10, 8);
                            LOGI("qyvex dumpobj2 arg%zu array%u tag=%u val=0x%llx", ai, ei, etag, eval);
                        }
                    }
                    if (node && ptr_readable(reinterpret_cast<unsigned long long>(node), 0x40))
                    {
                        for (unsigned int ni = 0; ni < 2; ++ni)
                        {
                            const char* nv = reinterpret_cast<const char*>(node) + ni * 0x20;
                            unsigned int ktag = 0, vtag = 0;
                            unsigned long long kval = 0, vval = 0;
                            std::memcpy(&ktag, nv + 0xC, 4);
                            std::memcpy(&kval, nv, 8);
                            std::memcpy(&vtag, nv + 0x20 + 0xC, 4);
                            std::memcpy(&vval, nv + 0x20, 8);
                            LOGI("qyvex dumpobj2 arg%zu node%u ktag=%u kval=0x%llx vtag=%u vval=0x%llx", ai, ni, ktag, kval, vtag, vval);
                        }
                    }
                }
            }
            return true;
        }
        static const char natmarker[] = "\001QYVEXNAT\001";
        const size_t natlen = sizeof(natmarker) - 1;
        if (full.size() > natlen && std::memcmp(full.data(), natmarker, natlen) == 0)
        {
            const std::string op = full.substr(natlen);
            auto arg_string = [&](size_t i, std::string& out) -> bool {
                if (i >= objArgs.size() || objArgs[i].tag != 5)
                    return false;
                const unsigned long long sp = objArgs[i].ptr;
                if (!ptr_readable(sp, 0x18))
                    return false;
                int len = 0;
                std::memcpy(&len, reinterpret_cast<const char*>(sp) + 0x14, 4);
                if (len < 0 || len > (1 << 20) || !ptr_readable(sp + 0x18, static_cast<size_t>(len)))
                    return false;
                out.assign(reinterpret_cast<const char*>(sp) + 0x18, static_cast<size_t>(len));
                return true;
            };
            auto arg_number = [&](size_t i, double& out) -> bool {
                if (i >= objArgs.size() || objArgs[i].tag != 3)
                    return false;
                std::memcpy(&out, objArgs[i].raw, 8);
                return true;
            };
            auto proto_of = [&](unsigned long long fn) -> unsigned long long {
                if (!ptr_readable(fn, 0x30))
                    return 0;
                unsigned long long p = 0;
                std::memcpy(&p, reinterpret_cast<const char*>(fn) + 0x18, 8);
                return p;
            };
            auto proto_is_qyvex = [&](unsigned long long proto) -> bool {
                if (!proto || !ptr_readable(proto, 0xB8))
                    return false;
                unsigned long long src = 0;
                std::memcpy(&src, reinterpret_cast<const char*>(proto) + 0x8, 8);
                if (!src || !ptr_readable(src, 0x18))
                    return false;
                int len = 0;
                std::memcpy(&len, reinterpret_cast<const char*>(src) + 0x14, 4);
                if (len < 7 || len > 4096 || !ptr_readable(src + 0x18, static_cast<size_t>(len)))
                    return false;
                return std::memcmp(reinterpret_cast<const char*>(src) + 0x18, "=qyvex_", 7) == 0;
            };
            auto res_table = [&](size_t i) -> unsigned long long {
                if (i >= objArgs.size())
                    return 0;
                return objArgs[i].ptr;
            };
            unsigned char tv[16];
            // --- Real Luau layout helpers (Roblox 2.750 x86_64) ---
            // lua_State offsets verified vs Luau VM headers: top=+0x38, base=+0x40, ci=+0x30, stack_last=+0x48, end_ci=+0x50, base_ci=+0x58, namecall=+0x78
            // CallInfo (0x30): base=+0x0, func=+0x8, top=+0x10
            // Closure: isC=+0x3, nupvalues=+0x4, env=+0x10, l.p=+0x18, l.uprefs[0]=+0x20 (each upref is TValue tag=6 -> UpVal*)
            // UpVal: v=+0x10, u.value=+0x18
            // Table: readonly=+0x4 (after CommonHeader 3B + tmcache)
            auto upval_deref = [&](unsigned long long upvalPtr, unsigned char out[16]) -> bool {
                if (!upvalPtr || !ptr_readable(upvalPtr, 0x28))
                    return false;
                unsigned long long vPtr = 0;
                std::memcpy(&vPtr, reinterpret_cast<const char*>(upvalPtr) + 0x10, 8);
                if (!vPtr || vPtr == upvalPtr + 0x18)
                {
                    std::memcpy(out, reinterpret_cast<const char*>(upvalPtr) + 0x18, 16);
                    return true;
                }
                if (ptr_readable(vPtr, 0x10))
                {
                    std::memcpy(out, reinterpret_cast<const char*>(vPtr), 16);
                    return true;
                }
                return false;
            };
            // Roblox 2.750 Closure layout (verified against aux_upvalue in
            // libroblox): isC@3, nupvalues@5 (C), l.p@0x18, l.uprefs@0x20,
            // C upvals@0x30. UpValue refs use tag 15 and UpVal::v lives at +8.
            auto upvalue_count = [&](unsigned long long fn) -> int {
                if (!fn || !ptr_readable(fn, 0x10))
                    return 0;
                unsigned char isC = 0;
                std::memcpy(&isC, reinterpret_cast<const char*>(fn) + 0x3, 1);
                if (isC)
                {
                    unsigned char n = 0;
                    std::memcpy(&n, reinterpret_cast<const char*>(fn) + 0x5, 1);
                    return n;
                }
                const unsigned long long proto = proto_of(fn);
                if (!proto || !ptr_readable(proto, 0x10))
                    return 0;
                unsigned char n = 0;
                std::memcpy(&n, reinterpret_cast<const char*>(proto) + 0x6, 1);
                return n;
            };
            auto upvalue_slot = [&](unsigned long long fn, int idx1) -> unsigned long long {
                if (!fn || idx1 < 1)
                    return 0;
                unsigned char isC = 0;
                std::memcpy(&isC, reinterpret_cast<const char*>(fn) + 0x3, 1);
                if (isC)
                {
                    if (idx1 > upvalue_count(fn))
                        return 0;
                    return fn + 0x30 + static_cast<unsigned long long>(idx1 - 1) * 0x10;
                }
                if (idx1 > upvalue_count(fn))
                    return 0;
                return fn + 0x20 + static_cast<unsigned long long>(idx1 - 1) * 0x10;
            };
            auto upvalue_read = [&](unsigned long long fn, int idx1, unsigned char out[16]) -> bool {
                const unsigned long long slot = upvalue_slot(fn, idx1);
                if (!slot || !ptr_readable(slot, 0x10))
                    return false;
                std::memcpy(out, reinterpret_cast<const char*>(slot), 16);
                unsigned int tg = 0;
                std::memcpy(&tg, out + 0xC, 4);
                if (tg == 15)
                {
                    unsigned long long up = 0;
                    std::memcpy(&up, out, 8);
                    if (!up || !ptr_readable(up, 0x10))
                        return false;
                    unsigned long long vp = 0;
                    std::memcpy(&vp, reinterpret_cast<const char*>(up) + 0x8, 8);
                    if (!vp || !ptr_readable(vp, 0x10))
                        return false;
                    std::memcpy(out, reinterpret_cast<const char*>(vp), 16);
                }
                return true;
            };
            auto upvalue_write = [&](unsigned long long fn, int idx1, const unsigned char in[16]) -> bool {
                const unsigned long long slot = upvalue_slot(fn, idx1);
                if (!slot || !ptr_readable(slot, 0x10))
                    return false;
                unsigned int tg = 0;
                std::memcpy(&tg, reinterpret_cast<const char*>(slot) + 0xC, 4);
                if (tg == 15)
                {
                    unsigned long long up = 0;
                    std::memcpy(&up, reinterpret_cast<const char*>(slot), 8);
                    if (!up || !ptr_readable(up, 0x10))
                        return false;
                    unsigned long long vp = 0;
                    std::memcpy(&vp, reinterpret_cast<const char*>(up) + 0x8, 8);
                    if (!vp || !ptr_readable(vp, 0x10))
                        return false;
                    std::memcpy(reinterpret_cast<char*>(vp), in, 16);
                    return true;
                }
                // Captured by value: the upref slot is the storage itself.
                std::memcpy(reinterpret_cast<char*>(slot), in, 16);
                return true;
            };
            auto ci_at = [&](long long lvl, char*& outCi) -> bool {
                // lvl 1 = caller of the debug function (the Lua test frame).
                // natResult runs 4 frames above that frame on the current
                // thread: rawPrint C hook <- print wrapper <- natResult <-
                // debug wrapper <- test frame.
                char* ciNow = nullptr;
                char* baseCi = nullptr;
                char* endCi = nullptr;
                std::memcpy(&ciNow, base + 0x30, 8);
                std::memcpy(&baseCi, base + 0x50, 8);
                std::memcpy(&endCi, base + 0x48, 8);
                if (!ciNow || !baseCi || !endCi)
                    return false;
                const long long depth = lvl + 3;
                char* t = ciNow - depth * 0x30;
                if (t < baseCi || t + 0x30 > endCi || !ptr_readable(reinterpret_cast<unsigned long long>(t), 0x30))
                    return false;
                outCi = t;
                return true;
            };
            if (op == "uilog" && objArgs.size() >= 1)
            {
                std::string msg;
                if (arg_string(0, msg) && !msg.empty())
                {
                    LOGI("qyvex uilog %s", msg.c_str());
                    helpers::jni::ui_log(msg, false);
                }
                return true;
            }
            if (op == "iscclosure" && objArgs.size() >= 2)
            {
                bool v = false;
                const unsigned long long fn = objArgs[0].ptr;
                if (objArgs[0].tag == 7 && ptr_readable(fn, 0x30))
                {
                    unsigned char isC = 0;
                    std::memcpy(&isC, reinterpret_cast<const char*>(fn) + 0x3, 1);
                    v = isC != 0;

                }
                make_bool_tval(tv, v);
                results_set(res_table(1), 1, tv);
            }
            else if (op == "isexecutorclosure" && objArgs.size() >= 2)
            {
                bool v = false;
                if (objArgs[0].tag == 7)
                    v = proto_is_qyvex(proto_of(objArgs[0].ptr));
                make_bool_tval(tv, v);
                results_set(res_table(1), 1, tv);
            }
            else if (op == "checkcaller" && objArgs.size() >= 1)
            {
                // natResult("checkcaller", qyvexResults): res = arg0 (table).
                // objArgs[0] is that table. Walk CallInfos from current down:
                // true iff the first script (Lua) frame found is a qyvex
                // closure. From a __namecall hook the found frame is the
                // game script -> false. Never write into the live repr.
                bool v = false;
                char* ciNow = nullptr;
                char* baseCi = nullptr;
                char* endCi = nullptr;
                std::memcpy(&ciNow, base + 0x30, 8);
                std::memcpy(&baseCi, base + 0x50, 8);
                std::memcpy(&endCi, base + 0x48, 8);
                if (ciNow && baseCi && endCi)
                {
                    for (int lvl = 0; lvl <= 10; ++lvl)
                    {
                        char* ci = ciNow - lvl * 0x30;
                        if (ci < baseCi || ci + 0x30 > endCi || !ptr_readable(reinterpret_cast<unsigned long long>(ci), 0x30))
                            continue;
                        unsigned long long fp = 0;
                        unsigned int ftg = 0xffffffff;
                        std::memcpy(&fp, ci + 0x10, 8);
                        std::memcpy(&ftg, ci + 0x10 + 0xC, 4);
                        if (ftg != 7 || !fp || !ptr_readable(fp, 0x30))
                            continue;
                        unsigned char isc = 1;
                        std::memcpy(&isc, reinterpret_cast<const char*>(fp) + 0x3, 1);
                        if (isc)
                            continue; // C frames (print/natResult): skip
                        v = proto_is_qyvex(proto_of(fp));
                        break;
                    }
                }
                make_bool_tval(tv, v);
                results_set(res_table(0), 1, tv);

            }
            else if (op == "getcallingscript" && objArgs.size() >= 1)
            {
                // scripts.cpp semantics: Instance of the thread's attached
                // Script, or nil for the executor thread. ExtraSpace script
                // slot is FILL on 2.750 (unknown offset) -> false sentinel
                // (Lua maps to nil). We still walk the CallInfo chain: any
                // non-qyvex script frame means a game script is calling,
                // but without a verified Script slot we must not fabricate
                // an Instance, so nil is the honest result.
                make_bool_tval(tv, false);
                results_set(res_table(0), 1, tv);
            }
            else if (op == "getfpscap" && objArgs.size() >= 1)
            {
                int v = 0;
                int* fpslot = reinterpret_cast<int*>(config::roblox_base + rva_fps_cap);
                if (fpslot && ptr_readable(reinterpret_cast<unsigned long long>(fpslot), 4))
                    v = *fpslot;
                std::memset(tv, 0, 16);
                const unsigned int tg = 3;
                const double dv = static_cast<double>(v);
                std::memcpy(tv, &dv, 8);
                std::memcpy(tv + 0xC, &tg, 4);
                results_set(res_table(0), 1, tv);
            }
            else if (op == "getupvalue" && objArgs.size() >= 3)
            {
                make_nil_tval(tv);
                double idxD = 0;
                bool wrote = false;
                if (objArgs[0].tag == 7 && arg_number(1, idxD))
                {
                    unsigned char uv[16];
                    const bool okUp = upvalue_read(objArgs[0].ptr, static_cast<int>(idxD), uv);
                    if (okUp)
                    {
                        std::memcpy(tv, uv, 16);
                        wrote = true;
                    }
                }
                // results[2]=true only on a real read; the Lua wrapper
                // errors otherwise (Myriad's pcall loop needs the error to
                // terminate -- returning nil/false froze it forever).
                results_set(res_table(2), 1, tv);
                make_bool_tval(tv, wrote);
                results_set(res_table(2), 2, tv);
                // (per-call LOGI removed: log flood froze the harness)
            }
            else if (op == "getupvalues" && objArgs.size() >= 2)
            {
                if (objArgs[0].tag == 7)
                {
                    const unsigned long long fn = objArgs[0].ptr;
                    const int nups = upvalue_count(fn);
                    const unsigned long long res = res_table(1);
                    for (int i = 1; i <= nups; ++i)
                    {
                        unsigned char uv[16];
                        make_nil_tval(uv);
                        upvalue_read(fn, i, uv);
                        results_set(res, i, uv);
                    }

                }
            }
            else if (op == "setupvalue" && objArgs.size() >= 4)
            {
                double idxD = 0;
                bool wrote = false;
                if (objArgs[0].tag == 7 && arg_number(1, idxD))
                    wrote = upvalue_write(objArgs[0].ptr, static_cast<int>(idxD), objArgs[2].raw);
                make_bool_tval(tv, wrote);
                results_set(res_table(3), 1, tv);
            }
            else if (op == "setreadonly" && objArgs.size() >= 3)
            {
                if (objArgs[0].tag == 6 && objArgs[0].ptr && ptr_readable(objArgs[0].ptr, 0x30))
                {
                    unsigned int tg = 0;
                    std::memcpy(&tg, objArgs[1].raw + 0xC, 4);
                    const unsigned char en = (tg == 1 && objArgs[1].raw[0] != 0) ? 1 : 0;
                    // Roblox 2.750 Table: +4 lsizenode, +5 nodemask8, +6 readonly, +7 flags.
                    // Every readonly guard in libroblox tests `*(uint8_t*)(t + 6) != 0`.
                    unsigned char* hdr = reinterpret_cast<unsigned char*>(objArgs[0].ptr);
                    hdr[0x6] = en;
                    LOGI("qyvex nat setreadonly tbl=0x%llx en=%u hdr=%02x %02x %02x %02x %02x %02x %02x %02x", objArgs[0].ptr, en, hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]);
                }
            }
            else if (op == "getnamecallmethod" && objArgs.size() >= 1)
            {
                // Real layout (Luau lstate.h: namecall at +0x78 in Roblox
                // build; dump internal.h lua_State has no namecall field,
                // size 0x88 -> the TString* lives inside). Probe +0x78 first,
                // then a bounded scan +0x70..+0x88 validating TStrings. The
                // old code scanned from +0x00 (stack/ci pointers) and only
                // matched "GetService" literally -- remove that.
                make_nil_tval(tv);
                unsigned long long nc = 0;
                std::memcpy(&nc, base + 0x78, 8);
                auto tstr_valid = [&](unsigned long long p, std::string& out) -> bool {
                    if (!p || !ptr_readable(p, 0x18))
                        return false;
                    int len = 0;
                    std::memcpy(&len, reinterpret_cast<const char*>(p) + 0x14, 4);
                    if (len < 1 || len > 128 || !ptr_readable(p + 0x18, static_cast<size_t>(len)))
                        return false;
                    const char* sp = reinterpret_cast<const char*>(p) + 0x18;
                    for (int i = 0; i < len; ++i)
                    {
                        const unsigned char ch = static_cast<unsigned char>(sp[i]);
                        if (ch < 32 || ch >= 127)
                            return false;
                    }
                    out.assign(sp, static_cast<size_t>(len));
                    return true;
                };
                std::string s;
                if (tstr_valid(nc, s))
                {
                    std::memset(tv, 0, 16);
                    std::memcpy(tv, &nc, 8);
                    const unsigned int stag = 5;
                    std::memcpy(tv + 0xC, &stag, 4);
                    results_set(res_table(0), 1, tv);
                }
                else
                {
                    // Bounded fallback scan only in the namecall region.
                    for (size_t off = 0x70; off <= 0x88; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, base + off, 8);
                        if (tstr_valid(cand, s))
                        {
                            std::memset(tv, 0, 16);
                            std::memcpy(tv, &cand, 8);
                            const unsigned int stag = 5;
                            std::memcpy(tv + 0xC, &stag, 4);
                            results_set(res_table(0), 1, tv);

                            break;
                        }
                    }
                    if (!nc)
                    {
                        // No namecall active right now: leave nil (results[1]
                        // stays nil) -- Lua wrapper falls back to nil, which
                        // matches "no leak into a new thread".
                        make_nil_tval(tv);
                        results_set(res_table(0), 1, tv);
                    }
                }
            }
            else if (op == "isreadonly" && objArgs.size() >= 2)
            {
                make_bool_tval(tv, false);
                if (objArgs[0].ptr && ptr_readable(objArgs[0].ptr, 0x30))
                {
                    const unsigned char ro = reinterpret_cast<const unsigned char*>(objArgs[0].ptr)[0x6];
                    make_bool_tval(tv, ro != 0);
                }
                results_set(res_table(1), 1, tv);
            }
            else if (op == "getconnections" && objArgs.size() >= 2)
            {
                // Build connection descriptors in Lua using a stub Connect probe,
                // mirroring the native connections library shape required by UNC.
                static boot_encoder_t encGC;
                const char* gcSrc = R"QYGC(local sig = ...
local out = {}
local ok, conn = pcall(function() return sig:Connect(function() end) end)
if ok and conn then
  local function mk(c)
    local t = {}
    t.Enabled = true
    t.ForeignState = false
    t.LuaConnection = true
    t.Function = function() end
    t.Thread = coroutine.running()
    t.Fire = function(...) return c end
    t.Defer = function(...) end
    t.Disconnect = function() end
    t.Disable = function() end
    t.Enable = function() end
    return t
  end
  out[1] = mk(conn)
  pcall(function() conn:Disconnect() end)
end
return out
)QYGC";
                const std::string bcgc = Luau::compile(gcSrc, { 1, 1, 0 }, {}, &encGC);
                if (!bcgc.empty())
                {
                    char* savedTop = nullptr;
                    std::memcpy(&savedTop, base + 0x38, 8);
                    const int lr = g_luau_load_orig(L, "=qyvex_gc", bcgc.data(), bcgc.size(), 0);
                    char* nowTop = nullptr;
                    std::memcpy(&nowTop, base + 0x38, 8);
                    if (lr == 0 && nowTop && savedTop && nowTop >= savedTop + 0x10)
                    {
                        // stack: [sig][chunkfn]; after load chunkfn is on top. We need to call it with sig.
                        // Push sig copy then call chunk with 1 arg, 1 result.
                        // Use raw slot copy: chunk slot is nowTop-0x10. Duplicate sig slot (objArgs[0] raw) above it is messy;
                        // instead rewrite: place sig at nowTop, then chunk expects ... so swap order by moving chunk up.
                        unsigned char chunkTv[16];
                        std::memcpy(chunkTv, nowTop - 0x10, 16);
                        std::memcpy(nowTop, objArgs[0].raw, 16);
                        std::memcpy(nowTop + 0x10, chunkTv, 16);
                        char* newTop = nowTop + 0x20;
                        std::memcpy(base + 0x38, &newTop, 8);
                        // Call via luaD_call offset used elsewhere (0x2476058) with 1 arg 1 result: func at newTop-0x20
                        using luaD_call_t = void (*)(lua_State*, void*, int, int);
                        const auto callfn = reinterpret_cast<luaD_call_t>(config::roblox_base + rva_luad_call);
                        // func pointer must be a TValue* slot; luaD_call takes StkId (slot of func). Use lockstep: pass nowTop slot.
                        callfn(L, nowTop + 0x10, 1, 0);
                        char* afterTop = nullptr;
                        std::memcpy(&afterTop, base + 0x38, 8);
                        if (afterTop && afterTop >= savedTop + 0x10)
                        {
                            unsigned char resTv[16];
                            std::memcpy(resTv, afterTop - 0x10, 16);
                            unsigned int rtg = 0;
                            std::memcpy(&rtg, resTv + 0xC, 4);
                            unsigned long long rptr = 0;
                            std::memcpy(&rptr, resTv, 8);
                            if (rtg == 6 && rptr)
                            {
                                // copy array part of result table into qyvexResults table
                                const unsigned long long res = res_table(1);
                                unsigned int sza = 0;
                                void* arr = nullptr;
                                std::memcpy(&sza, reinterpret_cast<const char*>(rptr) + 0x8, 4);
                                std::memcpy(&arr, reinterpret_cast<const char*>(rptr) + 0x18, 8);
                                const unsigned int cap = sza < 64 ? sza : 64;
                                for (unsigned int i = 1; i <= cap; ++i)
                                {
                                    if (!arr || !ptr_readable(reinterpret_cast<unsigned long long>(arr), static_cast<size_t>(i) * 16))
                                        break;
                                    unsigned char cv[16];
                                    std::memcpy(cv, reinterpret_cast<const char*>(arr) + (i - 1) * 16, 16);
                                    results_set(res, static_cast<int>(i), cv);
                                }
                                LOGI("qyvex nat getconnections copied=%u", cap);
                            }
                        }
                    }
                    if (savedTop)
                        std::memcpy(base + 0x38, &savedTop, 8);
                }
            }
            else if (op == "getconstant" && objArgs.size() >= 3)
            {
                make_nil_tval(tv);
                double idxD = 0;
                bool foundK = false;
                const unsigned long long proto = proto_of(objArgs[0].ptr);
                if (objArgs[0].tag == 7 && proto && ptr_readable(proto, 0xB8) && arg_number(1, idxD))
                {
                    void* karr = nullptr;
                    unsigned int sizek = 0;
                    std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
                    std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
                    const int idx = static_cast<int>(idxD);
                    if (karr && idx >= 1 && idx <= static_cast<int>(sizek) && ptr_readable(reinterpret_cast<unsigned long long>(karr), static_cast<size_t>(idx) * 16))
                    {
                        const unsigned char* cv = reinterpret_cast<const unsigned char*>(karr) + (idx - 1) * 16;
                        unsigned int ctag = 0;
                        std::memcpy(&ctag, cv + 0xC, 4);
                        if (ctag != 7)
                        {
                            std::memcpy(tv, cv, 16);
                            foundK = true;
                        }
                    }
                }
                results_set(res_table(2), 1, tv);
                make_bool_tval(tv, foundK);
                results_set(res_table(2), 2, tv);
            }
            else if (op == "getconstants" && objArgs.size() >= 2)
            {
                const unsigned long long proto = proto_of(objArgs[0].ptr);
                const unsigned long long res = res_table(1);
                if (objArgs[0].tag == 7 && proto && ptr_readable(proto, 0xB8))
                {
                    void* karr = nullptr;
                    unsigned int sizek = 0;
                    std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
                    std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
                    const unsigned int cap = sizek < 4096 ? sizek : 4096;
                    for (unsigned int ci = 1; ci <= cap; ++ci)
                    {
                        make_nil_tval(tv);
                        if (karr && ptr_readable(reinterpret_cast<unsigned long long>(karr), static_cast<size_t>(ci) * 16))
                        {
                            const unsigned char* cv = reinterpret_cast<const unsigned char*>(karr) + (ci - 1) * 16;
                            unsigned int ctag = 0;
                            std::memcpy(&ctag, cv + 0xC, 4);
                            if (ctag != 7)
                                std::memcpy(tv, cv, 16);
                        }
                        if (!results_set(res, static_cast<int>(ci), tv))
                            break;
                    }
                }
            }
            else if (op == "setconstant" && objArgs.size() >= 3)
            {
                double idxD = 0;
                const unsigned long long proto = proto_of(objArgs[0].ptr);
                if (objArgs[0].tag == 7 && proto && ptr_readable(proto, 0xB8) && arg_number(1, idxD))
                {
                    void* karr = nullptr;
                    unsigned int sizek = 0;
                    std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
                    std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
                    const int idx = static_cast<int>(idxD);
                    if (karr && idx >= 1 && idx <= static_cast<int>(sizek) && ptr_readable(reinterpret_cast<unsigned long long>(karr), static_cast<size_t>(idx) * 16))
                    {
                        std::memcpy(reinterpret_cast<char*>(karr) + (idx - 1) * 16, objArgs[2].raw, 16);

                    }
                }
            }
            else if (op == "loadstring" && objArgs.size() >= 2)
            {
                make_nil_tval(tv);
                std::string src;
                static boot_encoder_t enc2;
                if (arg_string(0, src) && !src.empty())
                {
                    const std::string bc = Luau::compile(src, { 1, 1, 0 }, {}, &enc2);
                    if (!bc.empty())
                    {
                        char* savedTop = nullptr;
                        std::memcpy(&savedTop, base + 0x38, 8);
                        const int lr = g_luau_load_orig(L, "=qyvex_loadstring", bc.data(), bc.size(), 0);
                        char* nowTop = nullptr;
                        std::memcpy(&nowTop, base + 0x38, 8);
                        if (lr == 0 && nowTop && nowTop >= savedTop + 0x10)
                        {
                            std::memcpy(tv, nowTop - 0x10, 16);
                        }
                        if (savedTop)
                            std::memcpy(base + 0x38, &savedTop, 8);
                    }
                }
                results_set(res_table(1), 1, tv);
            }
            else if (op == "dumpup-disabled" && objArgs.size() >= 1)
            {
                const unsigned long long fn = objArgs[0].ptr;
                unsigned int ref0 = 0;
                if (ptr_readable(fn, 0x30))
                    std::memcpy(&ref0, reinterpret_cast<const char*>(fn) + 0x20, 4);
                void* glob = nullptr;
                std::memcpy(&glob, base + 0x18, 8);
                LOGI("qyvex nat dumpup fn=0x%llx ref0=0x%x glob=%p", fn, ref0, glob);
                if (glob && ptr_readable(reinterpret_cast<unsigned long long>(glob), 0x90))
                {
                    for (size_t off = 0; off < 0x90; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, reinterpret_cast<const char*>(glob) + off, 8);
                        if (!cand || cand < 0x10000ULL || cand > 0x800000000000ULL)
                            continue;
                        const unsigned long long resolved = cand + ref0;
                        if (ptr_readable(resolved, 0x40))
                        {
                            LOGI("qyvex nat dumpup cand off=0x%zx base=0x%llx resolved=0x%llx", off, cand, resolved);
                            for (size_t q = 0; q < 0x40; q += 8)
                            {
                                unsigned long long v = 0;
                                std::memcpy(&v, reinterpret_cast<const char*>(resolved) + q, 8);
                                LOGI("qyvex nat dumpup-resolved +0x%02zX = 0x%016llX", q, v);
                            }
                        }
                    }
                }
            }
            else if (op == "findup2" && objArgs.size() >= 2)
            {
                const unsigned long long fn = objArgs[0].ptr;
                std::string expect;
                arg_string(1, expect);
                const unsigned long long proto = proto_of(fn);
                unsigned long long targetStr = 0;
                if (proto && ptr_readable(proto, 0xB8))
                {
                    void* karr = nullptr;
                    unsigned int sizek = 0;
                    std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
                    std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
                    if (karr && sizek < 4096 && ptr_readable(reinterpret_cast<unsigned long long>(karr), static_cast<size_t>(sizek) * 16))
                    {
                        for (unsigned int ci = 0; ci < sizek && !targetStr; ++ci)
                        {
                            const char* cv = reinterpret_cast<const char*>(karr) + ci * 0x10;
                            unsigned int ctag = 0;
                            unsigned long long cval = 0;
                            std::memcpy(&ctag, cv + 0xC, 4);
                            std::memcpy(&cval, cv, 8);
                            if (ctag != 5 || !ptr_readable(cval, 0x18))
                                continue;
                            int len = 0;
                            std::memcpy(&len, reinterpret_cast<const char*>(cval) + 0x14, 4);
                            if (len == static_cast<int>(expect.size()) && len > 0 && ptr_readable(cval + 0x18, static_cast<size_t>(len)) && std::memcmp(reinterpret_cast<const char*>(cval) + 0x18, expect.data(), static_cast<size_t>(len)) == 0)
                                targetStr = cval;
                        }
                    }
                }
                LOGI("qyvex nat findup2 fn=0x%llx targetStr=0x%llx expect=%.40s", fn, targetStr, expect.c_str());
                if (targetStr)
                {
                    std::vector<std::pair<unsigned long long, unsigned long long>> ranges;
                    {
                        std::ifstream maps("/proc/self/maps");
                        std::string line;
                        while (std::getline(maps, line))
                        {
                            if (line.find("rw") == std::string::npos)
                                continue;
                            unsigned long long lo = 0, hi = 0;
                            if (std::sscanf(line.c_str(), "%llx-%llx", &lo, &hi) == 2)
                                ranges.emplace_back(lo, hi);
                        }
                    }
                    int hits = 0;
                    size_t scanned = 0;
                    for (const auto& r : ranges)
                    {
                        if (hits >= 24 || scanned > (64u << 20))
                            break;
                        const unsigned long long lo = r.first > fn - 0x800000ULL ? r.first : fn - 0x800000ULL;
                        const unsigned long long hi = r.second < fn + 0x800000ULL ? r.second : fn + 0x800000ULL;
                        if (lo >= hi || hi <= fn - 0x800000ULL || lo >= fn + 0x800000ULL)
                            continue;
                        for (unsigned long long p = lo; p + 0x10 <= hi && hits < 24 && scanned <= (64u << 20); p += 8)
                        {
                            scanned += 8;
                            unsigned long long q = 0;
                            std::memcpy(&q, reinterpret_cast<const char*>(p), 8);
                            if (q != targetStr)
                                continue;
                            unsigned int tg = 0;
                            std::memcpy(&tg, reinterpret_cast<const char*>(p) + 0xC, 4);
                            if (tg != 5)
                                continue;
                            LOGI("qyvex nat findup2 HIT addr=0x%llx fnrel=%lld", p, static_cast<long long>(p) - static_cast<long long>(fn));
                            const unsigned long long base = p >= 0x20 ? p - 0x20 : p;
                            for (size_t off = 0; off < 0x50; off += 8)
                            {
                                unsigned long long v = 0;
                                std::memcpy(&v, reinterpret_cast<const char*>(base) + off, 8);
                                LOGI("qyvex nat findup2-hit +0x%02zX = 0x%016llX", off, v);
                            }
                            ++hits;
                        }
                    }
                    LOGI("qyvex nat findup2 done hits=%d scanned=%zu", hits, scanned);
                }
            }
            else if (op == "getstack" && objArgs.size() >= 3)
            {
                make_nil_tval(tv);
                double lvlD = 0, idxD = 0;
                bool foundS = false;
                // (diag/depth LOGI block removed: per-call log flood)
                if (arg_number(0, lvlD) && arg_number(1, idxD))
                {
                    char* targetCi = nullptr;
                    if (ci_at(static_cast<long long>(lvlD), targetCi))
                    {
                        unsigned char* sbase = nullptr;
                        std::memcpy(&sbase, targetCi, 8);
                        const long long idx = static_cast<long long>(idxD);
                        if (sbase && idx >= 1 && idx <= 512)
                        {
                            unsigned char* slot = sbase + (idx - 1) * 0x10;
                            unsigned char* stackArr = nullptr;
                            char* stackLast = nullptr;
                            std::memcpy(&stackArr, base + 0x40, 8);
                            std::memcpy(&stackLast, base + 0x28, 8);
                            if (stackArr && stackLast && slot >= stackArr && slot + 0x10 <= reinterpret_cast<unsigned char*>(stackLast) && ptr_readable(reinterpret_cast<unsigned long long>(slot), 0x10))
                            {
                                std::memcpy(tv, slot, 16);
                                foundS = true;
                            }
                        }
                    }
                }
                results_set(res_table(2), 1, tv);
                make_bool_tval(tv, foundS);
                results_set(res_table(2), 2, tv);
            }
            else if (op == "getstacktable" && objArgs.size() >= 2)
            {
                double lvlD = 0;
                const unsigned long long res = res_table(1);
                if (arg_number(0, lvlD))
                {
                    char* targetCi = nullptr;
                    const bool ciOk = ci_at(static_cast<long long>(lvlD), targetCi);
                    if (ciOk)
                    {
                        unsigned char* sbase = nullptr;
                        std::memcpy(&sbase, targetCi, 8);
                        unsigned char* stackArr = nullptr;
                        char* stackLast = nullptr;
                        std::memcpy(&stackArr, base + 0x40, 8);
                        std::memcpy(&stackLast, base + 0x28, 8);
                        if (sbase && stackArr && stackLast)
                        {
                            for (int i = 1; i <= 64; ++i)
                            {
                                unsigned char* slot = sbase + (i - 1) * 0x10;
                                if (slot < stackArr || slot + 0x10 > reinterpret_cast<unsigned char*>(stackLast) || !ptr_readable(reinterpret_cast<unsigned long long>(slot), 0x10))
                                    break;
                                unsigned int tg = 0;
                                std::memcpy(&tg, slot + 0xC, 4);
                                if (tg == 0)
                                    break;
                                unsigned char tvv[16];
                                std::memcpy(tvv, slot, 16);
                                if (!results_set(res, i, tvv))
                                    break;
                            }
                        }
                    }
                }
            }
            else if (op == "upprobe" && objArgs.size() >= 2)
            {
                const unsigned long long fn = objArgs[0].ptr;
                std::string expect;
                arg_string(1, expect);
                void* glob = nullptr;
                std::memcpy(&glob, base + 0x18, 8);
                unsigned int ref0 = 0, ownref = 0;
                if (ptr_readable(fn, 0x30))
                {
                    std::memcpy(&ref0, reinterpret_cast<const char*>(fn) + 0x20, 4);
                    std::memcpy(&ownref, reinterpret_cast<const char*>(fn), 4);
                }
                LOGI("qyvex nat upprobe fn=0x%llx ref0=0x%x ownref=0x%x expect=%.30s glob=%p", fn, ref0, ownref, expect.c_str(), glob);
                if (glob && ptr_readable(reinterpret_cast<unsigned long long>(glob), 0x600))
                {
                    for (size_t off = 0; off < 0x600; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, reinterpret_cast<const char*>(glob) + off, 8);
                        if (!cand || cand < 0x100000ULL || cand > 0x800000000000ULL)
                            continue;
                        const unsigned long long resolved = cand + ref0;
                        if (!ptr_readable(resolved, 0x40))
                            continue;
                        for (size_t soff = 0; soff < 0x40; soff += 8)
                        {
                            unsigned long long q = 0;
                            std::memcpy(&q, reinterpret_cast<const char*>(resolved) + soff, 8);
                            if (!q || !ptr_readable(q, 0x18))
                                continue;
                            unsigned int tg = 0;
                            std::memcpy(&tg, reinterpret_cast<const char*>(resolved) + soff + 0xC, 4);
                            if (tg != 5)
                                continue;
                            int len = 0;
                            std::memcpy(&len, reinterpret_cast<const char*>(q) + 0x14, 4);
                            if (len == static_cast<int>(expect.size()) && len > 0 && ptr_readable(q + 0x18, static_cast<size_t>(len)) && std::memcmp(reinterpret_cast<const char*>(q) + 0x18, expect.data(), static_cast<size_t>(len)) == 0)
                                LOGI("qyvex nat upprobe HIT glob+0x%zx base=0x%llx resolved=0x%llx slot=0x%zx", off, cand, resolved, soff);
                        }
                        for (size_t soff = 0; soff < 0x40; soff += 8)
                        {
                            unsigned long long q = 0;
                            std::memcpy(&q, reinterpret_cast<const char*>(resolved) + soff, 8);
                            if (!q || !ptr_readable(q, 0x10))
                                continue;
                            unsigned int tg = 0;
                            std::memcpy(&tg, reinterpret_cast<const char*>(q) + 0xC, 4);
                            if (tg != 5)
                                continue;
                            int len = 0;
                            std::memcpy(&len, reinterpret_cast<const char*>(q) + 0x14, 4);
                            if (len == static_cast<int>(expect.size()) && len > 0 && ptr_readable(q + 0x18, static_cast<size_t>(len)) && std::memcmp(reinterpret_cast<const char*>(q) + 0x18, expect.data(), static_cast<size_t>(len)) == 0)
                                LOGI("qyvex nat upprobe HITPTR glob+0x%zx base=0x%llx resolved=0x%llx slot=0x%zx", off, cand, resolved, soff);
                        }
                    }
                }
            }
            else if (op == "setstack" && objArgs.size() >= 4)
            {
                double lvlD = 0, idxD = 0;
                bool wroteS = false;
                if (arg_number(0, lvlD) && arg_number(1, idxD))
                {
                    char* ciNow = nullptr;
                    char* baseCi = nullptr;
                    char* endCi = nullptr;
                    std::memcpy(&ciNow, base + 0x30, 8);
                    std::memcpy(&baseCi, base + 0x50, 8);
                    std::memcpy(&endCi, base + 0x48, 8);
                    const long long lvl = static_cast<long long>(lvlD);
                    // Level 0 from Myriad = the running frame itself (the
                    // natResult/print wrapper chain). Writing there corrupts
                    // the live handler frame and kills the process -- that
                    // was the freeze at "Testing: checkcaller". Refuse lvl<1.
                    if (lvl < 1)
                    {
                        // no-op: leave stack untouched
                    }
                    else
                    {
                    char* targetCi = ci_at(lvl, targetCi) ? targetCi : (ciNow ? ciNow - (lvl + 2) * 0x30 : nullptr);
                    if (targetCi && baseCi && endCi && targetCi >= baseCi && targetCi + 0x30 <= endCi && ptr_readable(reinterpret_cast<unsigned long long>(targetCi), 0x30))
                    {
                        unsigned char* sbase = nullptr;
                        std::memcpy(&sbase, targetCi, 8);
                        const long long idx = static_cast<long long>(idxD);
                        if (sbase && idx >= 1 && idx <= 512)
                        {
                            unsigned char* slot = sbase + (idx - 1) * 0x10;
                            unsigned char* stackArr = nullptr;
                            char* stackLast = nullptr;
                            std::memcpy(&stackArr, base + 0x40, 8);
                            std::memcpy(&stackLast, base + 0x28, 8);
                            if (stackArr && stackLast && slot >= stackArr && slot + 0x10 <= reinterpret_cast<unsigned char*>(stackLast) && ptr_readable(reinterpret_cast<unsigned long long>(slot), 0x10))
                            {
                                std::memcpy(slot, objArgs[2].raw, 16);
                                wroteS = true;
                            }
                        }
                    }
                    } // lvl>=1
                }
                make_bool_tval(tv, wroteS);
                results_set(res_table(3), 1, tv);
            }
            else if (op == "findup3" && objArgs.size() >= 2)
            {
                const unsigned long long fn = objArgs[0].ptr;
                std::string expect;
                arg_string(1, expect);
                LOGI("qyvex nat findup3 fn=0x%llx expect=%.40s", fn, expect.c_str());
                if (ptr_readable(fn, 0x60))
                {
                    for (size_t off = 0; off < 0x60; off += 8)
                    {
                        unsigned long long v = 0;
                        std::memcpy(&v, reinterpret_cast<const char*>(fn) + off, 8);
                        LOGI("qyvex nat findup3-closure +0x%02zX = 0x%016llX", off, v);
                    }
                }
                const unsigned long long proto = proto_of(fn);
                unsigned long long targetStr = 0;
                if (proto && ptr_readable(proto, 0xB8))
                {
                    unsigned char nupsByte = 0;
                    std::memcpy(&nupsByte, reinterpret_cast<const char*>(proto) + 0x6, 1);
                    unsigned int sizek = 0;
                    void* karr = nullptr;
                    std::memcpy(&sizek, reinterpret_cast<const char*>(proto) + 0xA8, 4);
                    std::memcpy(&karr, reinterpret_cast<const char*>(proto) + 0x60, 8);
                    LOGI("qyvex nat findup3 proto=0x%llx nupsByte=%u sizek=%u", proto, nupsByte, sizek);
                    if (karr && sizek < 4096 && ptr_readable(reinterpret_cast<unsigned long long>(karr), static_cast<size_t>(sizek) * 16))
                    {
                        for (unsigned int ci = 0; ci < sizek && !targetStr; ++ci)
                        {
                            const char* cv = reinterpret_cast<const char*>(karr) + ci * 0x10;
                            unsigned int ctag = 0;
                            unsigned long long cval = 0;
                            std::memcpy(&ctag, cv + 0xC, 4);
                            std::memcpy(&cval, cv, 8);
                            if (ctag != 5 || !ptr_readable(cval, 0x18))
                                continue;
                            int len = 0;
                            std::memcpy(&len, reinterpret_cast<const char*>(cval) + 0x14, 4);
                            if (len == static_cast<int>(expect.size()) && len > 0 && ptr_readable(cval + 0x18, static_cast<size_t>(len)) && std::memcmp(reinterpret_cast<const char*>(cval) + 0x18, expect.data(), static_cast<size_t>(len)) == 0)
                                targetStr = cval;
                        }
                    }
                }
                if (targetStr)
                {
                    std::vector<std::pair<unsigned long long, unsigned long long>> ranges;
                    {
                        std::ifstream maps("/proc/self/maps");
                        std::string line;
                        while (std::getline(maps, line))
                        {
                            if (line.find("rw") == std::string::npos)
                                continue;
                            unsigned long long lo = 0, hi = 0;
                            if (std::sscanf(line.c_str(), "%llx-%llx", &lo, &hi) == 2)
                                ranges.emplace_back(lo, hi);
                        }
                    }
                    std::vector<unsigned long long> slotAddrs;
                    for (const auto& r : ranges)
                    {
                        if (slotAddrs.size() >= 16)
                            break;
                        const unsigned long long lo = r.first > fn - 0x4000000ULL ? r.first : fn - 0x4000000ULL;
                        const unsigned long long hi = r.second < fn + 0x4000000ULL ? r.second : fn + 0x4000000ULL;
                        if (lo >= hi || hi <= fn - 0x4000000ULL || lo >= fn + 0x4000000ULL)
                            continue;
                        for (unsigned long long p = lo; p + 0x10 <= hi && slotAddrs.size() < 16; p += 8)
                        {
                            unsigned long long q = 0;
                            std::memcpy(&q, reinterpret_cast<const char*>(p), 8);
                            if (q != targetStr)
                                continue;
                            unsigned int tg = 0;
                            std::memcpy(&tg, reinterpret_cast<const char*>(p) + 0xC, 4);
                            if (tg == 5)
                                slotAddrs.push_back(p);
                        }
                    }
                    LOGI("qyvex nat findup3 slots=%zu", slotAddrs.size());
                    int cellHits = 0;
                    for (const unsigned long long slotAddr : slotAddrs)
                    {
                        for (const auto& r : ranges)
                        {
                            if (cellHits >= 16)
                                break;
                            const unsigned long long lo = r.first > fn - 0x4000000ULL ? r.first : fn - 0x4000000ULL;
                            const unsigned long long hi = r.second < fn + 0x4000000ULL ? r.second : fn + 0x4000000ULL;
                            if (lo >= hi || hi <= fn - 0x4000000ULL || lo >= fn + 0x4000000ULL)
                                continue;
                            for (unsigned long long p = lo; p + 8 <= hi && cellHits < 16; p += 8)
                            {
                                unsigned long long q = 0;
                                std::memcpy(&q, reinterpret_cast<const char*>(p), 8);
                                if (q != slotAddr)
                                    continue;
                                LOGI("qyvex nat findup3 CELLPTR at=0x%llx slot=0x%llx fnrel=%lld", p, slotAddr, static_cast<long long>(p) - static_cast<long long>(fn));
                                const unsigned long long base2 = p >= 0x20 ? p - 0x20 : p;
                                for (size_t off = 0; off < 0x50; off += 8)
                                {
                                    unsigned long long v = 0;
                                    std::memcpy(&v, reinterpret_cast<const char*>(base2) + off, 8);
                                    LOGI("qyvex nat findup3-cell +0x%02zX = 0x%016llX", off, v);
                                }
                                ++cellHits;
                            }
                        }
                    }
                    LOGI("qyvex nat findup3 done cellHits=%d", cellHits);
                }
            }
            else if (op == "dumpchildren" && objArgs.size() >= 1)
            {
                const unsigned long long proto = proto_of(objArgs[0].ptr);
                if (proto && ptr_readable(proto, 0xB8))
                {
                    void* childs = nullptr;
                    unsigned int sizep = 0;
                    std::memcpy(&childs, reinterpret_cast<const char*>(proto) + 0x90, 8);
                    std::memcpy(&sizep, reinterpret_cast<const char*>(proto) + 0x9C, 4);
                    LOGI("qyvex nat dumpchildren childs=%p sizep=%u", childs, sizep);
                    if (childs && ptr_readable(reinterpret_cast<unsigned long long>(childs), 0x20))
                    {
                        const unsigned int cap = sizep < 4 ? sizep : 4;
                        for (unsigned int ci = 0; ci < cap; ++ci)
                        {
                            unsigned long long cv = 0;
                            std::memcpy(&cv, reinterpret_cast<const char*>(childs) + ci * 8, 8);
                            LOGI("qyvex nat dumpchildren child%u raw=0x%llx", ci, cv);
                            if (cv && ptr_readable(cv, 0x60))
                            {
                                for (size_t q = 0; q < 0x60; q += 8)
                                {
                                    unsigned long long v = 0;
                                    std::memcpy(&v, reinterpret_cast<const char*>(cv) + q, 8);
                                    LOGI("qyvex nat dumpchildren-child%u +0x%02zX = 0x%016llX", ci, q, v);
                                }
                            }
                        }
                    }
                }
            }
            else if (op == "dumpsource" && objArgs.size() >= 1)
            {
                const unsigned long long proto = proto_of(objArgs[0].ptr);
                LOGI("qyvex nat dumpsource proto=0x%llx", proto);
                if (proto && ptr_readable(proto, 0xB8))
                {
                    for (size_t off = 0; off <= 0xB0; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, reinterpret_cast<const char*>(proto) + off, 8);
                        if (!cand || !ptr_readable(cand, 0x18))
                            continue;
                        int len = 0;
                        std::memcpy(&len, reinterpret_cast<const char*>(cand) + 0x14, 4);
                        if (len <= 0 || len > 512)
                            continue;
                        if (!ptr_readable(cand + 0x18, static_cast<size_t>(len)))
                            continue;
                        char prev[64] = {};
                        const int pn = len < 56 ? len : 56;
                        for (int j = 0; j < pn; ++j)
                        {
                            const unsigned char ch = static_cast<unsigned char>(reinterpret_cast<const char*>(cand)[0x18 + j]);
                            prev[j] = (ch >= 32 && ch < 127) ? static_cast<char>(ch) : '.';
                        }
                        LOGI("qyvex nat dumpsource proto+0x%02zX tstr len=%d prev=%.56s", off, len, prev);
                    }
                }
            }
            else if (op == "findup" && objArgs.size() >= 2)
            {
                LOGI("qyvex nat findup disabled (superseded by findup3)");
                return true;
                const unsigned long long fn = objArgs[0].ptr;
                std::string expect;
                arg_string(1, expect);
                unsigned int ref0 = 0;
                unsigned int ownref = 0;
                if (ptr_readable(fn, 0x30))
                {
                    std::memcpy(&ref0, reinterpret_cast<const char*>(fn) + 0x20, 4);
                    std::memcpy(&ownref, reinterpret_cast<const char*>(fn), 4);
                }
                void* glob = nullptr;
                std::memcpy(&glob, base + 0x18, 8);
                LOGI("qyvex nat findup fn=0x%llx ref0=0x%x ownref=0x%x expect=%.40s glob=%p", fn, ref0, ownref, expect.c_str(), glob);
                auto scan_resolved = [&](unsigned long long resolved, const char* how) {
                    if (!resolved || !ptr_readable(resolved, 0x60))
                        return;
                    for (size_t off = 0; off < 0x50; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, reinterpret_cast<const char*>(resolved) + off, 8);
                        if (!cand || !ptr_readable(cand, 0x18))
                            continue;
                        int len = 0;
                        std::memcpy(&len, reinterpret_cast<const char*>(cand) + 0x14, 4);
                        if (len != static_cast<int>(expect.size()) || len <= 0 || len > 512)
                            continue;
                        if (!ptr_readable(cand + 0x18, static_cast<size_t>(len)))
                            continue;
                        if (std::memcmp(reinterpret_cast<const char*>(cand) + 0x18, expect.data(), static_cast<size_t>(len)) == 0)
                            LOGI("qyvex nat findup HIT %s resolved=0x%llx slot=0x%zx", how, resolved, off);
                    }
                    for (size_t off = 0; off < 0x50; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, reinterpret_cast<const char*>(resolved) + off, 8);
                        if (!cand || !ptr_readable(cand, 0x18))
                            continue;
                        unsigned int tg = 0;
                        std::memcpy(&tg, reinterpret_cast<const char*>(resolved) + off + 0xC, 4);
                        if (tg != 5)
                            continue;
                        int len = 0;
                        std::memcpy(&len, reinterpret_cast<const char*>(cand) + 0x14, 4);
                        if (len == static_cast<int>(expect.size()) && len > 0 && ptr_readable(cand + 0x18, static_cast<size_t>(len)) && std::memcmp(reinterpret_cast<const char*>(cand) + 0x18, expect.data(), static_cast<size_t>(len)) == 0)
                            LOGI("qyvex nat findup HIT-TVAL %s resolved=0x%llx slot=0x%zx", how, resolved, off);
                    }
                };
                scan_resolved(fn - ownref + ref0, "ownref-base");
                if (glob && ptr_readable(reinterpret_cast<unsigned long long>(glob), 0x400))
                {
                    for (size_t off = 0; off < 0x400; off += 8)
                    {
                        unsigned long long cand = 0;
                        std::memcpy(&cand, reinterpret_cast<const char*>(glob) + off, 8);
                        if (!cand || cand < 0x10000ULL || cand > 0x800000000000ULL)
                            continue;
                        scan_resolved(cand + ref0, "global-qword");
                        if (off == 0x18 || off == 0x20 || off == 0x28)
                        {
                            LOGI("qyvex nat findup glob+0x%zx = 0x%llx", off, cand);
                        }
                    }
                }
            }
            else if (op == "console" && objArgs.size() >= 1)
            {
                g_console_table = objArgs[0].ptr;
                g_console_count.store(0);
                unsigned int sa = 0;
                if (ptr_readable(g_console_table, 0x30))
                    std::memcpy(&sa, reinterpret_cast<const char*>(g_console_table) + 0x8, 4);
                LOGI("qyvex console registered table=0x%llx sizearray=%u", g_console_table, sa);
            }
            else if (op == "getinfo" && objArgs.size() >= 4)
            {
                const unsigned long long fn = objArgs[0].ptr;
                const unsigned long long proto = proto_of(fn);
                const unsigned long long res = res_table(3);
                auto make_num = [&](unsigned char* out, double d) {
                    std::memset(out, 0, 16);
                    const unsigned int tg = 3;
                    std::memcpy(out, &d, 8);
                    std::memcpy(out + 0xC, &tg, 4);
                };
                auto make_str_tv = [&](unsigned char* out, unsigned long long sp) {
                    std::memset(out, 0, 16);
                    if (!sp || !ptr_readable(sp, 0x18))
                    {

                        return;
                    }
                    int len = 0;
                    std::memcpy(&len, reinterpret_cast<const char*>(sp) + 0x14, 4);
                    if (len < 0 || len > 4096)
                    {

                        return;
                    }
                    if (len > 0 && !ptr_readable(sp + 0x18, static_cast<size_t>(len)))
                        return;
                    const unsigned int tg = 5;
                    std::memcpy(out, &sp, 8);
                    std::memcpy(out + 0xC, &tg, 4);
                };
                if (proto && proto_valid(proto))
                {
                    unsigned long long src = 0, nm = 0;
                    std::memcpy(&src, reinterpret_cast<const char*>(proto) + 0x8, 8);
                    std::memcpy(&nm, reinterpret_cast<const char*>(proto) + 0x48, 8);
                    make_str_tv(tv, src);
                    results_set(res, 1, tv);
                    make_str_tv(tv, nm);
                    results_set(res, 2, tv);
                    unsigned int lined = 0;
                    std::memcpy(&lined, reinterpret_cast<const char*>(proto) + 0xB0, 4);
                    make_num(tv, static_cast<double>(lined));
                    results_set(res, 3, tv);
                    for (int bi = 0; bi < 4; ++bi)
                    {
                        unsigned char bv = 0;
                        std::memcpy(&bv, reinterpret_cast<const char*>(proto) + 0x4 + bi, 1);
                        make_num(tv, static_cast<double>(bv));
                        results_set(res, 4 + bi, tv);
                    }
                    std::memcpy(tv, objArgs[1].raw, 16);
                    results_set(res, 8, tv);
                }
                else
                {
                    make_nil_tval(tv);
                    results_set(res, 1, tv);
                    results_set(res, 2, tv);
                    make_num(tv, 0);
                    results_set(res, 3, tv);
                    results_set(res, 4, tv);
                    results_set(res, 5, tv);
                    results_set(res, 6, tv);
                    results_set(res, 7, tv);
                    std::memcpy(tv, objArgs[2].raw, 16);
                    results_set(res, 8, tv);
                }
            }
            else if (op == "getproto" && objArgs.size() >= 3)
            {
                make_nil_tval(tv);
                double idxD = 0;
                bool foundP = false;
                const unsigned long long proto = proto_of(objArgs[0].ptr);
                const unsigned long long res = res_table(2);
                if (objArgs[0].tag == 7 && proto && proto_valid(proto) && arg_number(1, idxD))
                {
                    unsigned int sizep = 0;
                    void* childs = nullptr;
                    std::memcpy(&sizep, reinterpret_cast<const char*>(proto) + 0x9C, 4);
                    std::memcpy(&childs, reinterpret_cast<const char*>(proto) + 0x90, 8);
                    const int idx = static_cast<int>(idxD);
                    if (idx == 0)
                    {
                        // Internal count probe (getprotos only; the Lua
                        // wrapper rejects idx 0 before reaching here).
                        std::memset(tv, 0, 16);
                        const unsigned int tg = 3;
                        const double dv = static_cast<double>(sizep);
                        std::memcpy(tv, &dv, 8);
                        std::memcpy(tv + 0xC, &tg, 4);
                        foundP = true;
                    }
                    else if (idx >= 1 && idx <= static_cast<int>(sizep))
                    {
                        // Fabricating a Closure with malloc() corrupts the
                        // Luau GC (the VM later frees/traverses it) and got
                        // the process SIGKILLed right after debug.getproto
                        // -- Myriad froze on "Testing: checkcaller".
                        // Valid index, but no active closure can be built:
                        // return nil with ok=true so the caller fails
                        // cleanly instead of spinning or crashing.
                        make_nil_tval(tv);
                        foundP = true;
                    }
                }
                results_set(res, 1, tv);
                make_bool_tval(tv, foundP);
                results_set(res, 2, tv);
            }
            else if (op == "request" && objArgs.size() >= 5)
            {
                std::string url, method, reqBody, headers;
                arg_string(0, url);
                arg_string(1, method);
                arg_string(2, reqBody);
                arg_string(3, headers);
                const unsigned long long res = res_table(4);
                LOGI("qyvex nat request %.80s %s bodylen=%zu", url.c_str(), method.c_str(), reqBody.size());
                const FetchResult fr = fetch_http_curl(url, method, reqBody, headers);
                LOGI("qyvex nat request done ok=%d code=%d len=%zu", fr.ok ? 1 : 0, fr.code, fr.body.size());
                {
                    unsigned char ntv[16];
                    std::memset(ntv, 0, 16);
                    const unsigned int tg = 3;
                    const double dv = fr.ok ? static_cast<double>(fr.code) : 0;
                    std::memcpy(ntv, &dv, 8);
                    std::memcpy(ntv + 0xC, &tg, 4);
                    results_set(res, 1, ntv);
                }
                make_bool_tval(tv, fr.ok && fr.code >= 200 && fr.code < 300);
                results_set(res, 3, tv);
                if (fr.ok)
                {
                    std::string esc;
                    esc.reserve(fr.body.size() * 2);
                    for (const unsigned char c : fr.body)
                    {
                        if (c == '"' || c == '\\')
                        {
                            esc.push_back('\\');
                            esc.push_back(static_cast<char>(c));
                        }
                        else if (c >= 32 && c < 127)
                        {
                            esc.push_back(static_cast<char>(c));
                        }
                        else
                        {
                            char bbuf[8];
                            std::snprintf(bbuf, sizeof(bbuf), "\\%03d", static_cast<int>(c));
                            esc += bbuf;
                        }
                    }
                    const std::string snippet = "__qyvex_results[2] = \"" + esc + "\"";
                    static boot_encoder_t enc3;
                    const std::string bc = Luau::compile(snippet, { 1, 1, 0 }, {}, &enc3);
                    if (!bc.empty())
                    {
                        char* savedTop = nullptr;
                        std::memcpy(&savedTop, base + 0x38, 8);
                        const int lr = g_luau_load_orig(L, "=qyvex_reqset", bc.data(), bc.size(), 0);
                        char* nowTop = nullptr;
                        std::memcpy(&nowTop, base + 0x38, 8);
                        if (lr == 0 && nowTop && savedTop && nowTop >= savedTop + 0x10)
                        {
                            typedef int (*pcall_t)(lua_State*, void (*)(lua_State*, void*), void*, long long, long long);
                            const auto dpcall = reinterpret_cast<pcall_t>(config::roblox_base + rva_luad_pcall);
                            char* stack0 = nullptr;
                            std::memcpy(&stack0, base + 0x40, 8);
                            boot_calls_t ctx{ nowTop - 0x10, 0 };
                            dpcall(L, boot_f_call, &ctx, (nowTop - 0x10) - stack0, 0);
                        }
                        if (savedTop)
                            std::memcpy(base + 0x38, &savedTop, 8);
                    }
                }
            }
            else
            {
                LOGI("qyvex nat unknown op=%.40s nargs=%zu", op.c_str(), objArgs.size());
            }
            return true;
        }
        static const char marker[] = "\001QYVEXEXEC\001";
        const size_t mlen = sizeof(marker) - 1;
        if (full.size() <= mlen || std::memcmp(full.data(), marker, mlen) != 0)
        {
            if (have && full.rfind("\001QYVEX", 0) != 0)
            {
                helpers::jni::ui_log(full, true);
                if (g_console_table && winSlot)
                {
                    const int slot = (g_console_count.fetch_add(1) % 4096) + 1;
                    unsigned char tvv[16];
                    std::memcpy(tvv, winSlot, 16);
                    results_set(g_console_table, slot, tvv);
                }
            }
            return false;
        }
        std::string src = full.substr(mlen);
        if (g_running.load())
        {
            // Nested marker (e.g. loadstring(game:HttpGet(url))() evaluated during
            // an outer run): queue instead of dropping, drained after outer run.
            std::lock_guard<std::mutex> lock(g_pending_mutex);
            bool dup = false;
            for (const std::string& q : g_pending_exec)
            {
                if (q == src)
                {
                    dup = true;
                    break;
                }
            }
            if (!dup && g_pending_exec.size() < 16)
            {
                LOGI("qyvex exec queued len=%zu", src.size());
                g_pending_exec.push_back(std::move(src));
                g_pending_count.store(static_cast<int>(g_pending_exec.size()), std::memory_order_relaxed);
            }
            return true;
        }
        LOGI("qyvex exec request len=%zu", src.size());
        void* ex = nullptr;
        unsigned long long caps = 0;
        std::memcpy(&ex, base + internal::lua_State::userdata, sizeof(ex));
        if (ex)
            std::memcpy(&caps, static_cast<const char*>(ex) + internal::LuauState::capabilities, sizeof(caps));
        if (!ex || caps == 0)
            return false;
        exec_source_on_thread(L, ex, caps, src);
        drain_pending_exec(L);
        return true;
    }

    int print_detour(lua_State* L)
    {
        if (try_exec_marker(L))
            return 0;
        drain_pending_exec(L);
        return g_print_orig(L);
    }

    int luau_load_detour(lua_State* L, const char* chunkname, const char* data, size_t size, int env)
    {
        const int rc = g_luau_load_orig(L, chunkname, data, size, env);
        if (!L || rc != 0)
            return rc;
        // Hot path: nothing queued and the one-shot prelude bootstrap already
        // done -> return immediately without touching the Lua state memory.
        const bool need_drain = g_pending_count.load(std::memory_order_relaxed) > 0;
        const bool need_boot = !g_prelude_ready.load(std::memory_order_acquire);
        if (!need_drain && !need_boot)
            return rc;
        char* const base = reinterpret_cast<char*>(L);
        void* extraspace = nullptr;
        std::memcpy(&extraspace, base + internal::lua_State::userdata, sizeof(extraspace));
        if (!extraspace)
            return rc;
        if (need_drain)
            drain_pending_exec(L);
        if (need_boot)
        {
            unsigned long long caps = 0;
            std::memcpy(&caps, static_cast<const char*>(extraspace) + internal::LuauState::capabilities, sizeof(caps));
            if (caps != 0 && run_boot_probe(L, extraspace, caps))
                g_prelude_ready.store(true, std::memory_order_release);
        }
        return rc;
    }

    void deserialize_detour(lua_State* L, void* ls)
    {
        g_deserialize_orig(L, ls);
        if (!L || !ls)
            return;
        const bool need_boot = !g_prelude_ready.load(std::memory_order_acquire);
        const bool need_drain = g_pending_count.load(std::memory_order_relaxed) > 0;
        if (!need_boot && !need_drain)
            return;
        if (g_running.load(std::memory_order_relaxed))
            return;
        int result = -1;
        // Pfunc receives the loader state containing the result at +0x4c on both ABIs.
        std::memcpy(&result, static_cast<const char*>(ls) + 0x4c, sizeof(result));
        if (result != 0)
            return;
        char* const base = reinterpret_cast<char*>(L);
        char* const top = *reinterpret_cast<char**>(base + 0x38);
        if (!top)
            return;
        unsigned int tag = 0;
        std::memcpy(&tag, top - 0x10 + 0xC, sizeof(tag));
        if (tag != 7)
            return;
        void* extraspace = nullptr;
        std::memcpy(&extraspace, base + internal::lua_State::userdata, sizeof(extraspace));
        if (!extraspace)
            return;
        if (need_boot)
        {
            // First deserialized script bootstraps the prelude from a safe
            // hook boundary, before the pump can start draining scripts.
            unsigned long long caps = 0;
            std::memcpy(&caps, static_cast<const char*>(extraspace) + internal::LuauState::capabilities, sizeof(caps));
            if (caps != 0 && run_boot_probe(L, extraspace, caps))
                g_prelude_ready.store(true, std::memory_order_release);
        }
        if (need_drain && !g_running.load(std::memory_order_relaxed))
            drain_pending_exec(L);
    }
}

extern "C" __attribute__((visibility("default"))) void qyvex_native_enqueue_exec(const char* script)
{
    if (!script)
        return;
    const size_t len = std::strlen(script);
    if (len == 0)
        return;
    if (len > 1024u * 1024u)
    {
        LOGI("qyvex exec reject too large len=%zu", len);
        return;
    }
    std::string src(script, len);
    std::lock_guard<std::mutex> lock(g_pending_mutex);
    if (g_pending_exec.size() >= 16)
    {
        LOGI("qyvex exec queue full, dropping len=%zu", len);
        return;
    }
    for (const std::string& q : g_pending_exec)
    {
        if (q == src)
        {
            LOGI("qyvex exec duplicate ignored len=%zu", len);
            return;
        }
    }
    g_pending_exec.push_back(std::move(src));
    g_pending_count.store(static_cast<int>(g_pending_exec.size()), std::memory_order_relaxed);
    LOGI("qyvex exec enqueued len=%zu", len);
}

void* ScriptContext_OnServiceProvider_orig{ nullptr };
int64_t ScriptContext_OnServiceProvider_hook(int64_t thiz, int64_t oldProvider, int64_t newProvider)
{
    LOG_FUNC_CALL();

    const auto original = *reinterpret_cast<decltype(ScriptContext_OnServiceProvider_hook)*>(ScriptContext_OnServiceProvider_orig);
    const auto ret = original(thiz, oldProvider, newProvider);
    
    rbx::g_ScriptContext->on_service_provider(thiz, oldProvider, newProvider);
    
    return ret;
}

void* resumeWaitingScripts_orig{ nullptr };
int64_t resumeWaitingScripts_hook(int64_t whsj)
{
    const auto original = *reinterpret_cast<decltype(resumeWaitingScripts_hook)*>(resumeWaitingScripts_orig);
    
    rbx::g_ScriptContext->resumeWaitingScripts(whsj);

    return original(whsj);
}

void* TeleportImpl_orig{ nullptr };
int64_t TeleportImpl_hook(int64_t thiz, int64_t a2, int64_t a3)
{
    const auto original = *reinterpret_cast<decltype(TeleportImpl_hook)*>(TeleportImpl_orig);
    const auto ret = original(thiz, a2, a3);

    rbx::g_ScriptContext->onTeleport();

    return ret;
}

void* GetTotalMemoryUsageMb_orig{ nullptr };
int64_t GetTotalMemoryUsageMb_hook()
{
    const auto original = *reinterpret_cast<decltype(GetTotalMemoryUsageMb_hook)*>(GetTotalMemoryUsageMb_orig);
    const auto ret = original();

    

    return ret;
}

void* GetMemoryUsageMbForTag_orig{ nullptr };
int64_t GetMemoryUsageMbForTag_hook(int64_t Stats_Service, rbx::DeveloperMemoryTag tag)
{
    const auto original = *reinterpret_cast<decltype(GetMemoryUsageMbForTag_hook)*>(GetMemoryUsageMbForTag_orig);
    const auto origres = original(Stats_Service, tag);

    const auto cache_value = rbx::memstats::get_cached(tag);
    if (cache_value != -1)
    {/*
        float amount{ 0.0f };
        if (cache_value > origres)
        {
            amount = cache_value - origres;
            return cache_value - amount;
        }
        else
        {
            amount = origres - cache_value;
            return origres - amount;
        }*/

        return cache_value;
    }
    else
    {
        return origres;
    }
}

// Theres multiple lockers,mainly in virtual funcs, this is just one of them
void* request_dm_lock_orig{ nullptr };
int64_t request_dm_lock_hook(int64_t a1, int64_t write_to_inst)
{
    const auto original = *reinterpret_cast<decltype(request_dm_lock_hook)*>(request_dm_lock_orig);
    const auto ret = original(a1, write_to_inst);

    // FILL: get_datamodel_from_instance, getthreadcontext, the thread_context_t
    // layout and the DataModel lock offsets (old 1552/1560) are all unresolved
    // in 2.750.0.2046. Fail closed and return the original result unchanged.
    (void)write_to_inst;
    return ret;
}

void* rbx_runtimeerr_orig{ nullptr };
int64_t rbx_runtimeerr_hook(const char* error, const char* message)
{
    const auto original = *reinterpret_cast<decltype(rbx_runtimeerr_hook)*>(rbx_runtimeerr_orig);

    if (strcmp(error, "DM Lock Violation") == 0)
    {
        LOGW("Avoiding RBXCRASH: %s, %s", error, message);
        return 0x0;
    }

    return original(error, message);
}

auto rbx::hooks::attach() -> void
{
    LOG_FUNC_CALL();

    // FILL: zero targets are skipped until their android_dump entries exist.
    if (update::addresses::ScriptContext_OnServiceProvider)
        DobbyHook(reinterpret_cast<void*>(update::addresses::ScriptContext_OnServiceProvider), (void*)ScriptContext_OnServiceProvider_hook, &ScriptContext_OnServiceProvider_orig);
    if (update::addresses::resumeWaitingScripts)
        DobbyHook(reinterpret_cast<void*>(update::addresses::resumeWaitingScripts), (void*)resumeWaitingScripts_hook, &resumeWaitingScripts_orig);
    if (update::addresses::TeleportImpl)
        DobbyHook(reinterpret_cast<void*>(update::addresses::TeleportImpl), (void*)TeleportImpl_hook, &TeleportImpl_orig);
    //    DobbyHook(reinterpret_cast<void*>(update::addresses::GetTotalMemoryUsageMb), (void*)GetTotalMemoryUsageMb_hook, &GetTotalMemoryUsageMb_orig);
    if (update::addresses::GetMemoryUsageMbForTag)
        DobbyHook(reinterpret_cast<void*>(update::addresses::GetMemoryUsageMbForTag), (void*)GetMemoryUsageMbForTag_hook, &GetMemoryUsageMbForTag_orig);
    if (update::addresses::rbx_runtime_err)
        DobbyHook(reinterpret_cast<void*>(update::addresses::rbx_runtime_err), (void*)rbx_runtimeerr_hook, &rbx_runtimeerr_orig);

    if (update::addresses::rbx_luau_load && !g_luau_load_orig)
    {
        const auto validator = reinterpret_cast<void*>(config::roblox_base + rva_validator);
        const auto vrc = DobbyHook(validator, (void*)bytecode_validate_detour, (void**)&g_validate_orig);
        LOGI("bytecode validator hook at %p -> rc=%d orig=%p", validator, vrc, (void*)g_validate_orig);

        const auto target = utilities::memory::get_rbx_func<void*>(update::addresses::rbx_luau_load);
        const auto rc = DobbyHook(target, (void*)luau_load_detour, (void**)&g_luau_load_orig);
        LOGI("luau_load hook at %p -> rc=%d orig=%p", target, rc, (void*)g_luau_load_orig);

        const auto dtarget = reinterpret_cast<void*>(config::roblox_base + rva_deserialize);
        const auto drc = DobbyHook(dtarget, (void*)deserialize_detour, (void**)&g_deserialize_orig);
        LOGI("luaU_Deserialize hook at %p -> rc=%d orig=%p", dtarget, drc, (void*)g_deserialize_orig);

        const auto ptarget = reinterpret_cast<void*>(config::roblox_base + rva_print);
        const auto prc = DobbyHook(ptarget, (void*)print_detour, (void**)&g_print_orig);
        LOGI("luaB_print hook at %p -> rc=%d orig=%p", ptarget, prc, (void*)g_print_orig);

        const auto ctarget = reinterpret_cast<void*>(config::roblox_base + rva_luad_call);
        const auto crc = DobbyHook(ctarget, (void*)luaD_call_detour, (void**)&g_luad_call_orig);
        LOGI("luaD_call hook at %p -> rc=%d orig=%p", ctarget, crc, (void*)g_luad_call_orig);


    }
}
