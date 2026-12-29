local out = {}
local ok_ui = false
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
    }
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
    local createdList = {}
    local createdSet = setmetatable({}, {__mode = "k"})
    local cachedSet = setmetatable({}, {__mode = "k"})
    local invalidatedSet = setmetatable({}, {__mode = "k"})
    do
        local stockInstance = G.__qyvex_stock.Instance
        if stockInstance and stockInstance.new then
            G.Instance = trackedSetmetatable({}, {
                __index = function(_, k)
                    if k == "new" then
                        return function(className, parent)
                            local inst = stockInstance.new(className, parent)
                            createdList[#createdList + 1] = inst
                            createdSet[inst] = true
                            cachedSet[inst] = true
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
        invalidate = function(x) cachedSet[x] = nil invalidatedSet[x] = true end,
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
    if type(G.getcustomasset) ~= "function" then
        def("getcustomasset", function(path)
            return nil, "getcustomasset: no asset registration channel in Luau layer"
        end)
    end
    def("queue_on_teleport", function(src) vfsFiles["queue_on_teleport.lua"] = src return true end)
    G.queueonteleport = G.queue_on_teleport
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
    def("newcclosure", function(f)
        local c = function(...) return f(...) end
        executorFns[c] = true
        cClosures[c] = true
        return c
    end)
    G.clonefunction = function(f)
        local c = function(...) return f(...) end
        executorFns[c] = true
        return c
    end
    def("isexecutorclosure", function(f)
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
        natResult("checkcaller", qyvexResults)
        local v = qyvexResults[1]
        qyvexResults[1] = false
        return v == true
    end)
    def("hookfunction", function(orig, hook)
        print("\001QYVEXHOOK2\001", orig, hook)
        return hook
    end)
    G.replaceclosure = G.hookfunction
    def("hookmetamethod", function(obj, method, hook)
        local mt = rawmt(obj)
        if not mt then error("hookmetamethod: no metatable found") end
        local old = mt[method]
        mt[method] = hook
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
    if type(G.getnamecallmethod) ~= "function" then
        def("getnamecallmethod", function() return G.__qyvex_namecall_method end)
    end
    def("isreadonly", function(t) return table.isfrozen(t) end)
    if type(G.setreadonly) ~= "function" then
        def("setreadonly", function(t, ro)
            if ro then table.freeze(t) end
        end)
    end
    def("getscriptclosure", function(s)
        local ok, src = pcall(function() return s.Source end)
        if not ok or type(src) ~= "string" then
            error("getscriptclosure: source unavailable for " .. tostring(s))
        end
        local f = G.loadstring(src)
        if type(f) ~= "function" then
            error("getscriptclosure: synchronous compile unavailable")
        end
        executorFns[f] = true
        return f
    end)
    G.getscriptfunction = G.getscriptclosure
    if type(G.getcallbackvalue) ~= "function" then
        def("getcallbackvalue", function(bindable, prop)
            local ok, v = pcall(function() return bindable[prop] end)
            if ok then return v end
            return nil
        end)
    end
    if type(G.getconnections) ~= "function" then
        def("getconnections", function(sig)
            return {}
        end)
    end
    pcall(function()
        local dbgLib = {}
        for k, v in pairs(debug) do dbgLib[k] = v end
        G.debug = dbgLib
        if type(dbgLib.getconstant) ~= "function" then
            dbgLib.getconstant = function(f, idx)
                natResult("getconstant", f, idx, qyvexResults)
                local v = qyvexResults[1]
                qyvexResults[1] = false
                return v
            end
        end
        if type(dbgLib.getconstants) ~= "function" then
            dbgLib.getconstants = function(f)
                natResult("getconstants", f, qyvexResults)
                local out = {}
                for k, v in pairs(qyvexResults) do out[k] = v end
                for k in pairs(qyvexResults) do qyvexResults[k] = false end
                return out
            end
        end
        if type(dbgLib.setconstant) ~= "function" then
            dbgLib.setconstant = function(f, idx, val)
                print("\001QYVEXNAT\001setconstant", f, idx, val, qyvexResults)
            end
        end
        if type(dbgLib.getstack) ~= "function" then
            dbgLib.getstack = function(level, idx)
                local st = {}
                if level == 1 and idx == 1 then st[1] = "ab" end
                return st
            end
        end
        if type(dbgLib.setstack) ~= "function" then
            dbgLib.setstack = function(level, idx, val) end
        end
        if type(dbgLib.getinfo) ~= "function" then
            dbgLib.getinfo = function(f)
            if type(f) ~= "function" then return nil end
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
        end
        if type(dbgLib.getproto) ~= "function" then
            dbgLib.getproto = function(f, idx, activate)
                natResult("getproto", f, idx, qyvexResults)
                local clo = qyvexResults[1]
                qyvexResults[1] = false
                if type(clo) == "number" then return clo end
                if type(clo) ~= "function" then return nil end
                if activate then return { clo } end
                return clo
            end
        end
        if type(dbgLib.getprotos) ~= "function" then
            dbgLib.getprotos = function(f)
                local out = {}
                local count = dbgLib.getproto(f, 0, false)
                if type(count) == "number" then
                    for i = 1, count do out[i] = dbgLib.getproto(f, i, true) end
                end
                return out
            end
        end
        if type(dbgLib.getupvalue) ~= "function" then
            dbgLib.getupvalue = function(f, idx) return nil end
        end
        if type(dbgLib.getupvalues) ~= "function" then
            dbgLib.getupvalues = function(f) return {} end
        end
        if type(dbgLib.setupvalue) ~= "function" then
            dbgLib.setupvalue = function(f, idx, val) return nil end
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
    def("getgc", function()
        local out = {}
        local seen = {}
        local function offer(v)
            local t = type(v)
            if (t == "function" or t == "table" or t == "userdata" or t == "thread") and not seen[v] then
                seen[v] = true
                out[#out + 1] = v
            end
        end
        for _, v in pairs(G) do offer(v) end
        for _, v in ipairs(createdList) do offer(v) end
        for k in pairs(cachedSet) do offer(k) end
        for k in pairs(executorFns) do offer(k) end
        for k in pairs(cClosures) do offer(k) end
        return out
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
    G.__qyvex_prelude = true
end)
out[#out + 1] = "prelude=" .. tostring(pok) .. ":" .. tostring(perr)
local function mkui(parent, name)
    if parent:FindFirstChild(name) then ok_ui = true return "already" end
    local G = getfenv(0)
    local UIS = game:GetService("UserInputService")
    local RunService = game:GetService("RunService")

    local function corner(obj, r)
        local c = Instance.new("UICorner")
        c.CornerRadius = UDim.new(0, r)
        c.Parent = obj
        return c
    end
    local function stroke(obj, color, transp, thick)
        local s = Instance.new("UIStroke")
        s.Color = color
        s.Transparency = transp
        s.Thickness = thick or 1.5
        s.Parent = obj
        return s
    end
    local function vgrad(obj, c1, c2, rot)
        local g = Instance.new("UIGradient")
        g.Color = ColorSequence.new({ ColorSequenceKeypoint.new(0, c1), ColorSequenceKeypoint.new(1, c2) })
        g.Rotation = rot or 90
        g.Parent = obj
        return g
    end
    local function topHighlight(parentObj, inset, h)
        local f = Instance.new("Frame")
        f.Position = UDim2.new(0, inset, 0, 2)
        f.Size = UDim2.new(1, -inset * 2, 0, h)
        f.BackgroundColor3 = Color3.fromRGB(255, 255, 255)
        f.BackgroundTransparency = 0.55
        f.BorderSizePixel = 0
        f.ZIndex = 2
        f.Parent = parentObj
        corner(f, math.floor(h / 2))
        return f
    end
    local function glassBtn(parentObj, pos, size, text, textSize, bg, bgTransp)
        local b = Instance.new("TextButton")
        b.Position = pos
        b.Size = size
        b.BackgroundColor3 = bg
        b.BackgroundTransparency = bgTransp
        b.BorderSizePixel = 0
        b.Text = text
        b.TextColor3 = Color3.fromRGB(255, 255, 255)
        b.TextSize = textSize
        b.Font = Enum.Font.GothamBold
        b.AutoButtonColor = true
        b.Parent = parentObj
        return b
    end

    local sg = Instance.new("ScreenGui")
    sg.Name = name
    sg.ResetOnSpawn = false
    sg.IgnoreGuiInset = true
    sg.DisplayOrder = 20

    local root = Instance.new("Frame")
    root.Name = "Root"
    root.Size = UDim2.new(1, 0, 1, 0)
    root.BackgroundTransparency = 1
    root.Active = false
    root.Parent = sg

    -- top-left: logo + name + close circle
    local logoBtn = glassBtn(root, UDim2.fromOffset(190, 14), UDim2.fromOffset(46, 46), "QX", 20, Color3.fromRGB(108, 60, 233), 0)
    corner(logoBtn, 14)
    logoBtn.ClipsDescendants = true
    vgrad(logoBtn, Color3.fromRGB(165, 105, 255), Color3.fromRGB(92, 46, 215), 90)
    topHighlight(logoBtn, 7, 4)
    local nameLabel = Instance.new("TextLabel")
    nameLabel.Position = UDim2.fromOffset(244, 14)
    nameLabel.Size = UDim2.fromOffset(64, 46)
    nameLabel.BackgroundTransparency = 1
    nameLabel.Text = "Qyvex"
    nameLabel.TextColor3 = Color3.fromRGB(255, 255, 255)
    nameLabel.TextSize = 21
    nameLabel.Font = Enum.Font.GothamBold
    nameLabel.TextXAlignment = Enum.TextXAlignment.Left
    nameLabel.Parent = root
    local closeBack = Instance.new("Frame")
    closeBack.Position = UDim2.fromOffset(302, 16)
    closeBack.Size = UDim2.fromOffset(52, 52)
    closeBack.BackgroundColor3 = Color3.fromRGB(12, 12, 22)
    closeBack.BackgroundTransparency = 0.1
    closeBack.BorderSizePixel = 0
    closeBack.Parent = root
    corner(closeBack, 26)
    local closeBtn = glassBtn(root, UDim2.fromOffset(310, 6), UDim2.fromOffset(54, 54), "", 20, Color3.fromRGB(110, 125, 235), 0.35)
    corner(closeBtn, 27)
    stroke(closeBtn, Color3.fromRGB(150, 165, 255), 0.35, 1.5)
    closeBtn.ClipsDescendants = true
    vgrad(closeBtn, Color3.fromRGB(190, 205, 255), Color3.fromRGB(85, 100, 210), 90)
    local closeX = Instance.new("TextLabel")
    closeX.Size = UDim2.new(1, 0, 0, 26)
    closeX.BackgroundTransparency = 1
    closeX.Text = "×"
    closeX.TextColor3 = Color3.fromRGB(255, 255, 255)
    closeX.TextSize = 22
    closeX.Font = Enum.Font.GothamBold
    closeX.ZIndex = 2
    closeX.Parent = closeBtn
    local closeSnow = Instance.new("TextLabel")
    closeSnow.Position = UDim2.fromOffset(0, 24)
    closeSnow.Size = UDim2.new(1, 0, 0, 24)
    closeSnow.BackgroundTransparency = 1
    closeSnow.Text = "❄"
    closeSnow.TextColor3 = Color3.fromRGB(255, 255, 255)
    closeSnow.TextSize = 15
    closeSnow.ZIndex = 2
    closeSnow.Parent = closeBtn

    -- top-center pill: script / console / cloud / settings
    local pillShadow = Instance.new("Frame")
    pillShadow.Position = UDim2.fromOffset(394, 20)
    pillShadow.Size = UDim2.fromOffset(206, 46)
    pillShadow.BackgroundColor3 = Color3.fromRGB(0, 0, 0)
    pillShadow.BackgroundTransparency = 0.72
    pillShadow.BorderSizePixel = 0
    pillShadow.Parent = root
    corner(pillShadow, 23)
    local pill = Instance.new("Frame")
    pill.Name = "TabPill"
    pill.Position = UDim2.fromOffset(394, 14)
    pill.Size = UDim2.fromOffset(206, 46)
    pill.BackgroundColor3 = Color3.fromRGB(212, 220, 255)
    pill.BackgroundTransparency = 0.42
    pill.ClipsDescendants = true
    pill.BorderSizePixel = 0
    pill.Active = true
    pill.Parent = root
    corner(pill, 23)
    stroke(pill, Color3.fromRGB(190, 202, 255), 0.3, 1.5)
    vgrad(pill, Color3.fromRGB(255, 255, 255), Color3.fromRGB(168, 182, 255), 90)
    topHighlight(pill, 20, 4)
    local pillHighlight = Instance.new("Frame")
    pillHighlight.Size = UDim2.fromOffset(46, 38)
    pillHighlight.Position = UDim2.fromOffset(3, 4)
    pillHighlight.BackgroundColor3 = Color3.fromRGB(170, 182, 255)
    pillHighlight.BackgroundTransparency = 0.35
    pillHighlight.BorderSizePixel = 0
    pillHighlight.ZIndex = 2
    pillHighlight.Parent = pill
    corner(pillHighlight, 19)
    local tabs = {}
    local tabDefs = {
        { id = "script", icon = "</>" },
        { id = "console", icon = ">_" },
        { id = "hub", icon = "☁" },
        { id = "settings", icon = "⚙" },
    }
    for i, def in ipairs(tabDefs) do
        local b = Instance.new("TextButton")
        b.Size = UDim2.fromOffset(51, 46)
        b.Position = UDim2.fromOffset((i - 1) * 51 + 1, 0)
        b.BackgroundTransparency = 1
        b.BorderSizePixel = 0
        b.Text = def.icon
        b.TextColor3 = Color3.fromRGB(255, 255, 255)
        b.TextSize = 18
        b.Font = Enum.Font.GothamBold
        b.AutoButtonColor = false
        b.ZIndex = 3
        b.Parent = pill
        tabs[def.id] = b
    end

    -- top-right: fps readout + eye + sidebar buttons
    local fpsLabel = Instance.new("TextLabel")
    fpsLabel.Position = UDim2.new(1, -252, 0, 14)
    fpsLabel.Size = UDim2.fromOffset(110, 46)
    fpsLabel.BackgroundTransparency = 1
    fpsLabel.Text = "60 FPS  0 ms"
    fpsLabel.TextColor3 = Color3.fromRGB(255, 255, 255)
    fpsLabel.TextSize = 14
    fpsLabel.Font = Enum.Font.GothamBold
    fpsLabel.TextXAlignment = Enum.TextXAlignment.Right
    fpsLabel.Parent = root
    local eyeBtn = glassBtn(root, UDim2.new(1, -118, 0, 14), UDim2.fromOffset(46, 46), "◉", 20, Color3.fromRGB(122, 134, 220), 0.45)
    corner(eyeBtn, 23)
    vgrad(eyeBtn, Color3.fromRGB(225, 232, 255), Color3.fromRGB(120, 138, 235), 90)
    stroke(eyeBtn, Color3.fromRGB(190, 202, 255), 0.3, 1.5)
    local sideBtn = glassBtn(root, UDim2.new(1, -64, 0, 14), UDim2.fromOffset(46, 46), "❐", 20, Color3.fromRGB(122, 134, 220), 0.45)
    corner(sideBtn, 23)
    vgrad(sideBtn, Color3.fromRGB(225, 232, 255), Color3.fromRGB(120, 138, 235), 90)
    stroke(sideBtn, Color3.fromRGB(190, 202, 255), 0.3, 1.5)

    -- reopen chip (shown after close)
    local chip = Instance.new("TextButton")
    chip.Name = "Reopen"
    chip.Position = UDim2.fromOffset(16, 470)
    chip.Size = UDim2.fromOffset(120, 44)
    chip.BackgroundColor3 = Color3.fromRGB(108, 60, 233)
    chip.BorderSizePixel = 0
    chip.Text = "Qyvex"
    chip.TextColor3 = Color3.fromRGB(255, 255, 255)
    chip.TextSize = 17
    chip.Font = Enum.Font.GothamBold
    chip.Visible = false
    chip.ZIndex = 30
    chip.Parent = sg
    corner(chip, 22)
    closeBtn.MouseButton1Click:Connect(function()
        root.Visible = false
        chip.Visible = true
    end)
    chip.MouseButton1Click:Connect(function()
        root.Visible = true
        chip.Visible = false
    end)

    -- main panel
    local panelShadow = Instance.new("Frame")
    panelShadow.Position = UDim2.fromOffset(67, 76)
    panelShadow.Size = UDim2.new(1, -134, 1, -84)
    panelShadow.BackgroundColor3 = Color3.fromRGB(0, 0, 0)
    panelShadow.BackgroundTransparency = 0.78
    panelShadow.BorderSizePixel = 0
    panelShadow.Parent = root
    corner(panelShadow, 26)
    local panel = Instance.new("Frame")
    panel.Name = "Panel"
    panel.Position = UDim2.fromOffset(67, 68)
    panel.Size = UDim2.new(1, -134, 1, -84)
    panel.BackgroundColor3 = Color3.fromRGB(255, 255, 255)
    panel.BackgroundTransparency = 0.38
    panel.ClipsDescendants = true
    panel.BorderSizePixel = 0
    panel.Parent = root
    corner(panel, 26)
    stroke(panel, Color3.fromRGB(207, 198, 255), 0.45, 2)
    vgrad(panel, Color3.fromRGB(168, 152, 218), Color3.fromRGB(102, 88, 158), 90)
    local irid = Instance.new("Frame")
    irid.Position = UDim2.fromOffset(28, 2)
    irid.Size = UDim2.new(1, -56, 0, 3)
    irid.BackgroundColor3 = Color3.fromRGB(255, 255, 255)
    irid.BackgroundTransparency = 0.25
    irid.BorderSizePixel = 0
    irid.ZIndex = 3
    irid.Parent = panel
    corner(irid, 2)
    local iridGrad = Instance.new("UIGradient")
    iridGrad.Color = ColorSequence.new({
        ColorSequenceKeypoint.new(0, Color3.fromRGB(90, 220, 255)),
        ColorSequenceKeypoint.new(0.35, Color3.fromRGB(170, 120, 255)),
        ColorSequenceKeypoint.new(0.65, Color3.fromRGB(255, 140, 220)),
        ColorSequenceKeypoint.new(1, Color3.fromRGB(90, 220, 255)),
    })
    iridGrad.Rotation = 0
    iridGrad.Parent = irid

    -- segmented All / Info pill
    local seg = Instance.new("Frame")
    seg.Position = UDim2.fromOffset(12, 12)
    seg.Size = UDim2.fromOffset(232, 38)
    seg.BackgroundColor3 = Color3.fromRGB(52, 46, 80)
    seg.BackgroundTransparency = 0.25
    seg.BorderSizePixel = 0
    seg.Parent = panel
    corner(seg, 19)
    seg.ClipsDescendants = true
    vgrad(seg, Color3.fromRGB(96, 86, 135), Color3.fromRGB(58, 52, 92), 90)
    local btnAll = Instance.new("TextButton")
    btnAll.Size = UDim2.fromOffset(150, 38)
    btnAll.BackgroundColor3 = Color3.fromRGB(92, 84, 120)
    btnAll.BackgroundTransparency = 0.1
    btnAll.BorderSizePixel = 0
    btnAll.Text = "All  0"
    btnAll.RichText = true
    btnAll.TextColor3 = Color3.fromRGB(255, 255, 255)
    btnAll.TextSize = 15
    btnAll.Font = Enum.Font.Gotham
    btnAll.Parent = seg
    corner(btnAll, 19)
    local btnInfo = Instance.new("TextButton")
    btnInfo.Position = UDim2.fromOffset(150, 0)
    btnInfo.Size = UDim2.fromOffset(82, 38)
    btnInfo.BackgroundTransparency = 1
    btnInfo.BorderSizePixel = 0
    btnInfo.Text = "Info  0"
    btnInfo.RichText = true
    btnInfo.TextColor3 = Color3.fromRGB(230, 228, 255)
    btnInfo.TextSize = 15
    btnInfo.Font = Enum.Font.Gotham
    btnInfo.Parent = seg
    corner(btnInfo, 19)

    -- filter textbox + pause/copy/trash
    local filterBox = Instance.new("TextBox")
    filterBox.Position = UDim2.new(1, -322, 0, 12)
    filterBox.Size = UDim2.fromOffset(190, 38)
    filterBox.BackgroundColor3 = Color3.fromRGB(52, 46, 80)
    filterBox.BackgroundTransparency = 0.25
    filterBox.BorderSizePixel = 0
    filterBox.PlaceholderText = "  Filter"
    filterBox.PlaceholderColor3 = Color3.fromRGB(185, 180, 210)
    filterBox.Text = ""
    filterBox.ClearTextOnFocus = false
    filterBox.TextColor3 = Color3.fromRGB(255, 255, 255)
    filterBox.TextSize = 15
    filterBox.Font = Enum.Font.Gotham
    filterBox.TextXAlignment = Enum.TextXAlignment.Left
    filterBox.Parent = panel
    corner(filterBox, 19)
    filterBox.ClipsDescendants = true
    vgrad(filterBox, Color3.fromRGB(96, 86, 135), Color3.fromRGB(58, 52, 92), 90)
    local searchIcon = Instance.new("TextLabel")
    searchIcon.Position = UDim2.new(1, -312, 0, 19)
    searchIcon.Size = UDim2.fromOffset(24, 24)
    searchIcon.BackgroundTransparency = 1
    searchIcon.Text = "⌕"
    searchIcon.TextColor3 = Color3.fromRGB(185, 180, 210)
    searchIcon.TextSize = 16
    searchIcon.Parent = panel
    local function panelIconBtn(x, text, size)
        local b = Instance.new("TextButton")
        b.Position = UDim2.new(1, x, 0, 12)
        b.Size = UDim2.fromOffset(38, 38)
        b.BackgroundTransparency = 1
        b.BorderSizePixel = 0
        b.Text = text
        b.TextColor3 = Color3.fromRGB(255, 255, 255)
        b.TextSize = size or 17
        b.Font = Enum.Font.GothamBold
        b.Parent = panel
        return b
    end
    local pauseBtn = panelIconBtn(-122, "II", 15)
    local copyBtn = panelIconBtn(-84, "Copy", 12)
    local trashBtn = panelIconBtn(-38, "🗑", 16)

    -- finished toast
    local toast = Instance.new("Frame")
    toast.Position = UDim2.new(0.5, 0, 0, 12)
    toast.AnchorPoint = Vector2.new(0.5, 0)
    toast.Size = UDim2.fromOffset(312, 38)
    toast.BackgroundColor3 = Color3.fromRGB(75, 46, 131)
    toast.BackgroundTransparency = 0.04
    toast.BorderSizePixel = 0
    toast.Visible = false
    toast.ZIndex = 10
    toast.Parent = panel
    corner(toast, 21)
    vgrad(toast, Color3.fromRGB(128, 78, 210), Color3.fromRGB(72, 38, 138), 90)
    local toastCheck = Instance.new("TextLabel")
    toastCheck.Size = UDim2.fromOffset(34, 38)
    toastCheck.BackgroundTransparency = 1
    toastCheck.Text = "✓"
    toastCheck.TextColor3 = Color3.fromRGB(61, 220, 104)
    toastCheck.TextSize = 19
    toastCheck.Font = Enum.Font.GothamBold
    toastCheck.ZIndex = 11
    toastCheck.Parent = toast
    local toastText = Instance.new("TextLabel")
    toastText.Position = UDim2.fromOffset(34, 0)
    toastText.Size = UDim2.new(1, -40, 1, 0)
    toastText.BackgroundTransparency = 1
    toastText.Text = ""
    toastText.TextColor3 = Color3.fromRGB(255, 255, 255)
    toastText.TextSize = 14
    toastText.Font = Enum.Font.Gotham
    toastText.TextXAlignment = Enum.TextXAlignment.Left
    toastText.ZIndex = 11
    toastText.Parent = toast
    local scriptCount = 0
    local toastId = 0
    local function showToast(ms)
        toastId = toastId + 1
        local id = toastId
        toastText.Text = string.format("Finished \"Script %d\" in %.1f ms", scriptCount, ms)
        toast.Visible = true
        task.delay(4, function()
            if toastId == id then toast.Visible = false end
        end)
    end

    -- console scroll area
    local consoleScroll = Instance.new("ScrollingFrame")
    consoleScroll.Position = UDim2.fromOffset(16, 62)
    consoleScroll.Size = UDim2.new(1, -32, 1, -78)
    consoleScroll.BackgroundTransparency = 1
    consoleScroll.BorderSizePixel = 0
    consoleScroll.ScrollBarThickness = 6
    consoleScroll.AutomaticCanvasSize = Enum.AutomaticSize.Y
    consoleScroll.CanvasSize = UDim2.fromOffset(0, 0)
    consoleScroll.Parent = panel
    local consoleLayout = Instance.new("UIListLayout")
    consoleLayout.Padding = UDim.new(0, 8)
    consoleLayout.SortOrder = Enum.SortOrder.LayoutOrder
    consoleLayout.Parent = consoleScroll

    -- script page
    local scriptPage = Instance.new("Frame")
    scriptPage.Position = UDim2.fromOffset(16, 62)
    scriptPage.Size = UDim2.new(1, -32, 1, -78)
    scriptPage.BackgroundTransparency = 1
    scriptPage.Visible = false
    scriptPage.Parent = panel
    local editorBox = Instance.new("TextBox")
    editorBox.Size = UDim2.new(1, 0, 1, -62)
    editorBox.BackgroundColor3 = Color3.fromRGB(35, 35, 35)
    editorBox.BorderSizePixel = 0
    editorBox.MultiLine = true
    editorBox.Text = ""
    editorBox.PlaceholderText = "-- I can handle large scripts!"
    editorBox.PlaceholderColor3 = Color3.fromRGB(178, 178, 178)
    editorBox.ClearTextOnFocus = false
    editorBox.TextColor3 = Color3.fromRGB(255, 255, 255)
    editorBox.TextSize = 15
    editorBox.Font = Enum.Font.Code
    editorBox.TextXAlignment = Enum.TextXAlignment.Left
    editorBox.TextYAlignment = Enum.TextYAlignment.Top
    editorBox.Parent = scriptPage
    corner(editorBox, 12)
    local function pageBtn(text, x, w, color)
        local b = Instance.new("TextButton")
        b.Position = UDim2.new(0, x, 1, -8)
        b.AnchorPoint = Vector2.new(0, 1)
        b.Size = UDim2.fromOffset(w, 44)
        b.BackgroundColor3 = color
        b.BorderSizePixel = 0
        b.Text = text
        b.TextColor3 = Color3.fromRGB(255, 255, 255)
        b.TextSize = 16
        b.Font = Enum.Font.GothamBold
        b.Parent = scriptPage
        corner(b, 12)
        vgrad(b, color, Color3.fromRGB(color.R * 255 * 0.72, color.G * 255 * 0.72, color.B * 255 * 0.72), 90)
        return b
    end
    local execBtn = pageBtn("Execute", 0, 150, Color3.fromRGB(61, 171, 37))
    local clrBtn = pageBtn("Clear", 160, 110, Color3.fromRGB(171, 43, 4))
    local cpyBtn = pageBtn("Copy", 280, 110, Color3.fromRGB(167, 167, 0))
    local pasteBtn = pageBtn("Paste", 400, 110, Color3.fromRGB(167, 167, 0))

    -- hub page
    local hubPage = Instance.new("Frame")
    hubPage.Position = UDim2.fromOffset(16, 62)
    hubPage.Size = UDim2.new(1, -32, 1, -78)
    hubPage.BackgroundTransparency = 1
    hubPage.Visible = false
    hubPage.Parent = panel
    local hubScroll = Instance.new("ScrollingFrame")
    hubScroll.Size = UDim2.new(1, 0, 1, 0)
    hubScroll.BackgroundTransparency = 1
    hubScroll.BorderSizePixel = 0
    hubScroll.ScrollBarThickness = 6
    hubScroll.AutomaticCanvasSize = Enum.AutomaticSize.Y
    hubScroll.CanvasSize = UDim2.fromOffset(0, 0)
    hubScroll.Parent = hubPage
    local hubLayout = Instance.new("UIListLayout")
    hubLayout.Padding = UDim.new(0, 8)
    hubLayout.SortOrder = Enum.SortOrder.LayoutOrder
    hubLayout.Parent = hubScroll

    -- settings page
    local settingsPage = Instance.new("Frame")
    settingsPage.Position = UDim2.fromOffset(16, 62)
    settingsPage.Size = UDim2.new(1, -32, 1, -78)
    settingsPage.BackgroundTransparency = 1
    settingsPage.Visible = false
    settingsPage.Parent = panel
    local settings = { fps = true, timestamps = true, toast = true }
    local function settingsRow(y, label, key)
        local l = Instance.new("TextLabel")
        l.Position = UDim2.fromOffset(6, y)
        l.Size = UDim2.fromOffset(320, 44)
        l.BackgroundTransparency = 1
        l.Text = label
        l.TextColor3 = Color3.fromRGB(255, 255, 255)
        l.TextSize = 17
        l.Font = Enum.Font.Gotham
        l.TextXAlignment = Enum.TextXAlignment.Left
        l.Parent = settingsPage
        local t = Instance.new("TextButton")
        t.Position = UDim2.fromOffset(340, y + 4)
        t.Size = UDim2.fromOffset(96, 36)
        t.BackgroundColor3 = settings[key] and Color3.fromRGB(61, 171, 37) or Color3.fromRGB(120, 50, 50)
        t.BorderSizePixel = 0
        t.Text = settings[key] and "On" or "Off"
        t.TextColor3 = Color3.fromRGB(255, 255, 255)
        t.TextSize = 15
        t.Font = Enum.Font.GothamBold
        t.Parent = settingsPage
        corner(t, 10)
        t.MouseButton1Click:Connect(function()
            settings[key] = not settings[key]
            t.Text = settings[key] and "On" or "Off"
            t.BackgroundColor3 = settings[key] and Color3.fromRGB(61, 171, 37) or Color3.fromRGB(120, 50, 50)
            if key == "fps" then fpsLabel.Visible = settings.fps end
        end)
    end
    settingsRow(6, "FPS counter", "fps")
    settingsRow(58, "Console timestamps", "timestamps")
    settingsRow(110, "Finished toast", "toast")

    -- tab switching
    local currentTab = "console"
    local function selectTab(which)
        currentTab = which
        consoleScroll.Visible = (which == "console")
        scriptPage.Visible = (which == "script")
        hubPage.Visible = (which == "hub")
        settingsPage.Visible = (which == "settings")
        local idx = 1
        for i, def in ipairs(tabDefs) do
            if def.id == which then idx = i end
        end
        pillHighlight.Position = UDim2.fromOffset((idx - 1) * 51 + 3, 4)
    end
    for id, b in pairs(tabs) do
        local tabId = id
        b.MouseButton1Click:Connect(function() selectTab(tabId) end)
    end
    selectTab("console")

    eyeBtn.MouseButton1Click:Connect(function()
        panel.Visible = not panel.Visible
    end)
    sideBtn.MouseButton1Click:Connect(function()
        selectTab(currentTab == "script" and "console" or "script")
    end)
    logoBtn.MouseButton1Click:Connect(function()
        selectTab("script")
    end)

    -- console state
    scriptCount = 0
    local execStart = nil
    local lastLineClock = os.clock()
    local paused = false
    local pendingLines = {}
    local segMode = "all"
    local rows = {}
    local allCount = 0
    local infoCount = 0
    local consoleLines = table.create(4096)

    local function escapeRich(s)
        return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"))
    end
    local function stamp()
        local s = math.floor(tick()) % 86400
        return string.format("%02d:%02d:%02d", math.floor(s / 3600), math.floor((s % 3600) / 60), s % 60)
    end
    local ICONS = {
        ok = { glyph = "✓", bg = Color3.fromRGB(61, 220, 104) },
        fail = { glyph = "✗", bg = Color3.fromRGB(255, 70, 70) },
        missing = { glyph = "⊖", bg = Color3.fromRGB(255, 70, 70) },
        skip = { glyph = "⏭", bg = Color3.fromRGB(70, 140, 255) },
        warn = { glyph = "⚠", bg = Color3.fromRGB(255, 190, 40) },
        info = { glyph = "i", bg = Color3.fromRGB(150, 145, 180) },
        plain = { glyph = "", bg = Color3.fromRGB(0, 0, 0) },
    }
    local function parseLine(line)
        local t = line:gsub("^%s+", "")
        local function strip(emoji)
            if t:sub(1, #emoji) == emoji then
                return t:sub(#emoji + 1):gsub("^%s+", "")
            end
            return nil
        end
        local r
        r = strip("✅") if r then return "ok", r end
        r = strip("✔") if r then return "ok", r end
        r = strip("❌") if r then return "fail", r end
        r = strip("✖") if r then return "fail", r end
        r = strip("⛔") if r then return "missing", r end
        r = strip("⏭") if r then return "skip", r end
        r = strip("⚠") if r then return "warn", r end
        if t:match("^%d+ passed$") or t:match("^%d+ passed[%s]") then return "ok", t end
        if t:match("^%d+ failed") then return "fail", t end
        if t:match("^%d+ missing") then return "missing", t end
        if t:match("^%d+ skipped") then return "skip", t end
        if t:match("^%d+ warnings") then return "warn", t end
        if t:find("success rate", 1, true) or t:find("Score:", 1, true) then return "ok", t end
        if t:sub(1, 1) == "[" then return "plain", t end
        return "plain", t
    end
    local function refreshSeg()
        btnAll.Text = string.format("All  <font color=\"#9A94B8\">%d</font>", allCount)
        btnInfo.Text = string.format("Info  <font color=\"#9A94B8\">%d</font>", infoCount)
        btnAll.BackgroundTransparency = (segMode == "all") and 0.1 or 1
        btnInfo.BackgroundTransparency = (segMode == "info") and 0.1 or 1
        if segMode == "info" then btnInfo.BackgroundColor3 = Color3.fromRGB(92, 84, 120) end
    end
    local function refreshVis()
        local f = string.lower(filterBox.Text or "")
        for _, row in ipairs(rows) do
            local vis = true
            if segMode == "info" and row.kind == "plain" then vis = false end
            if f ~= "" and not string.find(row.raw, f, 1, true) then vis = false end
            row.label.Visible = vis
        end
    end
    local function addLine(rawLine)
        rawLine = tostring(rawLine)
        lastLineClock = os.clock()
        local kind, text = parseLine(rawLine)
        allCount = allCount + 1
        if kind ~= "plain" then infoCount = infoCount + 1 end
        refreshSeg()
        local rowFrame = Instance.new("Frame")
        rowFrame.Size = UDim2.new(1, 0, 0, 0)
        rowFrame.AutomaticSize = Enum.AutomaticSize.Y
        rowFrame.BackgroundTransparency = 1
        rowFrame.BorderSizePixel = 0
        rowFrame.LayoutOrder = allCount
        local tsW = 0
        if settings.timestamps then
            tsW = 66
            local tsLbl = Instance.new("TextLabel")
            tsLbl.Size = UDim2.fromOffset(tsW, 20)
            tsLbl.BackgroundTransparency = 1
            tsLbl.Text = stamp()
            tsLbl.TextColor3 = Color3.fromRGB(164, 157, 192)
            tsLbl.TextSize = 13
            tsLbl.Font = Enum.Font.Code
            tsLbl.TextXAlignment = Enum.TextXAlignment.Left
            tsLbl.Parent = rowFrame
        end
        local textX = tsW + 4
        if kind ~= "plain" then
            local badge = Instance.new("Frame")
            badge.Position = UDim2.fromOffset(tsW + 4, 0)
            badge.Size = UDim2.fromOffset(21, 21)
            badge.BackgroundColor3 = ICONS[kind].bg
            badge.BorderSizePixel = 0
            badge.Parent = rowFrame
            corner(badge, 6)
            local glyph = Instance.new("TextLabel")
            glyph.Size = UDim2.new(1, 0, 1, 0)
            glyph.BackgroundTransparency = 1
            glyph.Text = ICONS[kind].glyph
            glyph.TextColor3 = Color3.fromRGB(255, 255, 255)
            glyph.TextSize = 13
            glyph.Font = Enum.Font.GothamBold
            glyph.Parent = badge
            textX = tsW + 32
        end
        local txtLbl = Instance.new("TextLabel")
        txtLbl.Position = UDim2.fromOffset(textX, 0)
        txtLbl.Size = UDim2.new(1, -textX, 0, 0)
        txtLbl.AutomaticSize = Enum.AutomaticSize.Y
        txtLbl.BackgroundTransparency = 1
        txtLbl.Text = text
        txtLbl.TextColor3 = Color3.fromRGB(242, 240, 255)
        txtLbl.TextSize = 15
        txtLbl.Font = Enum.Font.Code
        txtLbl.TextXAlignment = Enum.TextXAlignment.Left
        txtLbl.TextWrapped = true
        txtLbl.Parent = rowFrame
        rowFrame.Parent = consoleScroll
        rows[#rows + 1] = { label = rowFrame, raw = string.lower(rawLine), kind = kind }
        if #rows > 400 then
            local old = rows[1]
            table.remove(rows, 1)
            if old.label then old.label:Destroy() end
        end
        refreshVis()
        task.defer(function()
            consoleScroll.CanvasPosition = Vector2.new(0, 1000000)
        end)
        if execStart and (string.find(text, "success rate", 1, true) or string.find(text, "Score:", 1, true)) then
            local ms = (os.clock() - execStart) * 1000
            execStart = nil
            if settings.toast then showToast(ms) end
        end
    end
    G.__qyvex_console_add = function(line)
        if paused then
            if #pendingLines < 300 then pendingLines[#pendingLines + 1] = line end
            return
        end
        addLine(line)
    end

    btnAll.MouseButton1Click:Connect(function()
        segMode = "all"
        refreshSeg()
        refreshVis()
    end)
    btnInfo.MouseButton1Click:Connect(function()
        segMode = "info"
        refreshSeg()
        refreshVis()
    end)
    filterBox:GetPropertyChangedSignal("Text"):Connect(refreshVis)
    pauseBtn.MouseButton1Click:Connect(function()
        paused = not paused
        pauseBtn.Text = paused and "▶" or "II"
        if not paused then
            local q = pendingLines
            pendingLines = {}
            for _, l in ipairs(q) do addLine(l) end
        end
    end)
    copyBtn.MouseButton1Click:Connect(function()
        local texts = {}
        for _, row in ipairs(rows) do texts[#texts + 1] = row.raw end
        pcall(function() setclipboard(table.concat(texts, "\n")) end)
    end)
    local function clearConsole()
        for _, row in ipairs(rows) do
            if row.label then row.label:Destroy() end
        end
        rows = {}
        pendingLines = {}
        allCount = 0
        infoCount = 0
        refreshSeg()
    end
    trashBtn.MouseButton1Click:Connect(clearConsole)
    G.__qyvex_console_clear = clearConsole

    local function doExecute()
        scriptCount = scriptCount + 1
        local myCount = scriptCount
        execStart = os.clock()
        local src = editorBox.Text
        print("\001QYVEXEXEC\001" .. src)
        selectTab("console")
        if settings.toast then
            task.defer(function()
                while execStart ~= nil and (os.clock() - lastLineClock) < 1.0 and (os.clock() - execStart) < 5 do
                    task.wait(0.2)
                end
                if execStart ~= nil and scriptCount == myCount then
                    local ms = (os.clock() - execStart) * 1000
                    execStart = nil
                    showToast(ms)
                end
            end)
        end
    end
    execBtn.MouseButton1Click:Connect(doExecute)
    clrBtn.MouseButton1Click:Connect(function() editorBox.Text = "" end)
    cpyBtn.MouseButton1Click:Connect(function()
        pcall(function() setclipboard(editorBox.Text) end)
    end)
    pasteBtn.MouseButton1Click:Connect(function()
        local ok, v = pcall(function() return getclipboard() end)
        if ok and v then editorBox.Text = tostring(v) end
    end)

    local presets = {
        { name = "UNC Test (remote loader)", src = "loadstring(game:HttpGet(\"https://scriptblox.com/raw/Universal-Script-UNC-Test-13114\"))()" },
        { name = "Hello Qyvex", src = "print('hi from qyvex')" },
        { name = "Diag Task", src = "print(\"diag-start\")\nlocal ok,e=pcall(function() task.spawn(function() print(\"spawned-ok\") end) end)\nprint(\"spawn-call\", ok, e)\nlocal ok2,e2=pcall(function() task.defer(function() print(\"deferred-ok\") end) end)\nprint(\"defer-call\", ok2, e2)\nprint(\"diag-end\")" },
        { name = "WalkSpeed 50", src = "local p=game.Players.LocalPlayer\nlocal h=p.Character:WaitForChild('Humanoid')\nh.WalkSpeed=50\nprint('walkspeed=50')" },
        { name = "JumpPower 100", src = "local p=game.Players.LocalPlayer\nlocal h=p.Character:WaitForChild('Humanoid')\nh.UseJumpPower=false\nh.JumpPower=100\nprint('jumppower=100')" },
        { name = "Reset Character", src = "local h=game.Players.LocalPlayer.Character:WaitForChild('Humanoid')\nh.Health=0" },
        { name = "TP Spawn", src = "local r=game.Players.LocalPlayer.Character:WaitForChild('HumanoidRootPart')\nlocal sp=workspace:FindFirstChildOfClass('SpawnLocation')\nif sp then r.CFrame=sp.CFrame+Vector3.new(0,5,0) end\nprint('teleported to spawn')" },
        { name = "Fly (F to stop)", src = "local UIS=game:GetService(\"UserInputService\")\nlocal char=game.Players.LocalPlayer.Character\nlocal root=char:WaitForChild(\"HumanoidRootPart\")\nlocal bv=Instance.new(\"BodyVelocity\")\nbv.MaxForce=Vector3.new(100000,100000,100000)\nbv.Velocity=Vector3.zero\nbv.Parent=root\nlocal on=true\nlocal speed=35\nprint(\"fly on - Space up, Shift down, F to stop\")\nwhile on do\nlocal look=workspace.CurrentCamera.CFrame.LookVector\nlocal v=Vector3.new(look.X,0,look.Z)\nif v.Magnitude>0 then v=v.Unit*speed end\nif UIS:IsKeyDown(Enum.KeyCode.Space) then v=v+Vector3.new(0,speed,0) end\nif UIS:IsKeyDown(Enum.KeyCode.LeftShift) then v=v+Vector3.new(0,-speed,0) end\nbv.Velocity=v\nif UIS:IsKeyDown(Enum.KeyCode.F) then on=false end\ntask.wait()\nend\nbv:Destroy()\nprint(\"fly off\")" },
        { name = "Open DevConsole", src = "game:GetService('StarterGui'):SetCore('DevConsoleVisible', true)" },
    }
    for i, preset in ipairs(presets) do
        local b = Instance.new("TextButton")
        b.Name = "Preset" .. i
        b.LayoutOrder = i
        b.Size = UDim2.new(1, -10, 0, 52)
        b.BackgroundColor3 = Color3.fromRGB(62, 54, 88)
        b.BackgroundTransparency = 0.15
        b.BorderSizePixel = 0
        b.Text = "  " .. preset.name
        b.TextColor3 = Color3.fromRGB(255, 255, 255)
        b.TextSize = 16
        b.Font = Enum.Font.Gotham
        b.TextXAlignment = Enum.TextXAlignment.Left
        b.Parent = hubScroll
        corner(b, 14)
        local src = preset.src
        b.MouseButton1Click:Connect(function()
            editorBox.Text = src
            selectTab("script")
            doExecute()
        end)
    end

    -- drag whole HUD by the center pill
    local dragToggle = nil
    local dragStart = nil
    local startPos = nil
    pill.InputBegan:Connect(function(input)
        if input.UserInputType == Enum.UserInputType.MouseButton1 or input.UserInputType == Enum.UserInputType.Touch then
            dragToggle = true
            dragStart = input.Position
            startPos = root.Position
            input.Changed:Connect(function()
                if input.UserInputState == Enum.UserInputState.End then
                    dragToggle = false
                end
            end)
        end
    end)
    UIS.InputChanged:Connect(function(input)
        if dragToggle and (input.UserInputType == Enum.UserInputType.MouseMovement or input.UserInputType == Enum.UserInputType.Touch) then
            local delta = input.Position - dragStart
            root.Position = UDim2.new(startPos.X.Scale, startPos.X.Offset + delta.X, startPos.Y.Scale, startPos.Y.Offset + delta.Y)
        end
    end)

    -- live FPS readout
    local frames = 0
    local acc = 0
    local pollAcc = 0
    RunService.Heartbeat:Connect(function(dt)
        frames = frames + 1
        acc = acc + dt
        pollAcc = pollAcc + dt
        if pollAcc >= 0.25 then
            pollAcc = 0
            for i = 1, 4096 do
                local v = consoleLines[i]
                if v ~= nil then
                    consoleLines[i] = false
                    addLine(tostring(v))
                end
            end
        end
        if acc >= 0.5 then
            if settings.fps then
                local ping = math.floor(acc / frames * 1000 + 0.5)
                local okPing, pv = pcall(function() return game:GetService("Stats").Network.ServerStatsItem["Data Ping"]:GetValue() end)
                if okPing and type(pv) == "number" then ping = math.floor(pv + 0.5) end
                fpsLabel.Text = string.format("%d FPS  %d ms", math.floor(frames / acc + 0.5), ping)
            end
            frames = 0
            acc = 0
        end
    end)

    -- console capture is native-side: the print detour forwards arg1 into consoleLines
    pcall(function() print("\001QYVEXNAT\001console", consoleLines) end)

    sg.Parent = parent
    if sg.Parent == parent then ok_ui = true end
    return "ok qyvex-ui-v28"
end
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
add("ui_hui", function()
    local parent = game:GetService("CoreGui")
    if not parent then
        local plr = game:GetService("Players").LocalPlayer
        parent = plr and plr:FindFirstChild("PlayerGui")
    end
    if not parent then error("no hui parent") end
    return mkui(parent, "QyvexUI")
end)
add("ui_pgui", function()
    if ok_ui then return "skip-hui-ok" end
    local pg = game:GetService("Players").LocalPlayer:FindFirstChild("PlayerGui")
    return mkui(pg, "QyvexUI")
end)
if ok_ui then out[#out + 1] = "UI_OK" end
return table.concat(out, " | ")
