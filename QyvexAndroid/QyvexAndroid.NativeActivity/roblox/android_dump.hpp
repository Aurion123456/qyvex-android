#pragma once

#include <cstdint>

// Roblox Android ARM64 dump (source of truth for rbx::update).
// Every value is an RVA from the client .so base. Duplicated RVAs are flagged inline.
namespace android_dump {
    // Remotes / Engine
    inline constexpr std::uintptr_t FireServer = 0x49702A8;
    inline constexpr std::uintptr_t FireClient = 0x4970698;
    inline constexpr std::uintptr_t FireAllClients = 0x4970B30;
    inline constexpr std::uintptr_t FireProximityPrompt = 0x48D65B8;
    inline constexpr std::uintptr_t InvokeServer = 0x544EE14;
    inline constexpr std::uintptr_t InvokeClient = 0x544F93C;
    inline constexpr std::uintptr_t GetGlobalState = 0x4164B98;
    inline constexpr std::uintptr_t getLuauSecurityFlags = 0x4164C44;

    // Instance
    inline constexpr std::uintptr_t InstanceNew = 0x23C9730;
    inline constexpr std::uintptr_t InstanceFindFirstAncestorImpl = 0x1C9FC0C; // dup: InstanceFindFirstChild / OfClass / GetChildren
    inline constexpr std::uintptr_t InstanceFindFirstChild = 0x1C9FC0C;
    inline constexpr std::uintptr_t InstanceFindFirstChildOfClass = 0x1C9FC0C;
    inline constexpr std::uintptr_t InstanceGetChildren = 0x1C9FC0C;
    inline constexpr std::uintptr_t InstanceGetAttribute = 0x5D5D088;
    inline constexpr std::uintptr_t InstanceSetAttribute = 0x23C3338;
    inline constexpr std::uintptr_t PushInstance = 0x227FB50;
    inline constexpr std::uintptr_t OnGameLoaded = 0x2412EDC;
    inline constexpr std::uintptr_t OnGameLeave = 0x2A41F3C;

    // Network
    inline constexpr std::uintptr_t ClientSend = 0x4EC5250;
    inline constexpr std::uintptr_t ClientChannelConfig = 0x4EC59A8;
    inline constexpr std::uintptr_t ClientVTable = 0x678E428;
    inline constexpr std::uintptr_t ClientRTTI = 0xB0DAF6;
    inline constexpr std::uintptr_t AppVTable = 0x653FD08;
    inline constexpr std::uintptr_t AppSend = 0x300B29C;
    inline constexpr std::uintptr_t AppReceive = 0x300B7A4;
    inline constexpr std::uintptr_t AppReceiveMaxBytes = 0x300BF14;
    inline constexpr std::uintptr_t FailureFallbackToRbxTransport = 0x5B45530;
    inline constexpr std::uintptr_t RBXTransportDecrypt = 0x2F8B9BC;
    inline constexpr std::uintptr_t RBXTransportEncrypt = 0x2F8B310;
    inline constexpr std::uintptr_t RaknetRecieve = 0x3F7A040;
    inline constexpr std::uintptr_t RaknetReportNetworkError = 0x5B59688;
    inline constexpr std::uintptr_t RaknetHandleConnectionState = 0x5B5A95C;
    inline constexpr std::uintptr_t RakNetReliabilityLayerSend = 0x3F5F454;
    inline constexpr std::uintptr_t RakNetSendBuffered = 0x3F7CE80;
    inline constexpr std::uintptr_t RakPeerProcessNetworkPacket = 0x3F6E710;
    inline constexpr std::uintptr_t UpdateNetworkLoop = 0x3F5E50C; // dup: SendPacketsToSelf
    inline constexpr std::uintptr_t SendPacketsToSelf = 0x3F5E50C;
    inline constexpr std::uintptr_t RakPeerReceive = 0x3F5FDA0;
    inline constexpr std::uintptr_t RakPeerVirtualTable = 0x66871A8;
    inline constexpr std::uintptr_t ConvertItemEnumToString = 0x5BAFB18;
    inline constexpr std::uintptr_t RakNetEncrypt = 0x3F800B0;

    // Physics / spatial
    inline constexpr std::uintptr_t ShapeCast = 0x55D9E90;
    inline constexpr std::uintptr_t SphereCast = 0x55D9158;
    inline constexpr std::uintptr_t BlockCast = 0x55D954C;
    inline constexpr std::uintptr_t FastClusterEntityVTable = 0x677E5D0;

    // ScriptContext / task scheduler
    inline constexpr std::uintptr_t ScriptContextResume = 0x23595B8;
    inline constexpr std::uintptr_t DisconnectConnect = 0x24ACEAC;
    inline constexpr std::uintptr_t FireTouchInterest = 0x5A3BF04;
    inline constexpr std::uintptr_t TaskSchedulerPtr = 0x71377F0;
    inline constexpr std::uintptr_t TaskSchedulerJobStart = 0x20715BC;
    inline constexpr std::uintptr_t TaskSchedulerJobStop = 0x2071868;
    inline constexpr std::uintptr_t TaskSchedulerJobConstructor = 0x202273C;
    inline constexpr std::uintptr_t TaskSchedulerJobInit = 0x20066AC;
    inline constexpr std::uintptr_t VisualEnginePointer = 0x70EFB20;

    // Identity
    inline constexpr std::uintptr_t RequireBypass = 0x120;
    inline constexpr std::uintptr_t IdentityPTR = 0x6B2F2C8;
    inline constexpr std::uintptr_t GetTlsPointer = 0x2207C30;
    inline constexpr std::uintptr_t IdentityGetCapabilities = 0x20D20DC;
    inline constexpr std::uintptr_t IdentityCapabilitiesTableRva = 0x822B48;
    inline constexpr std::uintptr_t IdentityTlsCapabilitiesOffset = 0x28;

    // Luau loader / VM
    inline constexpr std::uintptr_t LuauLoad = 0x2356308;
    inline constexpr std::uintptr_t Lua_NewThread = 0x2353B34;
    inline constexpr std::uintptr_t HashLookup = 0x1C235E8;
    inline constexpr std::uintptr_t CoroutineCreate = 0x415AC28;
    inline constexpr std::uintptr_t CoroutineRunning = 0x415AC6C;
    inline constexpr std::uintptr_t CoroutineStatus = 0x415AC9C;
    inline constexpr std::uintptr_t CoroutineWrap = 0x415ACFC;
    inline constexpr std::uintptr_t CoroutineYield = 0x415AD40;
    inline constexpr std::uintptr_t CoroutineIsyieldable = 0x415AD54;
    inline constexpr std::uintptr_t CoroutineFinally = 0x415AD84;
    inline constexpr std::uintptr_t PrintIdentity = 0x419ED18;
    inline constexpr std::uintptr_t print = 0x1FBD1E0;
    inline constexpr std::uintptr_t LuauLoadInner = 0x31BC784;
    inline constexpr std::uintptr_t luaD_rawrunprotected = 0x2275210;
    inline constexpr std::uintptr_t luau_precall = 0x235C304;
    inline constexpr std::uintptr_t luau_poscall = 0x31C14C0;
    inline constexpr std::uintptr_t luau_execute = 0x31C7324;
    inline constexpr std::uintptr_t luau_clonefunction = 0x23BE000;
    inline constexpr std::uintptr_t luau_newlclosure = 0x23578A0; // dup: luaF_newLclosure
    inline constexpr std::uintptr_t luau_setfield = 0x22761F8;
    inline constexpr std::uintptr_t luaD_throw = 0x26DEB00;
    inline constexpr std::uintptr_t luaO_pushfstring = 0x23E4280;
    inline constexpr std::uintptr_t luaO_pushvfstring = 0x23E436C;
    inline constexpr std::uintptr_t luaD_reallocstack = 0x23BA0C4;
    inline constexpr std::uintptr_t luaD_pcall = 0x23575BC;
    inline constexpr std::uintptr_t luaM_realloc_ = 0x23BA208;
    inline constexpr std::uintptr_t luaF_close = 0x23B9FE8;
    inline constexpr std::uintptr_t luaF_findupval = 0x235CE70;
    inline constexpr std::uintptr_t luaF_newLclosure = 0x23578A0; // dup: luau_newlclosure
    inline constexpr std::uintptr_t luaF_newproto = 0x235738C; // dup: LuauLoaderFreeTempStringVec
    inline constexpr std::uintptr_t luaF_freeproto = 0x23B9E98;
    inline constexpr std::uintptr_t luaH_new = 0x22753B0;
    inline constexpr std::uintptr_t luaH_getstr = 0x227F734;
    inline constexpr std::uintptr_t luaH_get = 0x22765A0;
    inline constexpr std::uintptr_t luaH_set = 0x227E204;
    inline constexpr std::uintptr_t luaH_clone = 0x235CD34;
    inline constexpr std::uintptr_t luaH_resizehash = 0x31BFF34;
    inline constexpr std::uintptr_t luaH_setstr = 0x2279118;
    inline constexpr std::uintptr_t luaH_resizearray = 0x23CFA18;
    inline constexpr std::uintptr_t luaH_clear = 0x2404AD4;
    inline constexpr std::uintptr_t luaH_getnum = 0x2280BA8;
    inline constexpr std::uintptr_t luaH_setnum = 0x2280AF4;
    inline constexpr std::uintptr_t luaH_getp = 0x227E26C;
    inline constexpr std::uintptr_t luaH_setp = 0x228010C;
    inline constexpr std::uintptr_t luaM_newgco_ = 0x227551C;
    inline constexpr std::uintptr_t luaM_visitgco = 0x31BA3EC;
    inline constexpr std::uintptr_t luaM_visitpage = 0x31BA338;
    inline constexpr std::uintptr_t luaM_free_ = 0x22757D4;
    inline constexpr std::uintptr_t luaM_freegco_ = 0x31B9F48;
    inline constexpr std::uintptr_t luaM_new_ = 0x22752D0;
    inline constexpr std::uintptr_t luaS_hash = 0x2275ACC;
    inline constexpr std::uintptr_t luaS_resize = 0x22756CC;
    inline constexpr std::uintptr_t luaS_buffinish = 0x24045D4; // dup: luaV_tostring
    inline constexpr std::uintptr_t luaS_newlstr = 0x227595C;
    inline constexpr std::uintptr_t luaT_gettmbyobj = 0x237474C;
    inline constexpr std::uintptr_t luaT_init = 0x2275888;
    inline constexpr std::uintptr_t luaV_tostring = 0x24045D4; // dup: luaS_buffinish
    inline constexpr std::uintptr_t luaV_tryfuncTM = 0x23C290C;
    inline constexpr std::uintptr_t luaV_equalval = 0x23EF614;
    inline constexpr std::uintptr_t luaV_tonumber = 0x23D6064;
    inline constexpr std::uintptr_t luaV_getimport = 0x2357724;
    inline constexpr std::uintptr_t luaO_nilobject_ = 0x82AC98;
    inline constexpr std::uintptr_t luaO_rawequalObj = 0x23B9A90;
    inline constexpr std::uintptr_t LuauExecute = 0x235C534;
    inline constexpr std::uintptr_t ScriptContextResumeStep = 0x235BED4;
    inline constexpr std::uintptr_t InstanceBridgePush = 0x227FD84;
    inline constexpr std::uintptr_t InstanceBridgePushNew = 0x227FFA4;
    inline constexpr std::uintptr_t LuaSettop = 0x2276D68;
    inline constexpr std::uintptr_t LuaCheckstack = 0x23BFC58;
    inline constexpr std::uintptr_t LuaType = 0x2276CFC;
    inline constexpr std::uintptr_t LuaCreatetable = 0x2276E10;
    inline constexpr std::uintptr_t LuaPushstring = 0x2277FB4;
    inline constexpr std::uintptr_t LuaPushlstring = 0x2276B88;
    inline constexpr std::uintptr_t LuaTolstring = 0x235C754;
    inline constexpr std::uintptr_t LuaPushnumber = 0x22781EC;
    inline constexpr std::uintptr_t LuaTonumberx = 0x23BA8B8;
    inline constexpr std::uintptr_t LuaPushinteger = 0x227E790;
    inline constexpr std::uintptr_t LuaTointegerx = 0x235C654;
    inline constexpr std::uintptr_t LuaToboolean = 0x235DBDC;
    inline constexpr std::uintptr_t LuaPushnil = 0x2278700;
    inline constexpr std::uintptr_t LuaPushvalue = 0x31B865C;
    inline constexpr std::uintptr_t LuaPushlightuserdatatagged = 0x227E0A0;
    inline constexpr std::uintptr_t LuaRawget = 0x2276C50;
    inline constexpr std::uintptr_t LuaRawset = 0x227E124;
    inline constexpr std::uintptr_t LuaRawgeti = 0x2359214;
    inline constexpr std::uintptr_t LuaRawseti = 0x23CF934;
    inline constexpr std::uintptr_t LuaRawgetptagged = 0x227FE90;
    inline constexpr std::uintptr_t LuaRawsetptagged = 0x2280018;
    inline constexpr std::uintptr_t LuaGetfield = 0x2360E60;
    inline constexpr std::uintptr_t LuaGetmetatable = 0x23B9C10;
    inline constexpr std::uintptr_t LuaNext = 0x23C0BBC;
    inline constexpr std::uintptr_t LuaPcall = 0x23BEF10; // dup: LuaPcallyieldable
    inline constexpr std::uintptr_t LuaPcallyieldable = 0x23BEF10;
    inline constexpr std::uintptr_t LuaYield = 0x23F9C28;
    inline constexpr std::uintptr_t LuaReplace = 0x2354250;
    inline constexpr std::uintptr_t LuaLSandboxthread = 0x2351420;
    inline constexpr std::uintptr_t LuaGetreadonly = 0x23B9B5C;
    inline constexpr std::uintptr_t LuaSetsafeenv = 0x23551F0;
    inline constexpr std::uintptr_t LuaCStep = 0x227B2B8;
    inline constexpr std::uintptr_t LuaAToobject = 0x22778B8;
    inline constexpr std::uintptr_t LuaCBarrierback = 0x23B981C;
    inline constexpr std::uintptr_t LuaResume = 0x31C0E90;
    inline constexpr std::uintptr_t LuauLoaderReadUserdataTypes = 0x31BD478;
    inline constexpr std::uintptr_t LuauLoaderReserveProtoVec = 0x31BD538;
    inline constexpr std::uintptr_t LuauLoaderReadProto = 0x31BD584;
    inline constexpr std::uintptr_t LuauLoaderFreeTempProtoVec = 0x23579F8;
    inline constexpr std::uintptr_t LuauLoaderFreeTempStringVec = 0x235738C; // dup: luaF_newproto

    // Input / click detectors
    inline constexpr std::uintptr_t FireRightMouseClick = 0x1D45E48; // dup: HoverEnter / HoverLeave
    inline constexpr std::uintptr_t FireMouseHoverEnter = 0x1D45E48;
    inline constexpr std::uintptr_t FireMouseHoverLeave = 0x1D45E48;

    // Struct layout constants
    inline constexpr std::uintptr_t TValueTt = 0xC;
    inline constexpr std::uintptr_t TValueSize = 0x10;
    inline constexpr std::uintptr_t LUA_TLIGHTUSERDATA = 0x2;
    inline constexpr std::uintptr_t LUA_TNUMBER = 0x3;
    inline constexpr std::uintptr_t LUA_TVECTOR = 0x4;
    inline constexpr std::uintptr_t LUA_TSTRING = 0x5;
    inline constexpr std::uintptr_t LUA_TTABLE = 0x6;
    inline constexpr std::uintptr_t LUA_TFUNCTION = 0x7;
    inline constexpr std::uintptr_t LUA_TTHREAD = 0x9;
    inline constexpr std::uintptr_t LuaStateTop = 0x38;
    inline constexpr std::uintptr_t LuaStateBase = 0x20;
    inline constexpr std::uintptr_t LuaStateGlobal = 0x18;
    inline constexpr std::uintptr_t ClosureNupvalues = 0x5;
    inline constexpr std::uintptr_t ClosureCCont = 0x28;
    inline constexpr std::uintptr_t ClosureLP = 0x18;
    inline constexpr std::uintptr_t ProtoSize = 0xF0;
    inline constexpr std::uintptr_t ProtoCode = 0x68;
    inline constexpr std::uintptr_t ProtoK = 0x60;
    inline constexpr std::uintptr_t ProtoP = 0x90;
}
