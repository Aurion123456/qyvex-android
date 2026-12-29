cmake_minimum_required(VERSION 3.22.1)

project("QyvexAndroid" C CXX ASM)

#set(CMAKE_C_VISIBILITY_PRESET hidden)
#set(CMAKE_CXX_VISIBILITY_PRESET hidden)

set(CMAKE_ANDROID_STL_TYPE c++_static)

# Obfuscated format strings (PH_O) are non-literals; legacy toolchains didn't promote this to -Werror.
add_compile_options(-Wno-format-security)
# zstd's x86_64 BMI2 assembly symbols are not part of the vendored source list.
add_compile_definitions(ZSTD_DISABLE_ASM=1)

add_library(${CMAKE_PROJECT_NAME} SHARED
    qyvex/environment.cpp
    qyvex/libraries/registry.cpp
    qyvex/libraries/sources/cache.cpp
    qyvex/libraries/sources/closures.cpp
    qyvex/libraries/sources/qyvex.cpp
    qyvex/libraries/sources/debug.cpp
    qyvex/libraries/sources/filesys.cpp
    qyvex/libraries/sources/http.cpp
    qyvex/libraries/sources/metamethods.cpp
    qyvex/libraries/sources/misc.cpp
    qyvex/libraries/sources/reflection.cpp
    qyvex/libraries/sources/threads.cpp
    qyvex/libraries/sources/scripts.cpp
    qyvex/libraries/sources/actors.cpp
    qyvex/libraries/sources/bit.cpp
    qyvex/libraries/sources/connections.cpp
    qyvex/libraries/sources/memorystats.cpp
    qyvex/libraries/sources/syn.cpp
    qyvex/libraries/sources/user.cpp
    qyvex/libraries/sources/input.cpp
    qyvex/libraries/sources/teleports.cpp
    qyvex/libraries/sources/metatables.cpp
    qyvex/libraries/sources/websockets.cpp
    qyvex/libraries/sources/crypt.cpp
    qyvex/module.cpp
    qyvex/lua_objects/lua_websocket.cpp
    qyvex/scheduler/scheduler.cpp
    qyvex/script_execution.cpp
    qyvex/yielding.cpp
    
    helpers/http/http.cpp
    helpers/jni/jni.cpp
    helpers/crypt/crypt.cpp
    
    luau/Ast/src/Ast.cpp
    luau/Ast/src/Confusables.cpp
    luau/Ast/src/Lexer.cpp
    luau/Ast/src/Location.cpp
    luau/Ast/src/Parser.cpp
    luau/Ast/src/StringUtils.cpp
    luau/Ast/src/TimeTrace.cpp
    luau/Compiler/src/BuiltinFolding.cpp
    luau/Compiler/src/Builtins.cpp
    luau/Compiler/src/BytecodeBuilder.cpp
    luau/Compiler/src/Compiler.cpp
    luau/Compiler/src/ConstantFolding.cpp
    luau/Compiler/src/CostModel.cpp
    luau/Compiler/src/lcode.cpp
    luau/Compiler/src/TableShape.cpp
    luau/Compiler/src/Types.cpp
    luau/Compiler/src/ValueTracking.cpp
    luau/VM/src/lapi.cpp
    luau/VM/src/laux.cpp
    luau/VM/src/lbaselib.cpp
    luau/VM/src/lbitlib.cpp
    luau/VM/src/lbuffer.cpp
    luau/VM/src/lbuflib.cpp
    luau/VM/src/lbuiltins.cpp
    luau/VM/src/lcorolib.cpp
    luau/VM/src/ldblib.cpp
    luau/VM/src/ldebug.cpp
    luau/VM/src/ldo.cpp
    luau/VM/src/lfunc.cpp
    luau/VM/src/lgc.cpp
    luau/VM/src/lgcdebug.cpp
    luau/VM/src/linit.cpp
    luau/VM/src/lmathlib.cpp
    luau/VM/src/lmem.cpp
    luau/VM/src/lnumprint.cpp
    luau/VM/src/lobject.cpp
    luau/VM/src/loslib.cpp
    luau/VM/src/lperf.cpp
    luau/VM/src/lstate.cpp
    luau/VM/src/lstring.cpp
    luau/VM/src/lstrlib.cpp
    luau/VM/src/ltable.cpp
    luau/VM/src/ltablib.cpp
    luau/VM/src/ltm.cpp
    luau/VM/src/ludata.cpp
    luau/VM/src/lutf8lib.cpp
    luau/VM/src/lvmexecute.cpp
    luau/VM/src/lvmload.cpp
    luau/VM/src/lvmutils.cpp
    
    jni_main.cpp
    
    managers/closures/closures.cpp
    managers/closures/wraps.cpp
    managers/hooks/hooks.cpp
    managers/errors/errors.cpp
    managers/files/files.cpp
    
    native_main.cpp
    
    roblox/api/functions.cpp
    roblox/api/hooks.cpp
    roblox/game.cpp
    roblox/module.cpp
    roblox/reflection/descriptors.cpp
    roblox/reflection/functions.cpp
    roblox/reflection/instances.cpp
    roblox/reflection/types.cpp
    roblox/reflection/bytecode.cpp
    roblox/security/security.cpp
    roblox/update.cpp
    
    third-party/cpr/include/cpr/auth.cpp
    third-party/cpr/include/cpr/cookies.cpp
    third-party/cpr/include/cpr/cprtypes.cpp
    third-party/cpr/include/cpr/digest.cpp
    third-party/cpr/include/cpr/error.cpp
    third-party/cpr/include/cpr/multipart.cpp
    third-party/cpr/include/cpr/parameters.cpp
    third-party/cpr/include/cpr/payload.cpp
    third-party/cpr/include/cpr/proxies.cpp
    third-party/cpr/include/cpr/session.cpp
    third-party/cpr/include/cpr/ssl_options.cpp
    third-party/cpr/include/cpr/timeout.cpp
    third-party/cpr/include/cpr/util.cpp
    third-party/oxorany/oxorany/oxorany.cpp
    third-party/ixwebsocket/ixwebsocket/IXBench.cpp
    third-party/ixwebsocket/ixwebsocket/IXCancellationRequest.cpp
    third-party/ixwebsocket/ixwebsocket/IXConnectionState.cpp
    third-party/ixwebsocket/ixwebsocket/IXDNSLookup.cpp
    third-party/ixwebsocket/ixwebsocket/IXExponentialBackoff.cpp
    third-party/ixwebsocket/ixwebsocket/IXGetFreePort.cpp
    third-party/ixwebsocket/ixwebsocket/IXGzipCodec.cpp
    third-party/ixwebsocket/ixwebsocket/IXHttp.cpp
    third-party/ixwebsocket/ixwebsocket/IXHttpClient.cpp
    third-party/ixwebsocket/ixwebsocket/IXHttpServer.cpp
    third-party/ixwebsocket/ixwebsocket/IXNetSystem.cpp
    third-party/ixwebsocket/ixwebsocket/IXSelectInterrupt.cpp
    third-party/ixwebsocket/ixwebsocket/IXSelectInterruptEvent.cpp
    third-party/ixwebsocket/ixwebsocket/IXSelectInterruptFactory.cpp
    third-party/ixwebsocket/ixwebsocket/IXSelectInterruptPipe.cpp
    third-party/ixwebsocket/ixwebsocket/IXSetThreadName.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocket.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketAppleSSL.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketConnect.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketFactory.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketMbedTLS.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketOpenSSL.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketServer.cpp
    third-party/ixwebsocket/ixwebsocket/IXSocketTLSOptions.cpp
    third-party/ixwebsocket/ixwebsocket/IXStrCaseCompare.cpp
    third-party/ixwebsocket/ixwebsocket/IXUdpSocket.cpp
    third-party/ixwebsocket/ixwebsocket/IXUrlParser.cpp
    third-party/ixwebsocket/ixwebsocket/IXUserAgent.cpp
    third-party/ixwebsocket/ixwebsocket/IXUuid.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocket.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketCloseConstants.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketHandshake.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketHttpHeaders.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketPerMessageDeflate.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketPerMessageDeflateCodec.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketPerMessageDeflateOptions.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketProxyServer.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketServer.cpp
    third-party/ixwebsocket/ixwebsocket/IXWebSocketTransport.cpp
    #third-party/xxhash/xxhash/xxhash.cpp
        third-party/lz4/lz4/lz4.cpp
        third-party/zstd/zstd/decompress/huf_decompress.cpp
        third-party/zstd/zstd/decompress/zstd_ddict.cpp
        third-party/zstd/zstd/decompress/zstd_decompress.cpp
        third-party/zstd/zstd/decompress/zstd_decompress_block.cpp
        third-party/zstd/zstd/compress/fse_compress.cpp
        third-party/zstd/zstd/compress/hist.cpp
        third-party/zstd/zstd/compress/huf_compress.cpp
        third-party/zstd/zstd/compress/zstd_compress.cpp
        third-party/zstd/zstd/compress/zstd_compress_literals.cpp
        third-party/zstd/zstd/compress/zstd_compress_sequences.cpp
        third-party/zstd/zstd/compress/zstd_compress_superblock.cpp
        third-party/zstd/zstd/compress/zstd_double_fast.cpp
        third-party/zstd/zstd/compress/zstd_fast.cpp
        third-party/zstd/zstd/compress/zstd_lazy.cpp
        third-party/zstd/zstd/compress/zstd_ldm.cpp
        third-party/zstd/zstd/compress/zstd_opt.cpp
        third-party/zstd/zstd/compress/zstdmt_compress.cpp
        third-party/zstd/zstd/common/debug.cpp
        third-party/zstd/zstd/common/entropy_common.cpp
        third-party/zstd/zstd/common/error_private.cpp
        third-party/zstd/zstd/common/fse_decompress.cpp
        third-party/zstd/zstd/common/pool.cpp
        third-party/zstd/zstd/common/threading.cpp
        third-party/zstd/zstd/common/xxhash.cpp
        third-party/zstd/zstd/common/zstd_common.cpp

        utilities/crash_handler.cpp
    utilities/memory.cpp
)

include_directories(
        ${CMAKE_CURRENT_SOURCE_DIR}/include/
        
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/dobby/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/cpr/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/curl_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/crypto_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/ssl_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/ngtcp2_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/ngtcp2_crypto_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/nghttp2_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/nghttp3_static/include
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/oxorany
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/xxhash
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/zstd
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/ixwebsocket
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/lz4
        ${CMAKE_CURRENT_SOURCE_DIR}/third-party/include
        
        ${CMAKE_CURRENT_SOURCE_DIR}/luau/VM/src
        ${CMAKE_CURRENT_SOURCE_DIR}/luau/VM/include
        ${CMAKE_CURRENT_SOURCE_DIR}/luau/Compiler/include
        ${CMAKE_CURRENT_SOURCE_DIR}/luau/Ast/include
        ${CMAKE_CURRENT_SOURCE_DIR}/luau/Common/include
)

set(QYVEX_ANDROID_LIB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third-party")
set(QYVEX_PREBUILT_DIR "android.${ANDROID_ABI}")

if(ANDROID_ABI STREQUAL "x86_64")
    set(CRYPTOPP_LIBRARY "${CMAKE_CURRENT_SOURCE_DIR}/third-party/cryptopp/x86_64/libcryptopp.a")
    target_compile_definitions(${CMAKE_PROJECT_NAME} PRIVATE CRYPTOPP_DISABLE_ASM=1)
else()
    set(CRYPTOPP_LIBRARY "${CMAKE_CURRENT_SOURCE_DIR}/third-party/cryptopp/libcryptopp.a")
endif()

option(QYVEX_FORCE_LOGS "Force LOG* output in Release builds" OFF)
if(QYVEX_FORCE_LOGS)
    target_compile_definitions(${CMAKE_PROJECT_NAME} PRIVATE QYVEX_FORCE_LOGS=1)
endif()

# Prebuilt Crypto++ ships in third-party/cryptopp (arm64-v8a) and third-party/cryptopp/x86_64.
add_library(cryptopp_imported STATIC IMPORTED)
set_target_properties(cryptopp_imported PROPERTIES
    IMPORTED_LOCATION "${CRYPTOPP_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/third-party/cryptopp"
)
add_library(cryptopp::cryptopp ALIAS cryptopp_imported)
target_link_libraries(${CMAKE_PROJECT_NAME}
    android
    log
    m
    c
    c++
    z
    
    cryptopp::cryptopp
    
    ${QYVEX_ANDROID_LIB_DIR}/dobby/libs/${QYVEX_PREBUILT_DIR}/libdobby.a
    ${QYVEX_ANDROID_LIB_DIR}/curl_static/libs/${QYVEX_PREBUILT_DIR}/libcurl_static.a
    ${QYVEX_ANDROID_LIB_DIR}/crypto_static/libs/${QYVEX_PREBUILT_DIR}/libcrypto_static.a
    ${QYVEX_ANDROID_LIB_DIR}/ngtcp2_static/libs/${QYVEX_PREBUILT_DIR}/libngtcp2_static.a
    ${QYVEX_ANDROID_LIB_DIR}/ngtcp2_crypto_static/libs/${QYVEX_PREBUILT_DIR}/libngtcp2_crypto_static.a
    ${QYVEX_ANDROID_LIB_DIR}/ssl_static/libs/${QYVEX_PREBUILT_DIR}/libssl_static.a
    ${QYVEX_ANDROID_LIB_DIR}/nghttp2_static/libs/${QYVEX_PREBUILT_DIR}/libnghttp2_static.a
    ${QYVEX_ANDROID_LIB_DIR}/nghttp3_static/libs/${QYVEX_PREBUILT_DIR}/libnghttp3_static.a
)