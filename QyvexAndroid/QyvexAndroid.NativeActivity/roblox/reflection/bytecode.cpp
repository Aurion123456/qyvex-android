#include "bytecode.hpp"

#include "../update.hpp"
#include "functions.hpp"
#include "oxorany/oxorany_include.h"
#include <logcat.hpp>
#include <xxhash/xxhash.h>
#include <zstd/zstd.h>

namespace {
    // 2.750.0.2046 container constants (encryption.h mirrors these).
    constexpr std::size_t kBytecodeHeaderSize = 8;
    constexpr std::size_t kBytecodeMinSize = kBytecodeHeaderSize + 1;
    constexpr int kMaxDecompressedSize = 64 * 1024 * 1024;

    auto script_buffer(rbx::reflection::instances::Instance_t* script) -> rbx::reflection::bytecode::protected_string_t*
    {
        const auto uscr = script->cast<int64_t>();
        if (script->isA(PH_O("Script")))
            return reinterpret_cast<rbx::reflection::bytecode::protected_string_t*>(uscr + rbx::update::offsets::script_source);
        if (script->isA(PH_O("LocalScript")))
            return reinterpret_cast<rbx::reflection::bytecode::protected_string_t*>(uscr + rbx::update::offsets::localscript_source);
        if (script->isA(PH_O("ModuleScript")))
            return reinterpret_cast<rbx::reflection::bytecode::protected_string_t*>(uscr + rbx::update::offsets::modulescript_source);
        return nullptr;
    }
}

auto rbx::reflection::bytecode::decompress_bytecode(const std::string& code) -> std::optional< std::string >
{
    if (code.size() < kBytecodeMinSize)
        return std::nullopt;

    std::string ss = code;

    static const char kBytecodeMagic[ ] = "RSB1";
    static const unsigned int kBytecodeHashSeed = 42;
    static const unsigned int kBytecodeHashMultiplier = 41;

    char hb[4];
    std::memcpy(hb, &ss[0], 4);

    for (std::size_t i = 0; i < 4; ++i)
    {
        hb[i] = (hb[i] ^ kBytecodeMagic[i]) - kBytecodeHashMultiplier * i;
    }

    for (std::size_t i = 0; i < ss.size(); ++i)
    {
        ss[i] ^= i * kBytecodeHashMultiplier + hb[i & 3];
    }

    unsigned int hash;
    std::memcpy(&hash, hb, 4);

    const auto rehash = XXH32(&ss[0], ss.size( ), kBytecodeHashSeed);

    if (rehash != hash)
    {
        LOGE(PH_O("Unmatching hashes. hash 1: %i, hash 2: %i"), hash, rehash);
        return std::nullopt;
    }

    int decompressed_size;
    std::memcpy(&decompressed_size, &ss[4], 4);
    if (decompressed_size <= 0 || decompressed_size > kMaxDecompressedSize)
    {
        LOGE(PH_O("Refusing bytecode with invalid decompressed size %i"), decompressed_size);
        return std::nullopt;
    }

    std::vector<std::uint8_t> decompressed(static_cast<std::size_t>(decompressed_size));
    const auto res = ZSTD_decompress(decompressed.data(), decompressed.size(), &ss[kBytecodeHeaderSize], ss.size() - kBytecodeHeaderSize);
    if (ZSTD_isError(res) || static_cast<int>(res) != decompressed_size)
    {
        LOGE(PH_O("ZSTD decompress failed: %s"), ZSTD_getErrorName(res));
        return std::nullopt;
    }

    return std::string(decompressed.begin( ), decompressed.end( ));
}

auto rbx::reflection::bytecode::get_script_source(instances::Instance_t* script) -> std::optional< std::string >
{
    if (!script || !script->isA(PH_O("LuaSourceContainer"))) return std::nullopt;

    // 2.750.0.2046: Script/LocalScript Source = 0x160, ModuleScript Source = 0x108.
    const auto buffer = script_buffer(script);
    if (!buffer)
        return std::nullopt;

    /*
    const auto scriptid = reinterpret_cast<std::string*>(uscr + update::offsets::script_id);
    if (functions::getscriptidtype(scriptid) == 2)
        buffer = reinterpret_cast<protected_string_t*>(uscr + update::offsets::cached_remote_source);
    */
    if (buffer->source)
    {
        const std::string result = buffer->source->str;
        return result;
    }
    else
    {
        return std::nullopt;
    }
}

auto rbx::reflection::bytecode::get_script_bytecode(instances::Instance_t* script) -> std::optional< std::string >
{
    if (!script || !script->isA(PH_O("LuaSourceContainer"))) return std::nullopt;

    // 2.750.0.2046: Script/LocalScript Source = 0x160, ModuleScript Source = 0x108.
    const auto buffer = script_buffer(script);
    if (!buffer)
        return std::nullopt;

    /*
    const auto scriptid = reinterpret_cast<std::string*>(uscr + update::offsets::script_id);
    if (functions::getscriptidtype(scriptid) == 2)
        buffer = reinterpret_cast<protected_string_t*>(uscr + update::offsets::cached_remote_source);
    */
    if (buffer->bytecode)
    {
        const std::string result = buffer->bytecode->str;
        return result;
    }
    else
    {
        return std::nullopt;
    }
}
