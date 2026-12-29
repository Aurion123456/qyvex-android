#include "crypt.hpp"

#include <random>
#include <lz4/lz4.h>

auto helpers::crypto::random_integer(int min, int max) -> int
{
    std::random_device rd;
    std::mt19937 eng(rd( ));
    std::uniform_int_distribution<std::intptr_t> distr(min, max);
    return distr(eng);
}

auto helpers::crypto::random_string(size_t length) -> std::string
{
    const auto randchar = [=]( ) -> char {
        std::string charSet = ("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
        const auto maxIndex = charSet.size( ) - 1;
        return charSet.at(random_integer(1, 200000) % maxIndex);
    };
    
    std::string str(length, 0);
    std::generate_n(str.begin( ), length, randchar);
    return str;
}

auto helpers::crypto::base64_encode(const std::string& data) -> std::string
{/*
    std::string encoded;

    CryptoPP::StringSource ss(data, inLen, true,
        new CryptoPP::Base64Encoder(
            new CryptoPP::StringSink(encoded)
        ));
    */
    auto encoded = base64::to_base64(data);
    return encoded;
}

auto helpers::crypto::base64_decode(const std::string& data) -> std::string
{/*
    std::string decoded;
    CryptoPP::StringSource ss(data, true,
        new CryptoPP::Base64Decoder(
            new CryptoPP::StringSink(decoded)
        ));
    */
    auto decoded = base64::from_base64(data);
    return decoded;
}

std::string helpers::crypto::lz4_compress(const std::string& data)
{
    std::string compressed;
    compressed.resize(LZ4_compressBound(data.length( )));
    
    auto compressed_size = LZ4_compress_default(data.c_str( ), compressed.data( ), data.size( ), compressed.length( ));
    
    compressed.resize(compressed_size);
    return compressed;
}

std::string helpers::crypto::lz4_decompress(const std::string& data, int size)
{
    std::string decompressed;
    decompressed.resize(size);
    
    auto decompressed_size = LZ4_decompress_safe(data.c_str( ), decompressed.data( ), data.size( ), size);
    
    decompressed.resize(decompressed_size);
    return decompressed;
}