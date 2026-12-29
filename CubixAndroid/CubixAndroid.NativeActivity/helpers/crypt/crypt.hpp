#pragma once

#include <string>
#include <map>
#include <base64.hpp>

#include <cryptopp/aes.h>
#include <cryptopp/rsa.h>
#include <cryptopp/gcm.h>
#include <cryptopp/eax.h>
#include <cryptopp/md2.h>
#include <cryptopp/md5.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/osrng.h>
#include <cryptopp/hex.h>
#include <cryptopp/pssr.h>
#include <cryptopp/base64.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/serpent.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/blowfish.h>
#include <cryptopp/modes.h>

namespace helpers::crypto {
    enum crypts
    {
        //AES
        AES_CBC,
        AES_CFB,
        AES_CTR,
        AES_OFB,
        AES_GCM,
        AES_EAX,
    
        //Blowfish
        BF_CBC,
        BF_CFB,
        BF_OFB
    };
    
    auto random_integer(int min, int max) -> int;
    auto random_string(size_t len) -> std::string;
    
    auto base64_encode(const std::string& data) -> std::string;
    auto base64_decode(const std::string& data) -> std::string;
    
    auto lz4_compress(const std::string& data) -> std::string;
    auto lz4_decompress(const std::string& data, int size) -> std::string;
    
    template<typename T>
    static auto hash_with_algo(const std::string& input) -> std::string
    {
        T hash;
        std::string digest;
        
        CryptoPP::StringSource ss(input, true,
            new CryptoPP::HashFilter(hash,
                new CryptoPP::HexEncoder(
                    new CryptoPP::StringSink(digest), false
                )
            )
        );
        
        return digest;
    }
    
    template<typename T> 
    static auto encrypt_with_algo(const std::string& data, const std::string& key, const std::string& IV) -> std::string
    {
        try
        {
            std::string encrypted;
            
            T encryptor;
            encryptor.SetKeyWithIV((uint8_t*)key.c_str( ), key.size( ), (uint8_t*)IV.c_str( ), IV.length( ));
            
            CryptoPP::StringSource ss(data, true,
                new CryptoPP::StreamTransformationFilter(encryptor,
                    new CryptoPP::StringSink(encrypted)
                )
            );
            
            return base64_encode(encrypted);
        }
        catch (CryptoPP::Exception& e)
        {
            //LOGE("%s", e.what( ));
            return e.what( );
        }
    }
    
    template<typename T>
    static auto encrypt_authenticated_with_algo(const std::string& data, const std::string& key, const std::string& IV) -> std::string
    {
        try
        {
            std::string encrypted;
            
            T encryptor;
            encryptor.SetKeyWithIV((uint8_t*)key.c_str( ), key.size( ), (uint8_t*)IV.c_str( ), IV.length( ));
            
            CryptoPP::AuthenticatedEncryptionFilter aef(encryptor,
                new CryptoPP::StringSink(encrypted)
            );
            
            aef.Put((const uint8_t*)data.data( ), data.size( ));
            aef.MessageEnd( );
            
            return base64_encode(encrypted);
        }
        catch (CryptoPP::Exception& e)
        {
            //LOGE("%s", e.what( ));
            return e.what( );
        }
    }
    
    template<typename T>
    static auto decrypt_with_algo(const std::string& cipherText, const std::string& key, const std::string& IV) -> std::string
    {
        try
        {
            std::string decrypted;
            
            T decryptor;
            decryptor.SetKeyWithIV((uint8_t*)key.c_str( ), key.size( ), (uint8_t*)IV.c_str( ), IV.size( ));
            
            const auto base = base64_decode(cipherText);
            
            CryptoPP::StringSource ss(base, true,
                new CryptoPP::StreamTransformationFilter(decryptor,
                    new CryptoPP::StringSink(decrypted)
                )
            );
            
            return decrypted;
        }
        catch (CryptoPP::Exception& e)
        {
            //LOGE("%s", e.what( ));
            return e.what( );
        }
    }
    
    template<typename T>
    static auto decrypt_authenticated_with_algo(const std::string& cipherText, const std::string& key, const std::string& IV) -> std::string
    {
        try
        {
            std::string decrypted;
    
            T decryptor;
            decryptor.SetKeyWithIV((uint8_t*)key.c_str( ), key.size( ), (uint8_t*)IV.c_str( ), IV.size( ));
    
            const auto Base = base64_decode(cipherText);
    
            CryptoPP::AuthenticatedDecryptionFilter adf(decryptor,
                new CryptoPP::StringSink(decrypted)
            );
    
            adf.Put((const uint8_t*)Base.data( ), Base.size( ));
            adf.MessageEnd( );
    
            return decrypted;
        }
        catch (CryptoPP::Exception& e)
        {
            //LOGE("%s", e.what( ));
            return e.what( );
        }
    }
    
    enum hashes
    {
        //ScriptWare Hashes
        sha1,
        sha256,
        sha384,
        sha512,
        sha3_224,
        sha3_256,
        sha3_512,
        md2,
        md5,
        ripemd128,
        ripemd160,
        ripemd256,
        ripemd320
    };

    static std::map<std::string, hashes> str_to_hash = {
        {"sha1", sha1},
        {"sha256", sha256},
        {"sha384", sha384},
        {"sha512", sha512},

        {"sha3-224", sha3_224},
        {"sha3-256", sha3_256},
        {"sha3-512", sha3_512},

        {"md2", md2},
        {"md5", md5},

        {"ripemd128", ripemd128},
        {"ripemd160", ripemd160},
        {"ripemd256", ripemd256},
        {"ripemd320", ripemd320}
    };
    
    static std::map<std::string, crypts> str_to_crypt = {
        //AES
        { "aes-cbc", AES_CBC },
        { "aes_cbc", AES_CBC },
    
        { "aes-cfb", AES_CFB },
        { "aes_cfb", AES_CFB },
    
        { "aes-ctr", AES_CTR },
        { "aes_ctr", AES_CTR },
    
        { "aes-ofb", AES_OFB },
        { "aes_ofb", AES_OFB },
    
        { "aes-gcm", AES_GCM },
        { "aes_gcm", AES_GCM },
    
        { "aes-eax", AES_EAX },
        { "aes_eax", AES_EAX },
        
        { "cbc", AES_CBC },
        
        { "cfb", AES_CFB },
    
        { "ctr", AES_CTR },
        
        { "ofb", AES_OFB },
    
        { "gcm", AES_GCM },
        
        { "eax", AES_EAX },
    
        //Blowfish
        { "blowfish-cbc", BF_CBC },
        { "blowfish_cbc", BF_CBC },
        { "bf-cbc", BF_CBC },
        { "bf_cbc", BF_CBC },
    
        { "blowfish-cfb", BF_CFB },
        { "blowfish_cfb", BF_CFB },
        { "bf-cfb", BF_CFB },
        { "bf_cfb", BF_CFB },
    
        { "blowfish-ofb", BF_OFB },
        { "blowfish_ofb", BF_OFB },
        { "bf-ofb", BF_OFB },
        { "bf_ofb", BF_OFB },
    };
}