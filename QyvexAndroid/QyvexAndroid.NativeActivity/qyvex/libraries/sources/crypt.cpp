#include "../registry.hpp"
#include "include.hpp"

#include <cryptopp/md2.h>
#include <cryptopp/md5.h>
#include <cryptopp/ripemd.h>
#include <base64.hpp> // cryptopp's no workie well with unc
#include "../../../helpers/crypt/crypt.hpp"

static int cryptlib_base64encode(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    std::string s = luaL_checkstring(ls, 1);
    auto encoded = base64::to_base64(s);
    
    lua_pushstring(ls, encoded.c_str( ));
    return 1;
}

static int cryptlib_base64decode(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    std::string s = luaL_checkstring(ls, 1);
    auto decoded = base64::from_base64(s);
    
    lua_pushlstring(ls, decoded.c_str( ), decoded.size( ));
    return 1;
}

static int cryptlib_generatebytes(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto size = luaL_optinteger(ls, 1, 16);
    if (size < 0)
    {
        luaL_argerror(ls, 1, PH_O("'size' cannot be negative."));
    }
    
    if (size > 1024)
    {
        luaL_argerror(ls, 1, PH_O("'size' cannot exceed '1024'"));
    }
    
    std::string bytes = helpers::crypto::random_string(size);
    auto encoded = base64::to_base64(bytes);
    
    lua_pushlstring(ls, encoded.c_str( ), encoded.size( ));
    return 1;
}

static int cryptlib_generatekey(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto data = helpers::crypto::random_string(32);
    auto encoded = base64::to_base64(data);
    
    lua_pushlstring(ls, encoded.c_str( ), encoded.size( ));
    return 1;
}

static int cryptlib_random(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    const auto size = luaL_checkinteger(ls, 1);
    if (size < 0)
    {
        luaL_argerror(ls, 1, PH_O("'size' cannot be negative."));
    }
    
    if (size > 1024)
    {
        luaL_argerror(ls, 1, PH_O("'size' cannot exceed '1024'"));
    }
    
    auto data = helpers::crypto::random_string(size);

    lua_pushlstring(ls, data.c_str( ), data.size( ));
    return 1;
}

static int cryptlib_derive(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    std::string data = luaL_checkstring(ls, 1);
    const auto size = luaL_checkinteger(ls, 2);
    
    if (size < 0)
    {
        luaL_argerror(ls, 1, PH_O("'size' cannot be negative."));
    }
    
    if (size > 1024)
    {
        luaL_argerror(ls, 1, PH_O("'size' cannot exceed '1024'"));
    }
    
    auto alloc = (uint8_t*) operator new(size);
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA384> KDF;
    KDF.DeriveKey(alloc, size, 0, (uint8_t*)data.c_str( ), data.size( ), NULL, 0, 10000);
    
    lua_pushlstring(ls, (const char*)alloc, size);
    
    delete alloc;
    return 1;
}

static int cryptlib_hash(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    std::string s = luaL_checkstring(ls, 1);
    std::string algo = luaL_optstring(ls, 2, "sha256");
    
    std::string hashed{ };
    
    std::transform(algo.begin( ), algo.end( ), algo.begin( ), tolower);
    
    if (!helpers::crypto::str_to_hash.count(algo))
    {
        luaL_argerror(ls, 2, PH_O("Unsupported hash algorithm."));
    }
    
    auto hashalgo = helpers::crypto::str_to_hash[algo];
    
    switch (hashalgo)
    {
        case helpers::crypto::sha1:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA1>(s);
            break;
        case helpers::crypto::sha256:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA256>(s);
            break;
        case helpers::crypto::sha384:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA384>(s);
            break;
        case helpers::crypto::sha512:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA512>(s);
            break;
        case helpers::crypto::sha3_224:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA3_224>(s);
            break;
        case helpers::crypto::sha3_256:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA3_256>(s);
            break;
        case helpers::crypto::sha3_512:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::SHA3_512>(s);
            break;
        case helpers::crypto::md2:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::MD2>(s);
            break;
        case helpers::crypto::md5:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::MD5>(s);
            break;
        case helpers::crypto::ripemd128:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::RIPEMD128>(s);
            break;
        case helpers::crypto::ripemd160:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::RIPEMD160>(s);
            break;
        case helpers::crypto::ripemd256:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::RIPEMD256>(s);
            break;
        case helpers::crypto::ripemd320:
            hashed = helpers::crypto::hash_with_algo<CryptoPP::RIPEMD320>(s);
            break;
        
        default:
            luaL_argerror(ls, 2, PH_O("Unsupported hash algorithm."));
    }
    
    lua_pushlstring(ls, hashed.c_str( ), hashed.size( ));
    return 1;
}

// This is a mess, clean later
static int cryptlib_encrypt(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto plain_Cstr = luaL_checkstring(ls, 1);
    size_t key_Size;
    auto key_Cstr = luaL_checklstring(ls, 2, &key_Size);
    auto algo_Cstr = luaL_optstring(ls, 4, "aes-cbc");
    
    const auto size = 32;
    auto alloc = (uint8_t*) operator new(size);
    CryptoPP::PKCS5_PBKDF2_HMAC< CryptoPP::SHA384 > KDF;
    KDF.DeriveKey(alloc, size, 0, (uint8_t*)key_Cstr, key_Size, NULL, 0, 10000);
    
    auto key = std::string(reinterpret_cast<const char *>(alloc), size);
    
    bool iv_was_generated{ false };
    std::string IV{ };
    
    if ( lua_isnoneornil(ls, 3) )
    {
        IV = helpers::crypto::random_string(16);
        iv_was_generated = true;
    } 
    else
    {
        IV = lua_tostring(ls, 3);
        
        if ( IV.size( ) > 16 )
        {
            IV = IV.substr(0, 16);
        }
    }
    
    auto algo = std::string(algo_Cstr);
    std::transform(algo.begin( ), algo.end( ), algo.begin( ), tolower);
    
    if ( !helpers::crypto::str_to_crypt.count(algo) )
    {
        luaL_argerror(ls, 4, PH_O("Unsupported algorithm."));
    }
    
    auto plain = std::string(plain_Cstr);
    
    std::string result{ };
    auto c_algo = helpers::crypto::str_to_crypt[algo];
    
    switch ( c_algo )
    {
        case helpers::crypto::AES_CBC:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_CFB:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_CTR:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_OFB:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::OFB_Mode<CryptoPP::AES>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_GCM:
            result = helpers::crypto::encrypt_authenticated_with_algo<CryptoPP::GCM<CryptoPP::AES>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_EAX:
            result = helpers::crypto::encrypt_authenticated_with_algo<CryptoPP::EAX<CryptoPP::AES>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::BF_CBC:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::CBC_Mode<CryptoPP::Blowfish>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::BF_CFB:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::CFB_Mode<CryptoPP::Blowfish>::Encryption>(plain, key, IV);
            break;
         
        case helpers::crypto::BF_OFB:
            result = helpers::crypto::encrypt_with_algo<CryptoPP::OFB_Mode<CryptoPP::Blowfish>::Encryption>(plain, key, IV);
            break;
        
        default:
            luaL_argerror(ls, 4, PH_O("Unsupported algorithm"));
    }
    
    std::string encodedIV;
    if ( iv_was_generated )
    {
        // i v g e n : 5
        encodedIV = "ivgen";
        encodedIV += base64::to_base64(IV);
    }
    else
    {
        encodedIV = IV;
    }
    
    lua_pushlstring(ls, result.c_str( ), result.size( ));
    lua_pushlstring(ls, encodedIV.c_str( ), encodedIV.size( ));
    
    delete alloc;
    return 2;
}

// This is a mess clean later
static int cryptlib_decrypt(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    std::string plain = luaL_checkstring(ls, 1);
    
    size_t key_Size;
    auto key_Cstr = luaL_checklstring(ls, 2, &key_Size);
    
    const auto size = 32;
    auto alloc = (uint8_t*) operator new(size);
    CryptoPP::PKCS5_PBKDF2_HMAC< CryptoPP::SHA384 > KDF;
    KDF.DeriveKey(alloc, size, 0, (uint8_t*)key_Cstr, key_Size, NULL, 0, 10000);
    
    auto key = std::string(reinterpret_cast<const char *>(alloc), size);
    
    // add cross compatibility for custom funcs and this cuz unc
    std::string IV_encoded = luaL_checkstring(ls, 3);
    std::string IV;
    
    if ( IV_encoded.find("ivgen") != std::string::npos )
    {
        IV = base64::from_base64(IV_encoded.substr(5));
    }
    else
    {
        if ( IV_encoded.size( ) > 16 )
        {
            IV = IV_encoded.substr(0, 16);
        }
        else
        {
            IV = IV_encoded;
        }
    }
    //
    std::string algo = luaL_checkstring(ls, 4);
    
    std::transform(algo.begin( ), algo.end( ), algo.begin( ), tolower);
    
    if ( !helpers::crypto::str_to_crypt.count(algo) )
    {
        luaL_argerror(ls, 4, "Unsupported algorithm.");
    }
    
    std::string result{ };
    auto c_algo = helpers::crypto::str_to_crypt[algo];
    
    switch (c_algo)
    {
        case helpers::crypto::AES_CBC:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_CFB:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::CBC_Mode<CryptoPP::AES>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_CTR:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::CTR_Mode<CryptoPP::AES>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_OFB:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::OFB_Mode<CryptoPP::AES>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_GCM:
            result = helpers::crypto::decrypt_authenticated_with_algo<CryptoPP::GCM<CryptoPP::AES>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::AES_EAX:
            result = helpers::crypto::decrypt_authenticated_with_algo<CryptoPP::EAX<CryptoPP::AES>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::BF_CBC:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::CBC_Mode<CryptoPP::Blowfish>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::BF_CFB:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::CFB_Mode<CryptoPP::Blowfish>::Decryption>(plain, key, IV);
            break;
         
        case helpers::crypto::BF_OFB:
            result = helpers::crypto::decrypt_with_algo<CryptoPP::OFB_Mode<CryptoPP::Blowfish>::Decryption>(plain, key, IV);
            break;
        
        default:
            luaL_argerror(ls, 4, "Unsupported algorithm");
    }
    
    lua_pushlstring(ls, result.c_str( ), result.size( ));
    delete alloc;
    return 1;
}

static int lz4_compress(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    size_t str_sz{ };
    const char* s = luaL_checklstring(ls, 1, &str_sz);
    
    auto data = std::string(s, str_sz);
    auto compressed = helpers::crypto::lz4_compress(data);
    
    lua_pushlstring(ls, compressed.c_str( ), compressed.size( ));
    return 1;
}

static int lz4_decompress(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    size_t str_sz{ };
    const char* s = luaL_checklstring(ls, 1, &str_sz);
    auto size = luaL_checkinteger(ls, 2);
    
    auto data = std::string(s, str_sz);
    auto decompressed = helpers::crypto::lz4_decompress(data, size);
    
    lua_pushlstring(ls, decompressed.c_str( ), decompressed.size( ));
    return 1;
}

auto crypt(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, lz4_compress, PH_O("lz4compress"));
        add_member(ls, lz4_decompress, PH_O("lz4decompress"));
        
        add_member(ls, cryptlib_base64encode, PH_O("base64encode"));
        add_member(ls, cryptlib_base64decode, PH_O("base64decode"));

        make_alias(ls, PH_O("base64encode"), { PH_O("base64_encode") });
        make_alias(ls, PH_O("base64decode"), { PH_O("base64_decode") });
    });

    make_lib(ls, PH_O("base64"), [=]( ) {
        make_alias(ls, PH_O("base64encode"), { PH_O("encode") }, false);
        make_alias(ls, PH_O("base64decode"), { PH_O("decode") }, false);
    });

    make_lib(ls, PH_O("crypt"), [=]( ) {
        add_member(ls, cryptlib_generatebytes, PH_O("generatebytes"));
        add_member(ls, cryptlib_generatekey, PH_O("generatekey"));
        
        add_member(ls, cryptlib_random, PH_O("random"));
        add_member(ls, cryptlib_derive, PH_O("derive"));
        
        add_member(ls, cryptlib_hash, PH_O("hash"));
        add_member(ls, cryptlib_encrypt, PH_O("encrypt"));
        add_member(ls, cryptlib_decrypt, PH_O("decrypt"));
        
        make_lib(ls, PH_O("custom"), [=]( ) {
            add_member(ls, cryptlib_encrypt, PH_O("encrypt"));
            add_member(ls, cryptlib_decrypt, PH_O("decrypt"));
        }, false);
        
        lua_getglobal(ls, PH_O("base64"));
        lua_setfield(ls, -2, PH_O("base64"));
        
        make_alias(ls, PH_O("base64encode"), { PH_O("base64encode"), PH_O("base64_encode") }, false);
        make_alias(ls, PH_O("base64decode"), { PH_O("base64decode"), PH_O("base64_decode") }, false);
    });
}