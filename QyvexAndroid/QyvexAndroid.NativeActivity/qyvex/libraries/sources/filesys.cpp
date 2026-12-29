#include "include.hpp"
#include "../registry.hpp"

#include "../../../managers/files/files.hpp"
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>
#include <config.hpp>
#include "../../script_execution.hpp"
#include "../../scheduler/scheduler.hpp"
#include "../../yielding.hpp"

// Gets first argument and assumes it is a file path.
std::string header_get_file_path(lua_State* ls, bool check_ext = true)
{
    size_t filenameCSize;
    auto filenameCstr = luaL_checklstring(ls, 1, &filenameCSize);
    
    auto filename = std::string(filenameCstr, filenameCSize);
    if ( const auto ret_code = managers::files::is_valid_path(filename); ret_code != managers::files::Ok )
    {
        if ( ret_code == managers::files::Blacklisted_ext && check_ext )
        {
            luaL_argerror(ls, 1, PH_O("Path contains a blacklisted extension."));
        }
        
        if ( ret_code == managers::files::Invalid_path )
        {
            luaL_argerror(ls, 1, PH_O("Path is invalid."));
        }
        
        if (check_ext)
        {
            luaL_error(ls, "%s", PH_O("What the ####. This isn't supposed to happen."));
        }
    }
    
    std::string file_path = managers::files::get_workspace_path( ) + "/" + filename;
    
    return file_path;
}

static int readfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    const auto [result_contents, ret_code] = managers::files::read_file(file_path);
    if (ret_code != managers::files::Ok)
    {
        if (ret_code == managers::files::No_Exist)
        {
            luaL_argerror(ls, 1, PH_O("File or Path does not exist."));
        }
        
        if (ret_code == managers::files::Cant_Open)
        {
            luaL_argerror(ls, 1, PH_O("Cant open file."));
        }
    }
    
    lua_pushlstring(ls, result_contents.c_str( ), result_contents.size( ));
    return 1;
}

static int readfileasync(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    return qyvex::yielding::begin_yield(ls, [file_path]( ) -> qyvex::yielding::yielded_t
    {
        const auto [result_contents, ret_code] = managers::files::read_file(file_path);
        if (ret_code != managers::files::Ok)
        {
            if (ret_code == managers::files::No_Exist)
            {
                return ([](lua_State* ls) -> int
                {
                    qyvex::yielding::resume_error(ls, PH_O("File or Path does not exist."));
                });
            }
            
            if (ret_code == managers::files::Cant_Open)
            {
                return ([](lua_State* ls) -> int
                {
                    qyvex::yielding::resume_error(ls, PH_O("Cant open file."));
                });
            }
        }
        
        return ([contents = result_contents](lua_State* ls)
        {
            lua_pushlstring(ls, contents.c_str( ), contents.size( ));
            return 1;
        });
    });
}

static int writefile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    size_t contentsCSize;
    auto contentsCstr = luaL_checklstring(ls, 2, &contentsCSize);
    
    auto contents = std::string(contentsCstr, contentsCSize);
    
    managers::files::create_directories(file_path);
    if ( const auto ret_code = managers::files::write_file(file_path, contents); ret_code != managers::files::Ok )
    {
        if (ret_code == managers::files::Cant_Open)
        {
            luaL_argerror(ls, 1, PH_O("Cant open file."));
        }
    }
    
    return 0;
}

static int writefileasync(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    size_t contentsCSize;
    auto contentsCstr = luaL_checklstring(ls, 2, &contentsCSize);
    
    auto contents = std::string(contentsCstr, contentsCSize);
    
    return qyvex::yielding::begin_yield(ls, [file_path, contents]( ) -> qyvex::yielding::yielded_t
    {
        managers::files::create_directories(file_path);
        if ( const auto ret_code = managers::files::write_file(file_path, contents); ret_code != managers::files::Ok )
        {
            if (ret_code == managers::files::Cant_Open)
            {
                return ([](lua_State* ls)
                    {
                        qyvex::yielding::resume_error(ls, PH_O("Cant open file."));
                        return 0;
                    });
            }
        }
        
        return ([](lua_State* ls)
        {
            return 0;
        });
    });
}

static int appendfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    size_t contentsCSize;
    auto contentsCstr = luaL_checklstring(ls, 2, &contentsCSize);
    
    auto contents = std::string(contentsCstr, contentsCSize);
    
    managers::files::create_directories(file_path);
    if ( const auto ret_code = managers::files::append_file(file_path, contents); ret_code != managers::files::Ok )
    {
        if (ret_code == managers::files::Cant_Open)
        {
            luaL_argerror(ls, 1, PH_O("Cant open file."));
        }
    }
    
    return 0;
}

static int appendfileasync(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    size_t contentsCSize;
    auto contentsCstr = luaL_checklstring(ls, 2, &contentsCSize);
    
    auto contents = std::string(contentsCstr, contentsCSize);
    
    return qyvex::yielding::begin_yield(ls, [file_path, contents]( ) -> qyvex::yielding::yielded_t
    {
        managers::files::create_directories(file_path);
        if ( const auto ret_code = managers::files::append_file(file_path, contents); ret_code != managers::files::Ok )
        {
            if (ret_code == managers::files::Cant_Open)
            {
                return ([](lua_State* ls)
                    {
                        qyvex::yielding::resume_error(ls, PH_O("Cant open file."));
                        return 0;
                    });
            }
        }
        
        return ([](lua_State* ls)
        {
            return 0;
        });
    });
}

static int listfiles(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    auto file_list = managers::files::list_files(file_path);
    
    int index = 0;
    lua_newtable(ls);
    for ( const auto& file : file_list )
    {
        lua_pushlstring(ls, file.data( ), file.size( ));
        lua_rawseti(ls, -2, ++index);
    }
    
    return 1;
}

static int isfolder(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls, false);
    
    lua_pushboolean(ls, managers::files::is_directory(file_path));
    return 1;
}

static int isfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls, false);
    
    lua_pushboolean(ls, managers::files::is_regular_file(file_path));
    return 1;
}

static int makefolder(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    file_path += "/";
    
    managers::files::create_directories(file_path);
    return 0;
}

static int delfolder(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    managers::files::remove_directory(file_path);
    return 0;
}

static int delfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    managers::files::remove_file(file_path);
    return 0;
}

static int loadfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    std::string chunkname = lua_isstring(ls, 2) ? lua_tostring(ls, 2) : file_path.c_str( );
    
    const auto [contents, ret_code] = managers::files::read_file(file_path);
    if (ret_code != managers::files::Ok)
    {
        if (ret_code == managers::files::No_Exist)
        {
            luaL_argerror(ls, 1, PH_O("File or Path does not exist."));
        }
        
        if (ret_code == managers::files::Cant_Open)
        {
            luaL_argerror(ls, 1, PH_O("Cant open file."));
        }
    }
    
    auto bytecode = qyvex::script_execution::compile_script(contents);
    const auto [error_raised, error] = qyvex::script_execution::load_bytecode(ls, bytecode, chunkname, false);
    if ( error_raised )
    {
        lua_pushnil(ls);
        lua_pushstring(ls, error);
        return 2;
    }
    
    return 1;
}

static int loadfileasync(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    std::string chunkname = lua_isstring(ls, 2) ? lua_tostring(ls, 2) : file_path.c_str( );
    
    return qyvex::yielding::begin_yield(ls, [file_path, chunkname]( ) -> qyvex::yielding::yielded_t
    {
        const auto [contents, ret_code] = managers::files::read_file(file_path);
        if (ret_code != managers::files::Ok)
        {
            if (ret_code == managers::files::No_Exist)
            {
                return ([](lua_State* ls)
                    {
                        qyvex::yielding::resume_error(ls, PH_O("File or Path does not exist."));
                        return 0;
                    });
            }
            
            if (ret_code == managers::files::Cant_Open)
            {
                return ([](lua_State* ls)
                    {
                        qyvex::yielding::resume_error(ls, PH_O("Cant open file."));
                        return 0;
                    });
            }
        }
        
        auto bytecode = qyvex::script_execution::compile_script(contents);
        return ([bytecode, chunkname](lua_State* ls)
        {
            const auto [error_raised, error] = qyvex::script_execution::load_bytecode(ls, bytecode, chunkname, false);
            if ( error_raised )
            {
                lua_pushnil(ls);
                lua_pushstring(ls, error);
                return 2;
            }
            
            return 1;
        });
    });
}

static int dofile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = header_get_file_path(ls);
    
    const auto [contents, ret_code] = managers::files::read_file(file_path);
    if (ret_code != managers::files::Ok)
    {
        if (ret_code == managers::files::No_Exist)
        {
            luaL_argerror(ls, 1, PH_O("File or Path does not exist."));
        }
        
        if (ret_code == managers::files::Cant_Open)
        {
            luaL_argerror(ls, 1, PH_O("Cant open file."));
        }
    }
    
    qyvex::g_Scheduler->schedule( contents );
    return 0;
}

static int getcustomasset(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    // we dont use header_get_file_path as we need filename thrice 
    size_t filenameCSize;
    auto filenameCstr = luaL_checklstring(ls, 1, &filenameCSize);
    
    auto filename = std::string(filenameCstr, filenameCSize);
    if ( const auto ret_code = managers::files::is_valid_path(filename); ret_code != managers::files::Ok )
    {
        if (ret_code == managers::files::Blacklisted_ext)
        {
            luaL_argerror(ls, 1, PH_O("Path contains a blacklisted extension."));
        }
        
        if (ret_code == managers::files::Invalid_path)
        {
            luaL_argerror(ls, 1, PH_O("Path is invalid."));
        }
    }
    
    const auto file_path = managers::files::get_workspace_path( ) + "/" + filename;
    const auto file_asset_path = managers::files::get_asset_path( ) + "/" + filename;
    managers::files::create_directories(file_asset_path);
    
    if ( managers::files::copy_file(file_path, file_asset_path) != managers::files::Ok )
    {
        lua_pushstring(ls, PH_O("-- Failed to get custom asset."));
        return 1;
    }
    
    auto rbxasset_path = std::string("rbxasset://" + std::string(config::agent) + "/");
    rbxasset_path += filename;
    
    lua_pushstring(ls, rbxasset_path.c_str( ));
    return 1;
}

static int writecustomasset(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    size_t filenameCSize;
    auto filenameCstr = luaL_checklstring(ls, 1, &filenameCSize);
    
    auto filename = std::string(filenameCstr, filenameCSize);
    if ( const auto ret_code = managers::files::is_valid_path(filename); ret_code != managers::files::Ok )
    {
        if (ret_code == managers::files::Blacklisted_ext)
        {
            luaL_argerror(ls, 1, PH_O("Path contains a blacklisted extension."));
        }
        
        if (ret_code == managers::files::Invalid_path)
        {
            luaL_argerror(ls, 1, PH_O("Path is invalid."));
        }
    }
    
    auto file_asset_path = managers::files::get_asset_path( ) + "/" + filename;
    
    size_t contentsCSize;
    auto contentsCstr = luaL_checklstring(ls, 2, &contentsCSize);
    
    auto contents = std::string(contentsCstr, contentsCSize);
    
    managers::files::create_directories(file_asset_path);
    if ( const auto ret_code = managers::files::write_file(file_asset_path, contents); ret_code != managers::files::Ok )
    {
        if (ret_code == managers::files::Cant_Open)
        {
            luaL_argerror(ls, 1, PH_O("Cant open file."));
        }
    }
    
    auto rbxasset_path = std::string("rbxasset://" + std::string(config::agent) + "/");
    rbxasset_path += filename;
    
    lua_pushstring(ls, rbxasset_path.c_str( ));
    return 1;
}

static int iscustomasset(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    size_t filenameCSize;
    auto filenameCstr = luaL_checklstring(ls, 1, &filenameCSize);
    
    auto filename = std::string(filenameCstr, filenameCSize);
    if ( const auto ret_code = managers::files::is_valid_path(filename); ret_code != managers::files::Ok )
    {
        if (ret_code == managers::files::Blacklisted_ext)
        {
            luaL_argerror(ls, 1, PH_O("Path contains a blacklisted extension."));
        }
        
        if (ret_code == managers::files::Invalid_path)
        {
            luaL_argerror(ls, 1, PH_O("Path is invalid."));
        }
    }
    
    auto file_asset_path = managers::files::get_asset_path( ) + "/" + filename;
    lua_pushboolean(ls, managers::files::is_regular_file(file_asset_path));
    return 1;
}

auto filesys(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, nullptr, [=]( ) {
        add_member(ls, readfile, PH_O("readfile"));
        add_member(ls, writefile, PH_O("writefile"));
        add_member(ls, appendfile, PH_O("appendfile"));
        
        add_member(ls, readfileasync, PH_O("readfileasync"));
        add_member(ls, writefileasync, PH_O("writefileasync"));
        add_member(ls, appendfileasync, PH_O("appendfileasync"));
        
        add_member(ls, listfiles, PH_O("listfiles"));
        
        add_member(ls, isfolder, PH_O("isfolder"));
        add_member(ls, isfile, PH_O("isfile"));
        
        add_member(ls, makefolder, PH_O("makefolder"));
        add_member(ls, delfolder, PH_O("delfolder"));
        add_member(ls, delfile, PH_O("delfile"));
        
        add_member(ls, loadfile, PH_O("loadfile"));
        add_member(ls, loadfileasync, PH_O("loadfileasync"));
        add_member(ls, dofile, PH_O("dofile"));
        
        add_member(ls, getcustomasset, PH_O("getcustomasset"));
        add_member(ls, writecustomasset, PH_O("writecustomasset"));
        add_member(ls, iscustomasset, PH_O("iscustomasset"));
        
        make_alias(ls, PH_O("dofile"), { PH_O("runfile") });
        make_alias(ls, PH_O("getcustomasset"), { PH_O("getsynasset") });
    });
}