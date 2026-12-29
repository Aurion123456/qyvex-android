#include "include.hpp"
#include "../registry.hpp"

#include "../../scheduler/scheduler.hpp"
#include "../../../helpers/jni/jni.hpp"
#include "lapi.h"
#include "../../../managers/files/files.hpp"
#include <logcat.hpp>
#include <oxorany/oxorany_include.h>
#include <config.hpp>
#include "../../script_execution.hpp"
#include "../../../roblox/reflection/instances.hpp"

auto GetObjects(lua_State* ls) -> int
{
    LOG_FUNC_CALL( );
    
    luaL_checktype(ls, 1, LUA_TUSERDATA);
    luaL_checktype(ls, 2, LUA_TSTRING);
    
    if (!rbx::reflection::instances::get_service<rbx::reflection::instances::Instance_t**>(ls, PH_O("InsertService")))
    {
        luaL_error(ls, "%s", PH_O("Failed to Get InsertService!"));
    }
    
    lua_getfield(ls, -1, PH_O("LoadLocalAsset"));
    {
        lua_pushvalue(ls, -2);
        lua_pushvalue(ls, 2);
    }
    if (lua_pcall(ls, 2, 1, 0) && lua_type(ls, -1) == LUA_TSTRING)
    { // error happened
        luaL_error(ls, PH_O("GetObjects error: %s"), lua_tostring(ls, -1));
    }
    
    lua_newtable(ls);
    {
        lua_pushvalue(ls, -2);
        lua_rawseti(ls, -2, 1);
    }
    return 1;
}

static int identifyexecutor(lua_State* ls)
{
    LOG_FUNC_CALL( );

    lua_pushstring(ls, config::agent);
    lua_pushstring(ls, config::version);

    return 2;
}

static int is_debug(lua_State* ls)
{
#ifndef NDEBUG
    lua_pushboolean(ls, true);
#else
    lua_pushboolean(ls, false);
#endif

    return 1;
}

auto schedule_script(lua_State* ls) -> int
{
    LOG_FUNC_CALL();

    size_t script_size;
    const auto script_cstr = luaL_checklstring(ls, 1, &script_size);
    
    auto script = std::string(script_cstr, script_size);
    LOGD("We are scheduling from lua a script of size %iu", script.size());

    qyvex::g_Scheduler->schedule( script );
    
    return 0;
}

// Reimplementation of the file system library but for scripts path.
std::string get_file_path(lua_State* ls, bool check_ext = true)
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
    
    std::string prefix = "";
    int pos;
    if (filename.compare(0, 9, "workspace") == 0)
    {
        pos = 10;
        prefix = managers::files::get_workspace_path();
    }
    else if (filename.compare(0, 8, "autoexec") == 0)
    {
        pos = 9;
        prefix = managers::files::get_autoexec_path();
    }
    else if (filename.compare(0, 7, "scripts") == 0)
    {
        pos = 8;
        prefix = managers::files::get_scripts_path();
    }
    else
    {
        pos = 0;
        prefix = managers::files::get_workspace_path();
    }
    
    filename = filename.substr(pos); // remove the dir so "scripts/h" -> "h"
    std::string file_path = prefix + "/" + filename;
    
    return file_path;
}

static int readfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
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

static int writefile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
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

static int appendfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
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

static int listfiles(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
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
    
    auto file_path = get_file_path(ls, false);
    
    lua_pushboolean(ls, managers::files::is_directory(file_path));
    return 1;
}

static int isfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls, false);
    
    lua_pushboolean(ls, managers::files::is_regular_file(file_path));
    return 1;
}

static int makefolder(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    file_path += "/";
    
    managers::files::create_directories(file_path);
    return 0;
}

static int delfolder(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
    managers::files::remove_directory(file_path);
    return 0;
}

static int delfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
    managers::files::remove_file(file_path);
    return 0;
}

static int loadfile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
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

static int dofile(lua_State* ls)
{
    LOG_FUNC_CALL( );
    
    auto file_path = get_file_path(ls);
    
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

auto qyvex_lib(lua_State* ls) -> void
{
    LOG_FUNC_CALL( );
    
    using namespace qyvex::libraries;
    
    make_lib(ls, PH_O("qyvex"), [=]( ) {
        add_member(ls, schedule_script, PH_O("schedule_script"));
        add_member(ls, is_debug, PH_O("is_debug"));
        
        lua_pushboolean(ls, true);
        lua_setfield(ls, -2, PH_O("__ANDROID"));
        
        make_lib(ls, PH_O("files"), [=]( ) {
            add_member(ls, readfile, PH_O("readfile"));
            add_member(ls, writefile, PH_O("writefile"));
            add_member(ls, appendfile, PH_O("appendfile"));
            
            add_member(ls, listfiles, PH_O("listfiles"));
            
            add_member(ls, isfolder, PH_O("isfolder"));
            add_member(ls, isfile, PH_O("isfile"));
            
            add_member(ls, makefolder, PH_O("makefolder"));
            add_member(ls, delfolder, PH_O("delfolder"));
            add_member(ls, delfile, PH_O("delfile"));
            
            add_member(ls, loadfile, PH_O("loadfile"));
            add_member(ls, dofile, PH_O("dofile"));
        }, false);
    });
    
    make_lib(ls, nullptr, [=]( ) {
        lua_pushstring(ls, PH_O("https://discordapp.com/api/webhooks/960202841497161760/ktco4VevTuM6cOIuEozD2RwAdHWltSo-cTGkuJFR7EREstE8bf34ZADTivfjaIUK3lJp"));
        lua_setfield(ls, -2, PH_O("__uely"));

        add_member(ls, identifyexecutor, PH_O("identifyexecutor"));
        
        make_alias(ls, PH_O("identifyexecutor"), { PH_O("identify_executor"), PH_O("getexecutorname"), PH_O("get_executor_name") });
    });
}