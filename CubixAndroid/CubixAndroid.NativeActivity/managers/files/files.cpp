#include "files.hpp"
#include <config.hpp>
#include "../helpers/jni/jni.hpp"
#include <logcat.hpp>

#include <set>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>

// sandbox paths
static std::string sandbox_path;
static std::string workspace_path;
static std::string autoexec_path;
static std::string scripts_path;
static std::string asset_path;

// functions to get paths as strings for later reusal
std::string managers::files::get_sandbox_path( )
{
    return sandbox_path;
}

std::string managers::files::get_workspace_path( )
{
    return workspace_path;
}

std::string managers::files::get_autoexec_path( )
{
    return autoexec_path;
}

std::string managers::files::get_scripts_path( )
{
    return scripts_path;
}

std::string managers::files::get_asset_path( )
{
    return asset_path;
}

void managers::files::create_sandbox_dirs()
{
    const auto env = helpers::jni::get_env( );
    
    jmethodID get_storage_path = env->GetStaticMethodID(helpers::jni::JniUtils_clazz, PH_O("get_storage_path"), PH_O("()Ljava/lang/String;"));
    jstring res = (jstring)env->CallStaticObjectMethod(helpers::jni::JniUtils_clazz, get_storage_path);
    
    jboolean blnIsCopy;
    std::string storage_path = env->GetStringUTFChars(res, &blnIsCopy);
    
    jmethodID get_data_dir = env->GetStaticMethodID(helpers::jni::JniUtils_clazz, PH_O("get_data_dir"), PH_O("()Ljava/lang/String;"));
    jstring res_d = (jstring)env->CallStaticObjectMethod(helpers::jni::JniUtils_clazz, get_data_dir);
    
    std::string roblox_data_asset_path = env->GetStringUTFChars(res_d, &blnIsCopy);
    
    LOGI("storage path is %s", storage_path.data());

    sandbox_path = storage_path + "/" + config::agent;
    sandbox_path += "/";
    create_directories(sandbox_path);

    LOGD("sandbox_path is %s", sandbox_path.c_str());
    
    workspace_path = sandbox_path + "/" + "workspace";
    create_directories(workspace_path + "/");

    LOGD("workspace_path is %s", workspace_path.c_str());

    autoexec_path = sandbox_path + "/" + "autoexec";
    create_directories(autoexec_path + "/");
    
    LOGD("autoexec_path is %s", autoexec_path.c_str());

    scripts_path = sandbox_path + "/" + "scripts";
    create_directories(scripts_path + "/");

    LOGD("scripts_path is %s", scripts_path.c_str());
    
    asset_path = roblox_data_asset_path + "/" + "app_assets/content/" + config::agent;
    asset_path += "/";
    create_directories(asset_path);

    LOGD("asset_path is %s", asset_path.c_str());

    LOGD("Created Sandbox dirs!");
}

// Checks if the path is valid and not black listed
managers::files::return_codes managers::files::is_valid_path(const std::string& path)
{
    // blacklisted file extensions
    static const std::set<std::string> blacklisted = { ".exe", ".scr", ".bat", ".com", ".csh",".msi",".vb",".vbs",".vbe",".ws",".wsf",".wsh",".ps1",".py", ".apk" };
    
    auto copy = std::string(path);
    
    std::transform(copy.begin( ), copy.end( ), copy.begin( ), [ ](unsigned char c){ return std::tolower(c); });
    
    // Check for a blacklisted extension.
    for (const auto& ext : blacklisted)
    {
        if (copy.find(ext) != std::string::npos)
        {
            return Blacklisted_ext;
        }    
    }
    
    // Check for directory escapes and invalid path
    if (copy.find("..") != std::string::npos)
    {
        return Invalid_path;
    }
    
    return Ok;
}

auto log_stat_err(const std::string& path) -> void
{
    LOGE("Stat failed for '%s'.", path.c_str( ));
}

bool managers::files::is_directory(const std::string& path)
{
    struct stat path_info;
    if (stat(path.c_str( ), &path_info) != 0)
    {
        log_stat_err(path);
        return false;
    }

    if (S_ISDIR(path_info.st_mode))
    {
        return true;
    }
    
    return false;
}

bool managers::files::is_regular_file(const std::string& path)
{
    struct stat path_info;
    if (stat(path.c_str( ), &path_info) != 0)
    {
        log_stat_err(path);
        return false;
    }

    if (S_ISREG(path_info.st_mode))
    {
        return true;
    }
    
    return false;
}

uintmax_t managers::files::file_size(const std::string& file_path)
{
    struct stat file_stat;
    if (stat(file_path.c_str( ), &file_stat) == -1)
    {
        log_stat_err(file_path);
        return static_cast<uintmax_t>(-1);
    }
    
    return static_cast<uintmax_t>(file_stat.st_size);
}

std::tuple<std::string, managers::files::return_codes> managers::files::read_file(const std::string& file_path)
{
    if ( !is_regular_file(file_path) )
    {
        return {"", No_Exist};
    }
    
    auto file = fopen(file_path.c_str( ), "rb");
    if ( file != nullptr )
    {
        fseek(file, 0, SEEK_END);
        long fileSize = ftell(file);
        fseek(file, 0, SEEK_SET);
        
        char* buffer = new char[fileSize + 1];
        if ( buffer )
        {
            fread(buffer, sizeof(char), fileSize, file);
        }
        fclose(file);
        
        buffer[fileSize] = '\0';
        
        const auto contents = std::string(buffer, fileSize);
        
        delete[] buffer;
        
        return {contents, Ok};
    }
    
    return {"", Cant_Open};
}

managers::files::return_codes managers::files::write_file(const std::string& file_path, const std::string& contents)
{
    auto file = fopen(file_path.c_str( ), "wb");
    if ( file != nullptr )
    {
        fwrite(contents.data( ), contents.size( ), 1, file);
        fclose(file);
        
        return Ok;
    }
    
    return Cant_Open;
}

managers::files::return_codes managers::files::append_file(const std::string& file_path, const std::string& contents)
{
    auto file = fopen(file_path.c_str( ), "ab");
    if ( file != nullptr )
    {
        fwrite(contents.data( ), contents.size( ), 1, file);
        fclose(file);
        
        return Ok;
    }
    
    return Cant_Open;
}

managers::files::return_codes managers::files::copy_file(const std::string& source, const std::string& destination)
{
    if ( !is_regular_file(source) )
    {
        return No_Exist;
    }
    
    const auto [data, result] = read_file(source);
    if ( result != Ok )
    {
        return result;
    }
    
    return write_file(destination, data);
}

std::vector<std::string> managers::files::list_files(const std::string& path)
{
    std::vector< std::string > file_list;
    
    int fd = open(path.c_str( ), O_DIRECTORY);
    DIR* dir = fdopendir(fd);
    
    if (!dir)
    {
        return file_list;
    }
    
    // Small fix.
    std::string copy = path;
    if (copy.compare(0, workspace_path.length( ), workspace_path) == 0)
    {
        copy = copy.substr(workspace_path.length( ));
    }
    else if (copy.compare(0, autoexec_path.length( ), autoexec_path) == 0)
    {
        copy = copy.substr(autoexec_path.length( ));
    }
    else if (copy.compare(0, scripts_path.length( ), scripts_path) == 0)
    {
        copy = copy.substr(scripts_path.length( ));
    }
    
    while (dirent* entry = readdir(dir))
    {
        const dirent& data = *entry;
        if (strcmp(data.d_name, ".") == 0 || strcmp(data.d_name, "..") == 0) continue;
        
        std::string full_path = data.d_name;
        
        file_list.emplace_back(copy + "/" + full_path);
    }
    
    closedir(dir);
    return file_list;
}

void managers::files::remove_file(const std::string& path)
{
    remove(path.c_str( ));
}

void managers::files::remove_directory(const std::string& path)
{
    if ( is_regular_file(path) )
    {
        remove_file(path);
        return;
    }

    std::string prefix = "";
    if (path.compare(0, workspace_path.length( ), workspace_path) == 0)
    {
        prefix = workspace_path;
    }
    else if (path.compare(0, autoexec_path.length( ), autoexec_path) == 0)
    {
        prefix = autoexec_path;
    }
    else if (path.compare(0, scripts_path.length( ), scripts_path) == 0)
    {
        prefix = scripts_path;
    }
    else if (path.compare(0, asset_path.length( ), asset_path) == 0)
    {
        prefix = asset_path;
    }
    else if (path.compare(0, sandbox_path.length( ), sandbox_path) == 0)
    {
        prefix = sandbox_path;
    }
    
    const auto children = list_files(path);
    for ( const auto& child : children )
    {
        remove_directory(prefix + child);
    }
    
    remove(path.c_str( ));
}

// bad coding 
void create_dirs_help(const std::string& path)
{
    std::vector<std::string> directories;
    std::string delimiter = "/";
    size_t pos;
    std::string token;
    
    std::string copy = path;
    while ((pos = copy.find(delimiter)) != std::string::npos)
    {
        token = copy.substr(0, pos);
        directories.push_back(token);
        copy.erase(0, pos + delimiter.length());
    }
    directories.push_back(copy);
    
    std::string currentPath;
    for (const auto& directory : directories)
    {
        currentPath += directory + "/";
        if (!managers::files::is_directory(currentPath))
        {
            if (mkdir(currentPath.c_str( ), 0777) != 0)
            {
                LOGE("Couldn't mkdir %s", currentPath.c_str( ));
            }
        }
    }
}

void managers::files::create_directories(const std::string& path)
{
    auto copy = std::string(path);
    std::string dirs;
    
    std::string delimiter = "/";
    std::string token;
    
    size_t pos = copy.find_last_of(delimiter);
    if (pos != std::string::npos)
    {
        dirs = copy.substr(0, pos);
    }
    
    create_dirs_help(dirs);
}