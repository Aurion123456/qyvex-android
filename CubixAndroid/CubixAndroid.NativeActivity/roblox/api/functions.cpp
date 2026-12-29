#include "functions.hpp"
#include <logcat.hpp>
#include "../../utilities/memory.hpp"
#include <lua.h>

auto rbx::api::setup() -> void
{
    LOG_FUNC_CALL();
    
    functions::decrypt_lua_vm = utilities::memory::get_rbx_func<functions::func_types::decrypt_lua_vm_t>(update::addresses::decrypt_lua_vm);
    functions::setthreadcontext = utilities::memory::get_rbx_func<functions::func_types::setthreadcontext_t>(update::addresses::setthreadcontext);
    functions::getthreadcontext = utilities::memory::get_rbx_func<functions::func_types::getthreadcontext_t>(update::addresses::getthreadcontext);
    functions::sandboxthreadandsetidentity = utilities::memory::get_rbx_func<functions::func_types::sandboxthreadandsetidentity_t>(update::addresses::sandboxthreadandsetidentity);
    functions::scriptcontext_resume = utilities::memory::get_rbx_func<functions::func_types::scriptcontext_resume_t>(update::addresses::scriptcontext_resume);
    functions::std_out = utilities::memory::get_rbx_func<functions::func_types::std_out_t>(update::addresses::std_out);
    functions::flog_getvalue = utilities::memory::get_rbx_func<functions::func_types::getfflag_t>(update::addresses::getfflag);
    functions::flog_setvalue = utilities::memory::get_rbx_func<functions::func_types::setfflag_t>(update::addresses::setfflag);
    functions::create_proto_capabilities = utilities::memory::get_rbx_func<functions::func_types::create_proto_capabilities_t>(update::addresses::create_proto_capabilities);
    functions::rbx_luau_load = utilities::memory::get_rbx_func<functions::func_types::rbxluauload_t>(update::addresses::rbx_luau_load);
}

auto rbx::api::functions::get_lua_vm(std::int64_t scriptcontext) -> lua_State*
{
    LOG_FUNC_CALL();

    // FILL: decrypt_lua_vm has no 2.750.0.2046 entry; fail closed.
    if (!decrypt_lua_vm || !scriptcontext)
    {
        LOGE("decrypt_lua_vm unresolved (FILL)");
        return nullptr;
    }

    // identity, unk, sc
    int identity = 0;

    // shared_ptr<Instance>
    int64_t script = 0;

    const auto ls = decrypt_lua_vm(scriptcontext, &identity, &script);
    return ls;
}