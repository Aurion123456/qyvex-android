#include "instances.hpp"

#include "../update.hpp"
#include "functions.hpp"

auto rbx::reflection::instances::Instance_t::isA(const char* class_name) const -> bool
{
    if (!class_name || !this->class_descriptor)
        return false;

    return this->class_descriptor->isA(class_name);
}

auto rbx::reflection::instances::Instance_t::get_name() const -> std::string
{
    // FILL: NameContainer at 0x68 has no confirmed representation in the
    // 2.750.0.2046 dump; fail closed instead of reading a stale std::string.
    return {};
}

auto rbx::reflection::instances::Instance_t::find_first_child_of_class(std::string_view class_name) const -> Instance_t*
{
    // FILL: Children container layout is not confirmed (ChildrenStart 0x70,
    // ChildrenEnd 0x8 container-relative); fail closed until verified.
    (void)class_name;
    return nullptr;
}

auto rbx::reflection::instances::Instance_t::find_first_child(std::string_view name) const -> Instance_t*
{
    // FILL: Children container layout and NameContainer are unresolved.
    (void)name;
    return nullptr;
}

// isDescendantOf will return true if parent==NULL (consistent with the fact that a top-level Instance has parent==NULL)
auto rbx::reflection::instances::Instance_t::is_descendant_of(const Instance_t* ancestor) const -> bool
{
    const auto parent = this->Parent;
    if (ancestor == parent)
    {
        return true;
    }
    else if (parent != nullptr)
    {
        return parent->is_descendant_of(ancestor);
    }
    else
    {
        return false;
    }
}

auto rbx::reflection::instances::get_instance_list(lua_State* ls) -> bool
{
    LOG_FUNC_CALL();

    if (!functions::pushNewObject)
    {
        LOGE("pushNewObject unresolved (FILL)");
        return false;
    }

    lua_pushlightuserdata(ls, reinterpret_cast< void* >( functions::pushNewObject ));
    lua_rawget(ls, LUA_REGISTRYINDEX);
    if ( !lua_istable(ls, -1) )
    {
        lua_pop(ls, 1);

        luaL_error(ls, "%s", PH_O("Unfortunately, there was an internal issue when getting the instances table..."));
        return false;
    }

    return true;
}
