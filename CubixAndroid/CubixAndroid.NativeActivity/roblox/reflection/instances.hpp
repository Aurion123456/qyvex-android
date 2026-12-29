#pragma once

#include <lua.h>
#include "descriptors.hpp"
#include "types.hpp"
#include <lualib.h>
#include <oxorany/oxorany_include.h>
#include <logcat.hpp>
#include <cstdint>
#include <string>

namespace rbx::reflection::instances {
    // 2.750.0.2046 dump: ClassDescriptor 0x18, Parent 0x60, NameContainer 0x68,
    // ChildrenStart 0x70, ChildrenEnd 0x8 (container-relative). No std::shared_ptr
    // self or std::vector children layout is confirmed, so traversal and display
    // name fail closed until the container types are identified.
    struct Instance_t
    {
        std::uint8_t pad_0[0x18];
        descriptors::class_descriptor_t* class_descriptor; // 0x18
        std::uint8_t pad_1[0x60 - 0x20];
        Instance_t* Parent; // 0x60
        std::uint8_t name_container[0x08]; // 0x68; FILL: container representation unknown

        auto isA(const char* class_name) const -> bool;
        auto get_name() const -> std::string;
        auto find_first_child_of_class(std::string_view class_name) const -> Instance_t*;
        auto find_first_child(std::string_view name) const -> Instance_t*;
        auto is_descendant_of(const Instance_t* ancestor) const -> bool;

        template<class T> auto cast() -> T
        {
            return reinterpret_cast<T>(this);
        }
    };
    static_assert(offsetof(Instance_t, class_descriptor) == 0x18);
    static_assert(offsetof(Instance_t, Parent) == 0x60);
    static_assert(offsetof(Instance_t, name_container) == 0x68);

    auto get_instance_list(lua_State* ls) -> bool;

    template <class T>
    auto create(lua_State* ls, std::string_view class_name) -> T
    {
        LOG_FUNC_CALL();

        lua_getglobal(ls, PH_O("Instance"));
        lua_getfield(ls, -1, PH_O("new"));
        {
            lua_pushstring(ls, class_name.data());
        }
        if ( lua_pcall(ls, 1, 1, 0) )
        {
            auto error_str = lua_tostring(ls, -1);

            LOGE("Error creating an instance! %s", error_str);
            lua_pop(ls, 3);
            return T{};
        }

        const auto ud = reinterpret_cast< T >(lua_touserdata(ls, -1));

        lua_remove(ls, -2);
        LOGI("Created Instance of Class %s", class_name.data());
        return ud;
    }

    template <class T>
    auto get(lua_State* ls, int idx) -> T
    {
        types::check_lua_type(ls, idx, PH_O("Instance"));

        auto inst = reinterpret_cast< T >( lua_touserdata(ls, idx) );
        if ( !inst )
        {
            LOGE("Error when getting an instance! It was a nullptr.");
            return nullptr;
        }

        return inst;
    }

    template <class T>
    auto get_service(lua_State* ls, std::string_view service) -> T
    {
        lua_getglobal(ls, PH_O("game"));
        lua_getfield(ls, -1, PH_O("GetService"));
        {
            lua_pushvalue(ls, -2);
            lua_pushstring(ls, service.data());
        }
        if (lua_pcall(ls, 2, 1, 0))
        {
            auto error_str = lua_tostring(ls, -1);

            LOGE("Error during GetService! %s", error_str);
            luaL_error(ls, "%s", error_str);

            return nullptr;
        }

        const auto ud = reinterpret_cast<T>(lua_touserdata(ls, -1));

        lua_remove(ls, -2);
        return ud;
    }
}
