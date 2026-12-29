#include "descriptors.hpp"

#include "../update.hpp"
#include <logcat.hpp>

auto rbx::reflection::descriptors::get_ktablecode(int prop_name_hash) -> int64_t
{
    // FILL: prop_table is unresolved (null) until android_dump has an entry.
    if (!update::addresses::prop_table)
        return 0;
    auto ktablecode = update::addresses::prop_table[prop_name_hash];
    return ktablecode;
}

auto rbx::reflection::descriptors::class_descriptor_t::isA(const char* class_name) -> bool
{
    if (this->name == class_name)
    {
        return true;
    }
    
    if (base)
    {
        return base->isA(class_name);
    }
    
    return false;
}