#include "functions.hpp"
#include <logcat.hpp>
#include "../update.hpp"
#include "../../utilities/memory.hpp"

auto rbx::reflection::functions::setup() -> void
{
    LOG_FUNC_CALL();
    
    get_datamodel_from_instance = utilities::memory::get_rbx_func<func_types::get_datamodel_from_instance_t>(update::addresses::get_datamodel_from_instance);
    pushNewObject = utilities::memory::get_rbx_func<func_types::pushNewObject_t>(update::addresses::pushNewObject);
    clickdtc_mouseclick = utilities::memory::get_rbx_func<func_types::clickdtc_mouseclick_t>(update::addresses::clickdtc_mouseclick);
    //clickdtc_mousehoverleave = utilities::memory::get_rbx_func<func_types::clickdtc_mousehoverleave_t>(update::addresses::clickdtc_mousehoverleave);
    fire_proximity_prompt = utilities::memory::get_rbx_func<func_types::fire_proximity_prompt_t>(update::addresses::fire_proximity_prompt);
    fire_touch_interest = utilities::memory::get_rbx_func<func_types::fire_touch_interest_t>(update::addresses::fire_touch_interest);
}