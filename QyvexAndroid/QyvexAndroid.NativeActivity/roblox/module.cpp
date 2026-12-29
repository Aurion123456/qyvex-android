#include "module.hpp"

#include "update.hpp"
#include "api/hooks.hpp"
#include "api/functions.hpp"
#include "reflection/functions.hpp"
#include <logcat.hpp>

auto rbx::setup() -> void
{
    LOG_FUNC_CALL();
    
	update::setup();

	api::setup();
	reflection::functions::setup();
	hooks::attach();
}