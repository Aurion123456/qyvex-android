#include "crash_handler.hpp"
#include <signal.h>
#include <logcat.hpp>
#include <unwind.h>
#include <dlfcn.h>
#include <sstream>
#include <iomanip>
#include "memory.hpp"

struct state_t
{
	void** current;
	void** end;
};

_Unwind_Reason_Code callback(struct _Unwind_Context* context, void* p_state)
{
	const auto state = static_cast<state_t*>(p_state);
	uintptr_t pc = _Unwind_GetIP(context);

    if (pc)
    {
        const void* addr = reinterpret_cast<void*>(pc);
        const char* symbol = "";

        Dl_info info;
        if (dladdr(addr, &info) && info.dli_sname)
        {
            symbol = info.dli_sname;
        }

        std::ostringstream os;
        os << "  #" << std::setw(2) <<
            state->end - state->current <<
            ": " << addr << " (" <<
            reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(addr)) << ") " << symbol << "\n";
        LOGE("%s", os.str().c_str());

        if (state->current == state->end)
        {
            return _URC_NORMAL_STOP;
        }
        else
        {
            *state->current++ = reinterpret_cast<void*>(pc);
        }
    }

    return _URC_NO_REASON;
}

auto backtrace(size_t steps) -> void
{
	char* buffer = new char[steps];

	state_t state = { (void**)&buffer, (void**)(&buffer + 30) };
	_Unwind_Backtrace(callback, &state);
}

auto sig_handler(int sig) -> void
{
    LOG_FUNC_CALL();
	LOGE("Signal Handler invoked, signal is %i", sig);

	backtrace(30);
    std::exit(EXIT_FAILURE);
}

auto utilities::crash_handler::setup() -> void
{
    LOG_FUNC_CALL();
    
    signal(SIGSEGV, sig_handler);
    signal(SIGILL, sig_handler);
    signal(SIGABRT, sig_handler);
}