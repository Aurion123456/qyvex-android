#include "memory.hpp"

#include <thread>
#include <cstdio>
#include <logcat.hpp>
#include <string>
#include <fstream>
#include <sstream>

auto utilities::memory::get_lib_base(const char* const name) -> int64_t
{
	LOG_FUNC_CALL();

	auto base = std::int64_t();

	std::ifstream maps("/proc/self/maps");

	std::string line;
	while (std::getline(maps, line))
	{
		LOGD("line is %s", line.c_str());

		if (line.find(name) == std::string::npos) continue;

		base = strtoul(line.data(), nullptr, 16);
		break;
	}

	maps.close();
	return base;
}

auto utilities::memory::is_lib_loaded(const char* const name) -> bool
{
	LOG_FUNC_CALL();

	bool found{ false };
	std::ifstream maps("/proc/self/maps");

	std::string line;
	while (std::getline(maps, line))
	{
		LOGD("line is %s", line.c_str());

		if (line.find(name) == std::string::npos) continue;

		found = true;
		break;
	}

	maps.close();

	LOGD("found is %i", found);
	return found;
}

auto utilities::memory::wait_for_lib(const char* const name) -> void
{
	LOG_FUNC_CALL();

	while ( !is_lib_loaded(name) )
	{
		LOGD("not loaded yet");
		std::this_thread::sleep_for(std::chrono::seconds(1));
	}
}