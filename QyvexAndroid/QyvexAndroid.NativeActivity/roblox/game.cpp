#include "game.hpp"

#include <unordered_map>
#include "classes.hpp"

std::unordered_map<std::string, float> cached_memstats;
bool cache_enabled; // avoid performance loss

auto rbx::game::get_placeid(int64_t dm) -> int64_t
{
    if (!dm)
    {
        return 0;
    }

    // 2.750.0.2046: DataModel::PlaceId at 0x190 (direct, no dm_off).
    const auto placeid = *reinterpret_cast<int64_t*>(dm + update::offsets::placeid);
    return placeid;
}

auto rbx::game::get_jobid(int64_t dm) -> std::string
{
    // FILL: no JobId field in 2.750.0.2046 DataModel dump; fail closed.
    (void)dm;
    return "";
}

auto rbx::game::get_networking(int64_t dm) -> int
{
    // FILL: no NonNetworked/networking field in 2.750.0.2046 DataModel dump; fail closed.
    (void)dm;
    return 0;
}

auto enum_to_str(rbx::DeveloperMemoryTag tag) -> std::string
{
    using namespace rbx;

    switch (tag) {
        case Internal: return "Internal";
        case HttpCache: return "HttpCache";
        case Instances: return "Instances";
        case Signals: return "Signals";
        case LuaHeap: return "LuaHeap";
        case Script: return "Script";
        case PhysicsCollision: return "PhysicsCollision";
        case PhysicsParts: return "PhysicsParts";
        case GraphicsSolidModels: return "GraphicsSolidModels";
        case GraphicsMeshParts: return "GraphicsMeshParts";
        case GraphicsParticles: return "GraphicsParticles";
        case GraphicsParts: return "GraphicsParts";
        case GraphicsSpatialHash: return "GraphicsSpatialHash";
        case GraphicsTerrain: return "GraphicsTerrain";
        case GraphicsTexture: return "GraphicsTexture";
        case GraphicsTextureCharacter: return "GraphicsTextureCharacter";
        case Sounds: return "Sounds";
        case StreamingSounds: return "StreamingSounds";
        case TerrainVoxels: return "TerrainVoxels";
        case Gui: return "Gui";
        case Animation: return "Animation";
        case Navigation: return "Navigation";
        case GeometryCSG: return "GeometryCSG";

        default: return ("Unknown");
    }
}

auto rbx::memstats::cache(const std::string& tag, float value) -> void
{
    if (!cache_enabled)
    {
        cache_enabled = true;
    }

    cached_memstats[tag] = value;
}

auto rbx::memstats::restore(const std::string& tag) -> void
{
    cached_memstats.erase(tag);

    if (cached_memstats.empty())
    {
        cache_enabled = false;
    }
}

auto rbx::memstats::get_cached(rbx::DeveloperMemoryTag enum_tag) -> float
{
    // run before any other ops
    if (!cache_enabled)
    {
        return -1;
    }

    const auto tag = enum_to_str(enum_tag);

    if (!cached_memstats.count(tag)) return -1;
    
    const auto value = cached_memstats[tag];
    return value;
}