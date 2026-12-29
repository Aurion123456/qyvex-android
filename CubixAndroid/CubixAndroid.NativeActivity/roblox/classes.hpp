#pragma once

#include <lua.h>
#include <cstdint>
#include <memory>
#include "reflection/instances.hpp"

namespace rbx {
    enum out_type : uint8_t
    {
        print, // 0
        info, // 1
        warn, // 2
        error // 3
    };

    enum DeveloperMemoryTag {
        Internal = 0,                 // General data that doesn't have any categorization.
        HttpCache = 1,                // A cache of HTTP responses.
        Instances = 2,                // All the Instances present in memory.
        Signals = 3,                  // Events, signals, connections, etc.
        LuaHeap = 4,                  // All of the data in Lua, including core scripts, built-in data types, etc.
        Script = 5,                   // All memory being manipulated and referenced by scripts.
        PhysicsCollision = 6,         // Collision detection in the Workspace.
        PhysicsParts = 7,             // Physics bodies and the components that control their behavior.
        GraphicsSolidModels = 8,      // Rendering solid models (Union, Negate, etc.).
        GraphicsMeshParts = 10,       // Rendering of mesh parts.
        GraphicsParticles = 11,       // Rendering of particles from ParticleEmitters.
        GraphicsParts = 12,           // Rendering of regular parts.
        GraphicsSpatialHash = 13,     // Spatial hash lookup tables for rendering.
        GraphicsTerrain = 14,         // Rendering of terrain geometry.
        GraphicsTexture = 15,         // Rendering of textures in the game world.
        GraphicsTextureCharacter = 16,// Rendering of texture composition maps for Humanoids.
        Sounds = 17,                  // Data of sounds in-game.
        StreamingSounds = 18,         // Playback of sounds in-game.
        TerrainVoxels = 19,           // Occupancy/Material data of the Terrain.
        Gui = 21,                     // Gui element data and rendering.
        Animation = 22,               // Playback of Animations on Humanoids and AnimationControllers.
        Navigation = 23,              // Pathfinding for Humanoids via the PathfindingService.
        GeometryCSG = 24              // Geometry Constructive Solid Geometry.
    };

    struct live_thread_ref
    {
        int __atomic_refs; // 0
        lua_State* th; // 8
        int thread_id; // 16
        int ref_id; // 20
    };
    
    struct weak_thread_ref_t
    {
        std::uint8_t pad_0[16];
        
        weak_thread_ref_t* previous; // 16
        weak_thread_ref_t* next; // 24
        live_thread_ref* liveThreadRef; // 32
        struct Node_t* node; // 40
        
        std::uint8_t pad_1[8]; // 52
    };
    
    struct weak_function_ref_t : weak_thread_ref_t
    {
        int functionid; // 56
    };
    
    struct Node_t
    {
        std::uint8_t pad_0[8];
        
        weak_thread_ref_t* wtr; // 8
    };
    
    struct systemAddress_t
    {
        struct Peerid_t
        {
            int peerId;
        };
        
        Peerid_t remoteId;
    };
    
    struct functionscriptslot_t {
        std::uint8_t pad_0[112];
        
        live_thread_ref* func_ref; // 112
    };
    
    struct slot_t {
        int64_t unk_0; // 0
        void* func_0; // 8
        
        slot_t* next; // 16
        void* __atomic; // 24
        
        int64_t sig; // 32
        
        void* func_1; // 40
        
        functionscriptslot_t* storage; // 48
    };
    
    struct SignalConnectionBridge {
        slot_t* islot; // 0
        int64_t __shared_reference_islot; // 8

        int64_t unk0; // 16
        int64_t unk1; // 24
    };
    
    struct scriptvmstate_t {
        void* fill;
        
        // unknown in 64 bits!
       /* std::uint8_t pad_0[168]; // 0
        
        weak_thread_ref_t _G_tbl; // 168
        weak_thread_ref_t shared_tbl; // 192*/
    };
    
    // 2.750.0.2046 internal::ExtraSpace confirms only Capabilities @ 0x40 and
    // TaskState @ 0xA4. The old Shared/script_context/weak script fields are stale.
    // FILL: remaining ExtraSpace layout is unknown; keep it opaque and access
    // confirmed offsets through rbx::security helpers only.
    struct ExtraSpace_t
    {
        std::uint8_t opaque[0xA8];
    };
}