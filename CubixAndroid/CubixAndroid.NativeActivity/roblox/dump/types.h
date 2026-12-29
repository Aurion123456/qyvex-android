/*
 *  Roblox Sober offsets
 *  --------------------------------------------------------------
 *  Roblox Version: 2.750.0.2046
 *  Roblox Build ID: 13370089d386084707905b264a71676e09fdd532
 *  Sober Version:  1.8.0
 *  Sober Commit:   2525776066e5d34381c2cae2ef6108d98ffdaa700572e0974576ed09d372204b
 *  Time Taken:     38115 ms (38.115000 seconds)
 *  Total Offsets:  13
 *
 *  Dumped by Recart (https://offsets-orpin.vercel.app/)
 *  Credits: @lovelacecoins on Discord
 */

#pragma once
#include <cstdint>

// clang-format off
namespace static_dump {

    enum class TValueTag : std::uint8_t {
        Nil = 0,
        Boolean = 1,
        LightUserdata = 2,
        Number = 3,
        Vector = 4,
        String = 5,
        Table = 6,
        Function = 7,
        Userdata = 8,
        Thread = 9,
        Buffer = 10,
        Class = 11,
        Object = 12
    };

    enum class Status : std::int32_t {
        Ok = 0,
        Yield = 1,
        ErrRun = 2,
        ErrSyntax = 3,
        ErrMem = 4,
        ErrErr = 5
    };

    enum class IdentityLevel : std::uint8_t {
        Level0 = 0,
        Level1 = 1,
        Level2 = 2,
        Level3 = 3,
        Level4 = 4,
        Level5 = 5,
        Level6 = 6,
        Level7 = 7,
        Level8 = 8
    };

    enum class Capability : std::uint64_t {
        Plugin = 0x10ull
    };

    inline constexpr std::uint64_t AllCapabilities = 0x303fffffffffff0bull;
    inline constexpr std::uint64_t ExecutorCapabilities = AllCapabilities | 0x10ull;

    enum class RaycastFilterType : std::uint32_t {
        Exclude = 0,
        Include = 1
    };

    using Material = std::uint32_t;

    inline constexpr std::uint32_t RaycastParamsTypeId = 65;
    inline constexpr std::uint32_t RaycastResultTypeId = 66;
    inline constexpr std::uint32_t OverlapParamsTypeId = 67;

    enum class PropertyType : std::uint32_t {
        Void = 0,
        Bool = 1,
        Int = 2,
        Int64 = 3,
        Float = 4,
        Double = 5,
        String = 6,
        ProtectedString = 7,
        Instance = 8,
        Instances = 9,
        Ray = 10,
        Vector2 = 11,
        Vector3 = 12,
        Vector2Int16 = 13,
        Vector3Int16 = 14,
        Rect2d = 15,
        CoordinateFrame = 16,
        Color3 = 17,
        Color3uint8 = 18,
        UDim = 19,
        UDim2 = 20,
        Faces = 21,
        Axes = 22,
        Region3 = 23,
        Region3Int16 = 24,
        CellId = 25,
        GuidData = 26,
        PhysicalProperties = 27,
        BrickColor = 28,
        SystemAddress = 29,
        BinaryString = 30,
        Surface = 31,
        CollectionHandle = 32,
        Enum = 33,
        Property = 34,
        Tuple = 35,
        ValueArray = 36,
        ValueTable = 37,
        ValueMap = 38,
        Variant = 39,
        GenericFunction = 40,
        WeakFunctionRef = 41,
        ColorSequence = 42,
        ColorSequenceKeypoint = 43,
        NumberRange = 44,
        NumberSequence = 45,
        NumberSequenceKeypoint = 46,
        InputObject = 47,
        Connection = 48,
        ContentId = 49,
        DescribedBase = 50,
        RefType = 51,
        QFont = 52,
        QDir = 53,
        EventInstance = 54,
        TweenInfo = 55,
        DockWidgetPluginGuiInfo = 56,
        PluginDrag = 57,
        Random = 58,
        PathWaypoint = 59,
        FloatCurveKey = 60,
        RotationCurveKey = 61,
        ValueCurveKey = 62,
        SharedString = 63,
        DateTime = 64,
        RaycastParams = 65,
        RaycastResult = 66,
        OverlapParams = 67,
        LazyTable = 68,
        DebugTable = 69,
        CatalogSearchParams = 70,
        OptionalCoordinateFrame = 71,
        CSGPropertyData = 72,
        UniqueId = 73,
        Font = 74,
        SharedTable = 75,
        SharedTableIterator = 76,
        AnimationMask = 77,
        AnimationPose = 78,
        ClipEvaluator = 79,
        OpenCloudModel = 80,
        InstanceRef = 81,
        SecurityCapabilities = 82,
        ArticulatedJoint = 83,
        AnimationContext = 84,
        Secret = 85,
        Buffer = 86,
        Integer = 87,
        Path2DControlPoint = 88,
        ReplicationPV = 89,
        FacsReplicationData = 90,
        AnimationMaskModifier = 91,
        Content = 92,
        NetAssetHandle = 93,
        NetAssetRef = 94,
        Object = 95,
        AdReward = 96,
        AssetContentMap = 97,
        SlimReplicationData = 98,
        User = 99,
        WebViewParams = 100,
        AnimTrackPlayState = 101,
        AnimTrackMetadata = 102,
        AnimTrackWeight = 103,
        ScopedInstanceIdentity = 104,
        Max = 105,
        Count = 106
    };

    inline constexpr std::uint32_t OpcodeCanonicalCount = 91;
    inline constexpr std::uint32_t OpcodeFastPcall = 89;
    inline constexpr std::uint32_t OpcodeNewClass = 90;
    inline constexpr std::uint32_t OpcodeMultiplier = 0xcb;

    inline constexpr std::uint8_t ContainerVersionMin = 3;
    inline constexpr std::uint8_t ContainerVersionMax = 14;
    inline constexpr std::uint8_t ContainerVersionAccepted = 100;

} // namespace static_dump
