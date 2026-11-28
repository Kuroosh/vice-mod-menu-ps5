#pragma once
#include <stddef.h>
#include <stdint.h>

// Verified offsets for GTA VI (Title ID: PPSA38500, Version: 01.002.001) on
// PS5. All offsets are relative to eboot.bin image base unless noted otherwise.

namespace Offsets {

constexpr uint64_t ImageSize = 0x0E7C8000ULL;

// GOT import slots (from basic-menu-src-main/src/Offsets.h & PPSA38500
// 01.002.001 AgcGOT probe)
constexpr uint64_t GOT_scePadReadState = 0x0A3EA780ULL;
constexpr uint64_t GOT_sceVideoOutRegisterBuffers2 = 0x0A3EAA28ULL;
constexpr uint64_t GOT_sceVideoOutSubmitFlip = 0x0A3EAA70ULL;
constexpr uint64_t GOT_sceAgcDcbDmaData = 0x0A3EB610ULL;
constexpr uint64_t GOT_sceAgcDcbWriteData = 0x0A3EB618ULL;
constexpr uint64_t GOT_sceAgcDcbSetCxRegisterDirect = 0x0A3EB640ULL;
constexpr uint64_t GOT_sceAgcDcbDrawIndexAuto = 0x0A3EB650ULL;
constexpr uint64_t GOT_sceAgcDcbSetFlip = 0x0A3EB6C0ULL;

// Cheat table & engine functions (from basic-menu-src-main/src/Offsets.h)
constexpr uint64_t CheatTable = 0x09ECE1D0ULL;
constexpr uint64_t CheatHealRepair = 0x053775C0ULL;
constexpr uint64_t CheatWantedUp = 0x05377AC0ULL;
constexpr uint64_t CheatWantedDown = 0x05377D50ULL;
constexpr uint64_t CheatWeather = 0x053780C0ULL;

constexpr uint64_t GetPlayerComp = 0x01637050ULL;
constexpr uint64_t SetPlayerWanted = 0x053ACD60ULL;
constexpr uint64_t HealthRestore = 0x04F0C3B0ULL;
constexpr uint64_t VehicleFix = 0x080FEF80ULL;
constexpr uint64_t ClockSetTime = 0x0537AFD0ULL;
constexpr uint64_t SpawnVehicle = 0x05378380ULL;
constexpr uint64_t StreamRequest = 0x01908520ULL;
constexpr uint64_t StreamReadyA = 0x00693730ULL;
constexpr uint64_t StreamReadyB = 0x00685DF0ULL;
constexpr uint64_t StreamRelease = 0x006B9DA0ULL;

// Engine data (from basic-menu-src-main/src/Offsets.h & natives/natives.json)
constexpr uint64_t LocalPlayerPed = 0x0DCDBCB0ULL;
constexpr uint64_t LocalPlayerVeh = 0x0DCEBCE0ULL;
constexpr uint64_t GameClock = 0x0DCEC6D0ULL;
constexpr uint64_t StreamCtx = 0x0CC64B30ULL;
constexpr uint64_t ArchetypeMap = 0x0E561800ULL;
constexpr uint64_t LastCheatVeh = 0x0A753E4CULL;
constexpr uint64_t FrameTimeUsGlobal =
    0x0E3BE220ULL; // VI-Patch runtime frame-time (us)
constexpr uint64_t VblankLockGlobal =
    0x0E7BBB08ULL; // VI-Patch runtime 40fps 3-vblank lock
constexpr uint64_t WeatherRainLevel =
    0x0D796D84ULL; // float GET_RAIN_LEVEL (natives.json)
constexpr uint64_t WeatherSnowLevel =
    0x0D796D88ULL; // float GET_SNOW_LEVEL (natives.json)
constexpr uint64_t WeatherBlockBool =
    0x0D796D50ULL; // byte_D796D50 (natives.json 0x247EEB5028B53208 / Weather
                   // fix)
constexpr uint64_t WeatherSeasonIdx =
    0x0D7970C8ULL; // uint32_t current season list idx (Weather fix)
constexpr uint64_t WeatherCycleIdx =
    0x0D7970CCULL; // uint32_t current weather idx in season (Weather fix)
constexpr uint32_t PedHandleOffset = 0x9CU;
constexpr uint32_t PlayerCompFlags16 = 0x10U;
constexpr uint32_t PlayerCompRunSpeedMult = 0x56B4U;
constexpr uint32_t WantedLevel = 0x5EFCU;

// Verified code-cave placement inside eboot.bin (free zeroed region around
// 0x08F69xxx-0x08F6Axxx). 0x08F6A800..0x08F6BFFF avoids colliding with the
// PPSA38500_01.002.001.json cheat caves at 0x08F69300..0x08F6A7FF.
constexpr uint64_t CaveStubRva = 0x08F6A800ULL;
constexpr uint64_t CaveMaxBytes = 0x00001800ULL;

// VideoOut framebuffer fallbacks (from basic-menu-src-main/src/Overlay.cpp)
constexpr uint64_t KnownBuffer0 = 0x1055C20000ULL;
constexpr uint64_t KnownBuffer1 = 0x1057C00000ULL;
constexpr int32_t KnownVideoHandle = 1309671936;
constexpr uint64_t DisplayBufferSize = 0x01FE0000ULL;

struct MemoryPatch {
  uint64_t offset;
  const uint8_t *onBytes;
  const uint8_t *offBytes;
  size_t size;
};

} // namespace Offsets
