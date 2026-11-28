#include "cheats.hpp"
#include "config.hpp"
#include "injector.hpp"
#include "invoker.hpp"
#include "natives.hpp"
#include "offsets.hpp"
#include "vi_patches.hpp"
#include "cave_ipc.hpp"
#include <sys/time.h>
#include <stdlib.h>
#include <string.h>

namespace Cheats {

namespace {

using namespace ViceNatives;

Status g_status{};
uint32_t g_origFrameTimeUs = 33333u;
uint8_t  g_origVblankLock  = 0xFFu;
bool     g_origTimingSaved = false;
bool     g_autoSaveReady   = false;
bool     g_fastRunDiagDone = false;

// Verified memory patches from PPSA38500_01.002.001.json.
// Relocated out of 0x08F692E0..0x08F69FE6 so VI-Patch caves never collide with mod menu cheats:
//   Unlimited Health:   0x08F6A100, 0x08F6A1E0, 0x08F6A240 (hooks 0x01FFB4C0, 0x01FFA050)
//   Infinite Ammo:      0x08F6A300 (hook 0x02427C08)
//   Clear Wanted Level: 0x08F6A600 (hook 0x023E3FE8)
//   Unlimited Stamina:  0x08F6A720 (hook 0x02E5D930)
//
// Notes from natives/natives.json regarding Weapons & Money:
// - GIVE_ITEM / GIVE_WEAPON_TO_PED analogue (0x338DA2FB7665FB50, handler 0x6D7A0B0) explicitly fails offline (inventory service).
// - EXECUTE_INVENTORY_TRANSACTION (0xC18C6FA3D796192A) & COLLECT_PAYMENT_STACKS (0xB5861D31A27F7772) are service-gated.
// - SET_PED_INFINITE_AMMO (0x0C193C41D7E53FD3) requires an active RAGE scrThread; Infinite Ammo patch below works offline without scrThread.
// - No verified offline player-money offset or script-safe cash native exists in natives/natives.json or our verified references.

const uint8_t kHealthCave0On[210] = {
    0x4C, 0x8B, 0x0D, 0xA9, 0x1B, 0xD7, 0x04, 0x4D, 0x85, 0xC9, 0x0F, 0x84, 0xBD, 0x00, 0x00, 0x00,
    0x4D, 0x8B, 0x41, 0x20, 0x4D, 0x85, 0xC0, 0x0F, 0x84, 0xB0, 0x00, 0x00, 0x00, 0x45, 0x8B, 0x80,
    0x1C, 0x02, 0x00, 0x00, 0x41, 0x81, 0xF8, 0xEF, 0x49, 0x24, 0xAE, 0x74, 0x0D, 0x41, 0x81, 0xF8,
    0x87, 0xB6, 0x72, 0xE4, 0x0F, 0x85, 0x93, 0x00, 0x00, 0x00, 0x41, 0x8B, 0x89, 0x9C, 0x00, 0x00,
    0x00, 0x89, 0xC8, 0x25, 0x00, 0x00, 0x3E, 0x00, 0x3D, 0x00, 0x00, 0x06, 0x00, 0x75, 0x7E, 0x48,
    0x8D, 0x15, 0x42, 0x5C, 0x80, 0x05, 0x8B, 0x42, 0x14, 0x85, 0xC0, 0x74, 0x70, 0x44, 0x0F, 0xB6,
    0x42, 0x4D, 0x41, 0x81, 0xF8, 0xFF, 0x00, 0x00, 0x00, 0x74, 0x62, 0x81, 0xE1, 0xFF, 0xFF, 0x01,
    0x00, 0x0F, 0xAF, 0xC8, 0x44, 0x01, 0xC1, 0x48, 0x8B, 0x42, 0x20, 0x48, 0x85, 0xC0, 0x74, 0x4D,
    0x0F, 0xB7, 0x04, 0x48, 0x3D, 0xFF, 0xFF, 0x00, 0x00, 0x74, 0x42, 0x48, 0x8B, 0x52, 0x30, 0x48,
    0x85, 0xD2, 0x74, 0x39, 0x41, 0xC1, 0xE0, 0x04, 0x4A, 0x83, 0x7C, 0x02, 0x08, 0x00, 0x74, 0x2D,
    0x4A, 0x83, 0x3C, 0x02, 0x00, 0x74, 0x26, 0x4A, 0x0F, 0xAF, 0x44, 0x02, 0x08, 0x4A, 0x03, 0x04,
    0x02, 0x48, 0x85, 0xC0, 0x74, 0x17, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x85, 0xC0, 0x74, 0x0E, 0x4C,
    0x3B, 0x0D, 0xEA, 0x1A, 0xD7, 0x04, 0x75, 0x05, 0x48, 0x3B, 0x78, 0x68, 0xC3, 0x31, 0xC0, 0xFF,
    0xC0, 0xC3
};
const uint8_t kHealthCave0Off[210] = {};

const uint8_t kHealthCave1On[79] = {
    0x9C, 0x50, 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x8B, 0x47, 0x50, 0x85, 0xC0, 0x7E, 0x2D, 0x3D,
    0x00, 0x00, 0x80, 0x7F, 0x73, 0x26, 0x66, 0x0F, 0x7E, 0xC1, 0x81, 0xF9, 0x00, 0x00, 0x00, 0x80,
    0x76, 0x1A, 0x81, 0xE1, 0xFF, 0xFF, 0xFF, 0x7F, 0x39, 0xC1, 0x73, 0x10, 0xE8, 0xEF, 0xFE, 0xFF,
    0xFF, 0x75, 0x09, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58, 0x9D, 0xC3, 0x41, 0x59, 0x41, 0x58,
    0x5A, 0x59, 0x58, 0x9D, 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0xE9, 0x97, 0x12, 0x09, 0xF9
};
const uint8_t kHealthCave1Off[79] = {};

const uint8_t kHealthCave2On[69] = {
    0x9C, 0x50, 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x8B, 0x47, 0x50, 0x85, 0xC0, 0x7E, 0x23, 0x3D,
    0x00, 0x00, 0x80, 0x7F, 0x73, 0x1C, 0x66, 0x0F, 0x7E, 0xC1, 0x85, 0xC9, 0x7E, 0x14, 0x39, 0xC1,
    0x73, 0x10, 0xE8, 0x99, 0xFE, 0xFF, 0xFF, 0x75, 0x09, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58,
    0x9D, 0xC3, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, 0x58, 0x9D, 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56,
    0xE9, 0xD1, 0xFD, 0x08, 0xF9
};
const uint8_t kHealthCave2Off[69] = {};

const uint8_t kHealthHook1On[6]  = { 0xE9, 0x1B, 0xED, 0xF6, 0x06, 0x90 };
const uint8_t kHealthHook1Off[6] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57 };

const uint8_t kHealthHook2On[6]  = { 0xE9, 0xEB, 0x01, 0xF7, 0x06, 0x90 };
const uint8_t kHealthHook2Off[6] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56 };

const Offsets::MemoryPatch kHealthPatches[] = {
    { 0x08F6A100ULL, kHealthCave0On, kHealthCave0Off, sizeof(kHealthCave0On) },
    { 0x08F6A1E0ULL, kHealthCave1On, kHealthCave1Off, sizeof(kHealthCave1On) },
    { 0x08F6A240ULL, kHealthCave2On, kHealthCave2Off, sizeof(kHealthCave2On) },
    { 0x01FFB4C0ULL, kHealthHook1On, kHealthHook1Off, sizeof(kHealthHook1On) },
    { 0x01FFA050ULL, kHealthHook2On, kHealthHook2Off, sizeof(kHealthHook2On) },
};

// Unlimited Stamina (cave 0x08F6A720 + hook 0x02E5D930)
const uint8_t kStaminaCaveOn[98] = {
    0x9C, 0x50, 0x52, 0x66, 0x0F, 0x7E, 0xC0, 0x3D, 0x00, 0x00, 0x00, 0x80, 0x76, 0x46, 0x3D, 0x00,
    0x00, 0x80, 0xFF, 0x73, 0x3F, 0x48, 0x8B, 0x47, 0x08, 0x48, 0x83, 0xE0, 0xF0, 0x74, 0x35, 0x48,
    0x3B, 0x05, 0x6A, 0x15, 0xD7, 0x04, 0x75, 0x2C, 0x48, 0x8B, 0x50, 0x20, 0x48, 0x85, 0xD2, 0x74,
    0x23, 0x8B, 0x92, 0x1C, 0x02, 0x00, 0x00, 0x81, 0xFA, 0xEF, 0x49, 0x24, 0xAE, 0x74, 0x08, 0x81,
    0xFA, 0x87, 0xB6, 0x72, 0xE4, 0x75, 0x0D, 0x48, 0x3B, 0x05, 0x42, 0x15, 0xD7, 0x04, 0x75, 0x04,
    0x5A, 0x58, 0x9D, 0xC3, 0x5A, 0x58, 0x9D, 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0xE9, 0xB4, 0x31,
    0xEF, 0xF9
};
const uint8_t kStaminaCaveOff[98] = {};

const uint8_t kStaminaHookOn[6]  = { 0xE9, 0xEB, 0xCD, 0x10, 0x06, 0x90 };
const uint8_t kStaminaHookOff[6] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57 };

const Offsets::MemoryPatch kStaminaPatches[] = {
    { 0x08F6A720ULL, kStaminaCaveOn, kStaminaCaveOff, sizeof(kStaminaCaveOn) },
    { 0x02E5D930ULL, kStaminaHookOn, kStaminaHookOff, sizeof(kStaminaHookOn) },
};

// Clear Wanted Level (cave 0x08F6A600 + hook 0x023E3FE8)
const uint8_t kClearWantedCaveOn[257] = {
    0x9C, 0x50, 0x51, 0x52, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x41, 0x83,
    0x7E, 0x5C, 0x00, 0x0F, 0x84, 0xCE, 0x00, 0x00, 0x00, 0x4D, 0x85, 0xED, 0x0F, 0x84, 0xC5, 0x00,
    0x00, 0x00, 0x4C, 0x3B, 0x2D, 0x87, 0x16, 0xD7, 0x04, 0x0F, 0x85, 0xB8, 0x00, 0x00, 0x00, 0x41,
    0x80, 0x7D, 0x30, 0x03, 0x0F, 0x85, 0xAD, 0x00, 0x00, 0x00, 0x49, 0x8B, 0x45, 0x20, 0x48, 0x85,
    0xC0, 0x0F, 0x84, 0xA0, 0x00, 0x00, 0x00, 0x8B, 0x80, 0x1C, 0x02, 0x00, 0x00, 0x3D, 0xEF, 0x49,
    0x24, 0xAE, 0x74, 0x0B, 0x3D, 0x87, 0xB6, 0x72, 0xE4, 0x0F, 0x85, 0x88, 0x00, 0x00, 0x00, 0x41,
    0x8B, 0xBD, 0x9C, 0x00, 0x00, 0x00, 0xE8, 0xE5, 0xC9, 0x6C, 0xF8, 0x48, 0x85, 0xC0, 0x74, 0x77,
    0x83, 0xB8, 0xFC, 0x5E, 0x00, 0x00, 0x00, 0x7E, 0x6E, 0x48, 0x8B, 0x50, 0x08, 0x48, 0x83, 0xE2,
    0xF0, 0x4C, 0x39, 0xEA, 0x75, 0x61, 0x4C, 0x3B, 0x2D, 0x23, 0x16, 0xD7, 0x04, 0x75, 0x58, 0x48,
    0x89, 0xC7, 0xBE, 0x05, 0x00, 0x00, 0x00, 0x31, 0xD2, 0xE8, 0x22, 0xA3, 0xFE, 0xF9, 0x4C, 0x3B,
    0x2D, 0x0B, 0x16, 0xD7, 0x04, 0x75, 0x40, 0x41, 0x8B, 0xBD, 0x9C, 0x00, 0x00, 0x00, 0xE8, 0x9D,
    0xC9, 0x6C, 0xF8, 0x48, 0x85, 0xC0, 0x74, 0x2F, 0x48, 0x83, 0xB8, 0xF8, 0x5E, 0x00, 0x00, 0x00,
    0x75, 0x25, 0x48, 0x8B, 0x50, 0x08, 0x48, 0x83, 0xE2, 0xF0, 0x4C, 0x39, 0xEA, 0x75, 0x18, 0x4C,
    0x3B, 0x2D, 0xDA, 0x15, 0xD7, 0x04, 0x75, 0x0F, 0x4C, 0x89, 0xEF, 0x4C, 0x89, 0xEE, 0x31, 0xD2,
    0x31, 0xC9, 0xE8, 0x79, 0x7F, 0x5E, 0xFC, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5F,
    0x5E, 0x5A, 0x59, 0x58, 0x9D, 0x48, 0x8D, 0x3D, 0x34, 0x15, 0xD7, 0x04, 0xE9, 0xEE, 0x98, 0x47,
    0xF9
};
const uint8_t kClearWantedCaveOff[257] = {};

const uint8_t kClearWantedHookOn[7]  = { 0xE9, 0x13, 0x66, 0xB8, 0x06, 0x90, 0x90 };
const uint8_t kClearWantedHookOff[7] = { 0x48, 0x8D, 0x3D, 0x41, 0x7C, 0x8F, 0x0B };

const Offsets::MemoryPatch kClearWantedPatches[] = {
    { 0x08F6A600ULL, kClearWantedCaveOn, kClearWantedCaveOff, sizeof(kClearWantedCaveOn) },
    { 0x023E3FE8ULL, kClearWantedHookOn, kClearWantedHookOff, sizeof(kClearWantedHookOn) },
};

// Infinite Ammo (cave 0x08F6A300 + hook 0x02427C08)
const uint8_t kAmmoCaveOn[229] = {
    0x51,0x52,0x31,0xD2,0x48,0x8D,0x05,0xD4,0xC6,0x4B,0xF9,0x48,0x39,0x44,0x24,0x48,
    0x75,0x0A,0x4C,0x89,0xE0,0xBA,0x01,0x00,0x00,0x00,0xEB,0x2D,0x83,0xF9,0x02,0x0F,
    0x85,0xB4,0x00,0x00,0x00,0x48,0x8B,0x83,0x48,0x03,0x00,0x00,0x48,0x85,0xC0,0x0F,
    0x84,0xA4,0x00,0x00,0x00,0x48,0x8B,0x40,0xF8,0x48,0x85,0xC0,0x0F,0x84,0x97,0x00,
    0x00,0x00,0x48,0x8B,0x80,0x38,0x01,0x00,0x00,0x48,0x85,0xC0,0x0F,0x84,0x87,0x00,
    0x00,0x00,0x48,0x3B,0x05,0x57,0x19,0xD7,0x04,0x75,0x7E,0x80,0x78,0x30,0x03,0x75,
    0x78,0x48,0x8B,0x40,0x20,0x48,0x85,0xC0,0x74,0x6F,0x8B,0x80,0x1C,0x02,0x00,0x00,
    0x3D,0xEF,0x49,0x24,0xAE,0x74,0x07,0x3D,0x87,0xB6,0x72,0xE4,0x75,0x5B,0xF6,0x83,
    0xBB,0x11,0x00,0x00,0x02,0x75,0x10,0x85,0xD2,0x74,0x4E,0x66,0x83,0xBB,0x1A,0x03,
    0x00,0x00,0x00,0x7F,0x3D,0xEB,0x42,0x8B,0x8B,0x38,0x03,0x00,0x00,0x0F,0xB7,0x83,
    0x30,0x03,0x00,0x00,0x39,0xC1,0x73,0x31,0x48,0x8B,0x83,0x28,0x03,0x00,0x00,0x48,
    0x85,0xC0,0x74,0x25,0x48,0x8D,0x0C,0x89,0x48,0x8D,0x04,0x88,0x83,0x78,0x10,0x00,
    0x7E,0x17,0x85,0xD2,0x75,0x0C,0x8B,0x48,0x0C,0x85,0xC9,0x7E,0x0C,0x39,0x48,0x10,
    0x7C,0x07,0x5A,0x59,0xE9,0x27,0xD9,0x4B,0xF9,0x5A,0x59,0xB8,0x00,0x00,0x00,0x02,
    0xE9,0x28,0xD8,0x4B,0xF9
};
const uint8_t kAmmoCaveOff[229] = {};

const uint8_t kAmmoHookOn[5]  = { 0xE9, 0xF3, 0x26, 0xB4, 0x06 };
const uint8_t kAmmoHookOff[5] = { 0xB8, 0x00, 0x00, 0x00, 0x02 };

const Offsets::MemoryPatch kAmmoPatches[] = {
    { 0x08F6A300ULL, kAmmoCaveOn, kAmmoCaveOff, sizeof(kAmmoCaveOn) },
    { 0x02427C08ULL, kAmmoHookOn, kAmmoHookOff, sizeof(kAmmoHookOn) },
};

uint32_t g_tickCounter = 0;

struct SpawnState {
    bool        active;
    uint64_t    hash;
    uint64_t    startMs;
    const char* name;
};
SpawnState g_spawn{};

uint64_t NowMs() {
    struct timeval tv{};
    gettimeofday(&tv, nullptr);
    return static_cast<uint64_t>(tv.tv_sec) * 1000ULL + static_cast<uint64_t>(tv.tv_usec) / 1000ULL;
}

bool LookupModel(uint64_t hash, uint32_t& outModel) {
    const auto& t = Injector::GetTarget();
    if (!Injector::IsReady()) {
        return false;
    }

    const uint64_t map = t.ebootBase + Offsets::ArchetypeMap;
    uint32_t buckets = 0;
    if (!Injector::ReadValue(map + 4, buckets) || buckets == 0) {
        return false;
    }

    const uint64_t b = map + 8 + (hash % buckets) * 0x58ULL;
    uint8_t bucket[0x58] = {};
    if (!Injector::ReadMem(b, bucket, sizeof(bucket))) {
        return false;
    }

    uint32_t n = 0;
    uint64_t keysPtr = 0;
    uint64_t valsPtr = 0;
    memcpy(&n,       bucket + 0x04, sizeof(n));
    memcpy(&keysPtr, bucket + 0x08, sizeof(keysPtr));
    memcpy(&valsPtr, bucket + 0x18, sizeof(valsPtr));

    uint32_t v = 0;
    bool found = false;
    if (n > 0 && n < 4096 && keysPtr && valsPtr) {
        auto* keys = static_cast<uint64_t*>(malloc(sizeof(uint64_t) * n));
        auto* vals = static_cast<uint32_t*>(malloc(sizeof(uint32_t) * n));
        if (keys && vals &&
            Injector::ReadMem(keysPtr, keys, sizeof(uint64_t) * n) &&
            Injector::ReadMem(valsPtr, vals, sizeof(uint32_t) * n)) {
            for (uint32_t i = 0; i < n; ++i) {
                if (keys[i] == hash) {
                    v = vals[i];
                    found = true;
                    break;
                }
            }
        }
        free(keys);
        free(vals);
    }

    if (!found) {
        uint64_t arrPtr = 0;
        uint16_t cnt = 0;
        memcpy(&arrPtr, bucket + 0x48, sizeof(arrPtr));
        memcpy(&cnt,    bucket + 0x50, sizeof(cnt));
        if (arrPtr && cnt > 0 && cnt < 4096) {
            auto* arr = static_cast<uint8_t*>(malloc(16ULL * cnt));
            if (arr && Injector::ReadMem(arrPtr, arr, 16ULL * cnt)) {
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t k = 0;
                    memcpy(&k, arr + 16ULL * i, sizeof(k));
                    if (k == hash) {
                        memcpy(&v, arr + 16ULL * i + 8, sizeof(v));
                        found = true;
                        break;
                    }
                }
            }
            free(arr);
        }
    }
    if (!found) {
        return false;
    }

    uint32_t ex = 0;
    uint64_t exlPtr = 0;
    memcpy(&ex,     bucket + 0x24, sizeof(ex));
    memcpy(&exlPtr, bucket + 0x28, sizeof(exlPtr));
    if (ex > 0 && ex < 4096 && exlPtr) {
        auto* exl = static_cast<uint32_t*>(malloc(sizeof(uint32_t) * ex));
        if (exl && Injector::ReadMem(exlPtr, exl, sizeof(uint32_t) * ex)) {
            for (uint32_t i = 0; i < ex; ++i) {
                if (((v ^ exl[i]) & 0x3FFFFFU) == 0) {
                    free(exl);
                    return false;
                }
            }
        }
        free(exl);
    }

    outModel = v;
    return true;
}

void StepVehicleSpawn() {
    if (!g_spawn.active || !Injector::IsReady()) {
        return;
    }

    const auto& t = Injector::GetTarget();
    const uint64_t reqAddr = t.sharedAddr + offsetof(CaveIpc::SharedState, spawnReq);
    uint16_t req = 0;
    if (!Injector::ReadValue(reqAddr, req)) {
        g_spawn.active = false;
        g_status.spawnBusy = false;
        return;
    }

    const bool hasSlot = (req & 0x3FFFU) != 0;
    bool loaded = false;
    if (hasSlot) {
        uint64_t readyA = Invoker::CallEngine(Offsets::StreamReadyA, reqAddr);
        uint64_t readyB = readyA ? Invoker::CallEngine(Offsets::StreamReadyB, reqAddr) : 0;
        loaded = ((readyA & 0xFFU) != 0) && ((readyB & 0xFFU) != 0);
    }

    if (loaded) {
        if (!g_status.deleteOldVehicle) {
            uint32_t keepVal = 0x1FFFFU;
            Injector::WriteValue(t.ebootBase + Offsets::LastCheatVeh, keepVal);
        }
        Invoker::CallEngine(Offsets::SpawnVehicle, g_spawn.hash);

        if (g_status.warpIntoVehicle && Invoker::HasScriptThread()) {
            Entity ped = PLAYER::PLAYER_PED_ID();
            if (ped) {
                Entity veh = PED::_0x1BAF6545A8D34CFD(ped);
                if (veh) {
                    VEHICLE::SET_PED_INTO_VEHICLE(ped, veh, -1);
                }
            }
        }
        Injector::Notify("Spawned: %s", g_spawn.name ? g_spawn.name : "Vehicle");
    } else if (NowMs() - g_spawn.startMs < 6000ULL) {
        return;
    } else {
        Injector::Notify("Spawn Timeout: %s", g_spawn.name ? g_spawn.name : "Vehicle");
    }

    if (hasSlot) {
        Invoker::CallEngine(Offsets::StreamRelease, reqAddr);
    }
    g_spawn.active = false;
    g_status.spawnBusy = false;
}

uint32_t ReadPedHandle(uint64_t pedPtr) {
    if (!pedPtr) {
        return 0;
    }
    uint32_t handle = 0;
    if (!Injector::ReadValue(pedPtr + Offsets::PedHandleOffset, handle)) {
        return 0;
    }
    return handle;
}

uint64_t GetPlayerComponent(uint64_t pedPtr) {
    uint32_t handle = ReadPedHandle(pedPtr);
    if (((handle >> 17) & 0x1FU) != 3U) {
        return 0;
    }
    return Invoker::CallEngine(Offsets::GetPlayerComp, handle);
}

void ApplyFastRunValue(uint64_t pedPtr, float mult, bool logDiag) {
    uint64_t comp = GetPlayerComponent(pedPtr);
    if (comp != 0) {
        float before = 0.0f;
        float after  = 0.0f;
        Injector::ReadValue(comp + Offsets::PlayerCompRunSpeedMult, before);
        Injector::WriteValue(comp + Offsets::PlayerCompRunSpeedMult, mult);
        Injector::ReadValue(comp + Offsets::PlayerCompRunSpeedMult, after);
        if (logDiag) {
            Injector::LogMsg("FastRun (comp=0x%llx +0x56B4): %.3f -> %.3f (readback=%.3f)",
                             static_cast<unsigned long long>(comp), before, mult, after);
        }
    } else if (logDiag) {
        Injector::LogMsg("FastRun: PlayerComp unavailable (ped=0x%llx)",
                         static_cast<unsigned long long>(pedPtr));
    }
}

void SaveCurrentConfig() {
    if (!g_autoSaveReady) {
        return;
    }
    Config::Data cfg{};
    cfg.godmode           = g_status.godmode;
    cfg.unlimitedStamina  = g_status.unlimitedStamina;
    cfg.fastRun           = g_status.fastRun;
    cfg.runSpeedPct       = g_status.runSpeedPct;
    cfg.neverWanted       = g_status.neverWanted;
    cfg.policeIgnore      = g_status.policeIgnore;
    cfg.infiniteAmmo      = g_status.infiniteAmmo;
    cfg.vehicleGodmode    = g_status.vehicleGodmode;
    cfg.warpIntoVehicle   = g_status.warpIntoVehicle;
    cfg.deleteOldVehicle  = g_status.deleteOldVehicle;
    cfg.freezeWeather     = g_status.freezeWeather;
    cfg.freezeTime        = g_status.freezeTime;
    cfg.clockHour         = g_status.frozenHour;
    cfg.colorMode         = g_status.colorMode;
    cfg.patchFps60        = g_status.patchFps60;
    cfg.patchFps40        = g_status.patchFps40;
    cfg.patchRes1080p     = g_status.patchRes1080p;
    cfg.patchWeatherFix   = g_status.patchWeatherFix;
    cfg.patchCloseGameFix = g_status.patchCloseGameFix;
    cfg.patchFirstPerson  = g_status.patchFirstPerson;
    cfg.patchSkipIntro    = g_status.patchSkipIntro;
    cfg.patchMandyLucia   = g_status.patchMandyLucia;
    cfg.patchNoClothing   = g_status.patchNoClothing;
    cfg.patchNoVignette   = g_status.patchNoVignette;
    cfg.patchNoDof        = g_status.patchNoDof;
    cfg.patchNoLensFlare  = g_status.patchNoLensFlare;
    Config::Save(cfg);
}

void ApplyPoliceIgnoreFlags(uint64_t pedPtr, bool on) {
    uint64_t comp = GetPlayerComponent(pedPtr);
    if (comp == 0) {
        return;
    }
    uint32_t flags = 0;
    if (!Injector::ReadValue(comp + Offsets::PlayerCompFlags16, flags)) {
        return;
    }
    if (on) {
        flags |= (1U << 4);
        flags &= ~(1U << 5); // inverted bit 5
    } else {
        flags &= ~(1U << 4);
        flags |= (1U << 5);
    }
    Injector::WriteValue(comp + Offsets::PlayerCompFlags16, flags);
}

void UpdateStatusSnapshot() {
    const auto& t = Injector::GetTarget();
    if (!Injector::IsReady()) {
        return;
    }

    uint64_t pedPtr = 0;
    uint64_t vehPtr = 0;
    int clock[8]    = {};

    Injector::ReadValue(t.ebootBase + Offsets::LocalPlayerPed, pedPtr);
    Injector::ReadValue(t.ebootBase + Offsets::LocalPlayerVeh, vehPtr);
    Injector::ReadMem(t.ebootBase + Offsets::GameClock, clock, sizeof(clock));

    g_status.pedPtr         = pedPtr;
    g_status.vehPtr         = vehPtr;
    g_status.clockHour      = clock[4];
    g_status.clockMinute    = clock[5];
    g_status.scrThreadReady = Invoker::HasScriptThread();

    if ((g_tickCounter % 15) == 0) {
        float rain = 0.0f;
        float snow = 0.0f;
        if (Injector::ReadValue(t.ebootBase + Offsets::WeatherRainLevel, rain) &&
            rain >= 0.0f && rain <= 10.0f) {
            g_status.rainLevel = rain;
        }
        if (Injector::ReadValue(t.ebootBase + Offsets::WeatherSnowLevel, snow) &&
            snow >= 0.0f && snow <= 10.0f) {
            g_status.snowLevel = snow;
        }
        uint32_t sIdx = 0, wIdx = 0;
        if (Injector::ReadValue(t.ebootBase + Offsets::WeatherSeasonIdx, sIdx) && sIdx < 16u) {
            g_status.weatherSeason = static_cast<int>(sIdx);
        }
        if (Injector::ReadValue(t.ebootBase + Offsets::WeatherCycleIdx, wIdx) && wIdx < 64u) {
            g_status.weatherIndex = static_cast<int>(wIdx);
        }
        uint8_t wBlock = 0;
        if (Injector::ReadValue(t.ebootBase + Offsets::WeatherBlockBool, wBlock)) {
            g_status.freezeWeather = (wBlock != 0);
        }
        if (pedPtr != 0) {
            uint64_t comp = GetPlayerComponent(pedPtr);
            int32_t wanted = -1;
            if (comp != 0 && Injector::ReadValue(comp + Offsets::WantedLevel, wanted)) {
                g_status.wantedLevel = wanted;
            } else {
                g_status.wantedLevel = -1;
            }
        } else {
            g_status.wantedLevel = -1;
        }
    }
}

void CleanupLegacyHooks() {
    if (!Injector::IsReady()) {
        return;
    }
    struct LegacyHook {
        uint64_t rva;
        const uint8_t* legacyOn;
        const uint8_t* origOff;
        size_t size;
        const char* label;
    };
    static const uint8_t kLegacyHealth1[6] = { 0xE9, 0x3B, 0xDF, 0xF6, 0x06, 0x90 };
    static const uint8_t kLegacyHealth2[6] = { 0xE9, 0xAB, 0xF4, 0xF6, 0x06, 0x90 };
    static const uint8_t kLegacyStamina[6] = { 0xE9, 0xCB, 0xBC, 0x10, 0x06, 0x90 };
    static const uint8_t kLegacyWanted[7]  = { 0xE9, 0x13, 0x5C, 0xB8, 0x06, 0x90, 0x90 };
    static const LegacyHook kLegacyHooks[] = {
        { 0x01FFB4C0ULL, kLegacyHealth1, kHealthHook1Off, sizeof(kLegacyHealth1), "LegacyHealth1" },
        { 0x01FFA050ULL, kLegacyHealth2, kHealthHook2Off, sizeof(kLegacyHealth2), "LegacyHealth2" },
        { 0x02E5D930ULL, kLegacyStamina, kStaminaHookOff, sizeof(kLegacyStamina), "LegacyStamina" },
        { 0x023E3FE8ULL, kLegacyWanted,  kClearWantedHookOff, sizeof(kLegacyWanted), "LegacyClearWanted" },
    };
    const auto& t = Injector::GetTarget();
    uint8_t cur[8]{};
    for (const auto& h : kLegacyHooks) {
        if (Injector::ReadMem(t.ebootBase + h.rva, cur, h.size) &&
            memcmp(cur, h.legacyOn, h.size) == 0) {
            Injector::WriteMem(t.ebootBase + h.rva, h.origOff, h.size);
            Injector::LogMsg("Restored pre-relocation %s hook at RVA 0x%llx",
                             h.label, static_cast<unsigned long long>(h.rva));
        }
    }
}

void CaptureOriginalTimingGlobals() {
    if (g_origTimingSaved || !Injector::IsReady()) {
        return;
    }
    const auto& t = Injector::GetTarget();
    uint32_t us = 0;
    uint8_t lock = 0xFFu;
    if (Injector::ReadValue(t.ebootBase + Offsets::FrameTimeUsGlobal, us) && us > 0 && us <= 1000000u) {
        g_origFrameTimeUs = us;
    }
    if (Injector::ReadValue(t.ebootBase + Offsets::VblankLockGlobal, lock)) {
        g_origVblankLock = lock;
    }
    g_origTimingSaved = true;
}

template <size_t N>
bool ToggleViPatch(const char* name, const Offsets::MemoryPatch (&patches)[N], bool on, bool& statusField) {
    bool wasOn = Injector::IsPatchApplied(patches, N);
    if (wasOn == on) {
        statusField = on;
        Injector::LogMsg("VI-Patch '%s': already %s", name, on ? "active" : "inactive");
        return true;
    }
    bool ok = Injector::ApplyPatches(patches, N, on);
    statusField = Injector::IsPatchApplied(patches, N);
    if (ok) {
        Injector::LogMsg("VI-Patch '%s': verified & %s", name, on ? "applied" : "restored");
        SaveCurrentConfig();
    } else {
        Injector::LogMsg("VI-Patch '%s': skipped (verification failed)", name);
    }
    return ok;
}

} // namespace

void Init() {
    memset(&g_status, 0, sizeof(g_status));
    memset(&g_spawn, 0, sizeof(g_spawn));
    g_autoSaveReady           = false;
    g_fastRunDiagDone         = false;
    g_status.wantedLevel      = -1;
    g_status.runSpeedPct      = 150;
    g_status.frozenHour       = 12;
    g_status.colorMode        = 0;
    g_status.warpIntoVehicle  = false;
    g_status.deleteOldVehicle = false;

    if (!Injector::IsReady()) {
        return;
    }

    // Unhook any pre-relocation cheat jumps left in memory before probing/applying caves.
    CleanupLegacyHooks();

    // Probe any already-installed cheat & VI-Patch states before loading config/defaults.
    g_status.godmode          = Injector::IsPatchApplied(kHealthPatches, sizeof(kHealthPatches) / sizeof(kHealthPatches[0]));
    g_status.unlimitedStamina = Injector::IsPatchApplied(kStaminaPatches, sizeof(kStaminaPatches) / sizeof(kStaminaPatches[0]));
    g_status.neverWanted      = Injector::IsPatchApplied(kClearWantedPatches, sizeof(kClearWantedPatches) / sizeof(kClearWantedPatches[0]));
    g_status.infiniteAmmo     = Injector::IsPatchApplied(kAmmoPatches, sizeof(kAmmoPatches) / sizeof(kAmmoPatches[0]));

    g_status.patchFps40       = Injector::IsPatchApplied(ViPatches::kFps40Patches, sizeof(ViPatches::kFps40Patches) / sizeof(ViPatches::kFps40Patches[0]));
    g_status.patchFps60       = !g_status.patchFps40 && Injector::IsPatchApplied(ViPatches::kFps60Patches, sizeof(ViPatches::kFps60Patches) / sizeof(ViPatches::kFps60Patches[0]));
    g_status.patchRes1080p    = Injector::IsPatchApplied(ViPatches::kRes1080pPatches, sizeof(ViPatches::kRes1080pPatches) / sizeof(ViPatches::kRes1080pPatches[0]));
    g_status.patchWeatherFix  = Injector::IsPatchApplied(ViPatches::kWeatherFixPatches, sizeof(ViPatches::kWeatherFixPatches) / sizeof(ViPatches::kWeatherFixPatches[0]));
    g_status.patchCloseGameFix = Injector::IsPatchApplied(ViPatches::kCloseGameFixPatches, sizeof(ViPatches::kCloseGameFixPatches) / sizeof(ViPatches::kCloseGameFixPatches[0]));
    g_status.patchFirstPerson = Injector::IsPatchApplied(ViPatches::kFirstPersonPatches, sizeof(ViPatches::kFirstPersonPatches) / sizeof(ViPatches::kFirstPersonPatches[0]));
    g_status.patchSkipIntro   = Injector::IsPatchApplied(ViPatches::kSkipIntroPatches, sizeof(ViPatches::kSkipIntroPatches) / sizeof(ViPatches::kSkipIntroPatches[0]));
    g_status.patchMandyLucia  = Injector::IsPatchApplied(ViPatches::kMandyLuciaPatches, sizeof(ViPatches::kMandyLuciaPatches) / sizeof(ViPatches::kMandyLuciaPatches[0]));
    g_status.patchNoClothing  = Injector::IsPatchApplied(ViPatches::kNoClothingPatches, sizeof(ViPatches::kNoClothingPatches) / sizeof(ViPatches::kNoClothingPatches[0]));
    g_status.patchNoVignette  = Injector::IsPatchApplied(ViPatches::kNoVignettePatches, sizeof(ViPatches::kNoVignettePatches) / sizeof(ViPatches::kNoVignettePatches[0]));
    g_status.patchNoDof       = Injector::IsPatchApplied(ViPatches::kNoDofPatches, sizeof(ViPatches::kNoDofPatches) / sizeof(ViPatches::kNoDofPatches[0]));
    g_status.patchNoLensFlare = Injector::IsPatchApplied(ViPatches::kNoLensFlarePatches, sizeof(ViPatches::kNoLensFlarePatches) / sizeof(ViPatches::kNoLensFlarePatches[0]));

    if (g_status.patchFps60 || g_status.patchFps40) {
        g_origTimingSaved = true; // Preserve already-patched frame-time fallback.
    } else {
        CaptureOriginalTimingGlobals();
    }

    Config::Data cfg{};
    const bool loadedFromFile = Config::Load(cfg);

    g_status.runSpeedPct      = cfg.runSpeedPct;
    g_status.frozenHour       = cfg.clockHour;
    g_status.warpIntoVehicle  = cfg.warpIntoVehicle;
    g_status.deleteOldVehicle = cfg.deleteOldVehicle;
    SetDisplayMode(cfg.colorMode);

    if (cfg.patchFps40) {
        SetPatchFps40(true);
    } else if (cfg.patchFps60 || !loadedFromFile) {
        if (!g_status.patchFps40) {
            SetPatchFps60(true);
        }
    } else {
        if (g_status.patchFps40) SetPatchFps40(false);
        if (g_status.patchFps60) SetPatchFps60(false);
    }

    SetPatchCloseGameFix(loadedFromFile ? cfg.patchCloseGameFix : true);
    SetPatchWeatherFix(loadedFromFile ? cfg.patchWeatherFix : true);
    if (loadedFromFile) {
        SetPatch1080p(cfg.patchRes1080p);
        SetPatchFirstPerson(cfg.patchFirstPerson);
        SetPatchSkipIntro(cfg.patchSkipIntro);
        SetPatchMandyLucia(cfg.patchMandyLucia);
        SetPatchNoClothing(cfg.patchNoClothing);
        SetPatchNoVignette(cfg.patchNoVignette);
        SetPatchNoDof(cfg.patchNoDof);
        SetPatchNoLensFlare(cfg.patchNoLensFlare);

        if (cfg.godmode)          SetGodmode(true);
        if (cfg.unlimitedStamina) SetUnlimitedStamina(true);
        if (cfg.fastRun)          SetFastRun(true, cfg.runSpeedPct);
        if (cfg.neverWanted)      SetNeverWanted(true);
        if (cfg.policeIgnore)     SetPoliceIgnore(true);
        if (cfg.infiniteAmmo)     SetInfiniteAmmo(true);
        if (cfg.vehicleGodmode)   SetVehicleGodmode(true);
        if (cfg.freezeWeather)    SetFreezeWeather(true);
        if (cfg.freezeTime)       SetFreezeTime(true);
    }

    Injector::LogMsg("VI-Patch 'Uncensored Experimental Patch': N/A (no bytes/offsets in VI-Patch-main for PPSA38500 01.002.001)");

    g_autoSaveReady = true;
    SaveCurrentConfig();
}

void Shutdown() {
    g_autoSaveReady = false;
    if (!Injector::IsReady() || !Injector::IsTargetAlive()) {
        return;
    }
    if (g_status.godmode)          SetGodmode(false);
    if (g_status.unlimitedStamina) SetUnlimitedStamina(false);
    if (g_status.fastRun)          SetFastRun(false, 100);
    if (g_status.neverWanted)      SetNeverWanted(false);
    if (g_status.policeIgnore)     SetPoliceIgnore(false);
    if (g_status.infiniteAmmo)     SetInfiniteAmmo(false);
    if (g_status.vehicleGodmode)   SetVehicleGodmode(false);
}

void Tick() {
    if (!Injector::IsReady()) {
        return;
    }
    ++g_tickCounter;
    UpdateStatusSnapshot();
    StepVehicleSpawn();

    if (g_status.pedPtr != 0 && (g_tickCounter % 5) == 0 && g_status.fastRun) {
        ApplyFastRunValue(g_status.pedPtr, static_cast<float>(g_status.runSpeedPct) / 100.0f, !g_fastRunDiagDone);
        g_fastRunDiagDone = true;
    }

    if ((g_tickCounter % 15) != 0) {
        return;
    }

    if (g_status.freezeTime) {
        Invoker::CallEngine(Offsets::ClockSetTime, static_cast<uint64_t>(g_status.frozenHour), 0, 0);
    }

    if (g_status.pedPtr == 0) {
        return;
    }

    if (g_status.neverWanted && g_status.wantedLevel > 0) {
        Invoker::CallEngine(Offsets::SetPlayerWanted, g_status.pedPtr, 0, 1, 1, 1);
    }

    if (g_status.policeIgnore) {
        ApplyPoliceIgnoreFlags(g_status.pedPtr, true);
    }

    if (g_status.vehicleGodmode && g_status.vehPtr != 0) {
        Invoker::CallEngine(Offsets::VehicleFix, g_status.vehPtr);
    }

    // Script natives are invoked ONLY if an active RAGE scrThread is hooked.
    if (Invoker::HasScriptThread()) {
        Entity ped = PLAYER::PLAYER_PED_ID();
        if (ped) {
            if (g_status.godmode) {
                PLAYER::SET_PLAYER_INVINCIBLE(ped, 1);
            }
            if (g_status.unlimitedStamina) {
                PED::SET_PED_STAMINA_FULL_FRACTION(ped, 1.0f);
            }
        }
    }
}

const Status& GetStatus() {
    return g_status;
}

void SetGodmode(bool on) {
    g_status.godmode = on;
    Injector::ApplyPatches(kHealthPatches, sizeof(kHealthPatches) / sizeof(kHealthPatches[0]), on);
    if (Invoker::HasScriptThread()) {
        if (Entity ped = PLAYER::PLAYER_PED_ID()) {
            PLAYER::SET_PLAYER_INVINCIBLE(ped, on ? 1 : 0);
        }
    }
    SaveCurrentConfig();
}

void SetUnlimitedStamina(bool on) {
    g_status.unlimitedStamina = on;
    Injector::ApplyPatches(kStaminaPatches, sizeof(kStaminaPatches) / sizeof(kStaminaPatches[0]), on);
    if (on && Invoker::HasScriptThread()) {
        if (Entity ped = PLAYER::PLAYER_PED_ID()) {
            PED::SET_PED_STAMINA_FULL_FRACTION(ped, 1.0f);
        }
    }
    SaveCurrentConfig();
}

void SetFastRun(bool on, int speedPct) {
    g_status.fastRun     = on;
    g_status.runSpeedPct = speedPct;
    g_fastRunDiagDone    = true;
    if (g_status.pedPtr != 0) {
        float mult = on ? (static_cast<float>(speedPct) / 100.0f) : 1.0f;
        ApplyFastRunValue(g_status.pedPtr, mult, true);
    }
    SaveCurrentConfig();
}

void HealPlayer() {
    Invoker::CallEngine(Offsets::CheatHealRepair);
    uint32_t handle = ReadPedHandle(g_status.pedPtr);
    if (handle != 0) {
        Invoker::CallEngine(Offsets::HealthRestore, handle);
    }
    if (g_status.vehPtr != 0) {
        Invoker::CallEngine(Offsets::VehicleFix, g_status.vehPtr);
    }
}

void SetNeverWanted(bool on) {
    g_status.neverWanted = on;
    Injector::ApplyPatches(kClearWantedPatches, sizeof(kClearWantedPatches) / sizeof(kClearWantedPatches[0]), on);
    if (on && g_status.pedPtr != 0) {
        Invoker::CallEngine(Offsets::SetPlayerWanted, g_status.pedPtr, 0, 1, 1, 1);
        g_status.wantedLevel = 0;
    }
    SaveCurrentConfig();
}

void SetWantedLevel(int stars) {
    if (stars < 0) stars = 0;
    if (stars > 6) stars = 6;
    g_status.wantedTarget = stars;

    if (stars > 0 && g_status.neverWanted) {
        SetNeverWanted(false);
    }
    if (g_status.pedPtr != 0) {
        Invoker::CallEngine(Offsets::SetPlayerWanted, g_status.pedPtr, static_cast<uint64_t>(stars), 1, 1, 1);
    }
    g_status.wantedLevel = stars;
}

void WantedStep(int delta) {
    if (delta > 0) {
        if (g_status.neverWanted) {
            SetNeverWanted(false);
        }
        Invoker::CallEngine(Offsets::CheatWantedUp);
    } else if (delta < 0) {
        Invoker::CallEngine(Offsets::CheatWantedDown);
    }
}

void SetPoliceIgnore(bool on) {
    g_status.policeIgnore = on;
    if (g_status.pedPtr != 0) {
        ApplyPoliceIgnoreFlags(g_status.pedPtr, on);
    }
    SaveCurrentConfig();
}

void SetInfiniteAmmo(bool on) {
    g_status.infiniteAmmo = on;
    Injector::ApplyPatches(kAmmoPatches, sizeof(kAmmoPatches) / sizeof(kAmmoPatches[0]), on);
    SaveCurrentConfig();
}

void RepairVehicle() {
    if (g_status.vehPtr != 0) {
        Invoker::CallEngine(Offsets::VehicleFix, g_status.vehPtr);
    }
}

void SetVehicleGodmode(bool on) {
    g_status.vehicleGodmode = on;
    if (on && g_status.vehPtr != 0) {
        Invoker::CallEngine(Offsets::VehicleFix, g_status.vehPtr);
    }
    SaveCurrentConfig();
}

void BoostVehicle() {
    if (!Invoker::HasScriptThread()) {
        return;
    }
    Entity ped = PLAYER::PLAYER_PED_ID();
    if (!ped) {
        return;
    }
    Entity veh = PED::_0x1BAF6545A8D34CFD(ped);
    if (!veh) {
        veh = PED::GET_VEHICLE_PED_IS_IN(ped, 1);
    }
    if (!veh) {
        return;
    }

    VEHICLE::_0xD264EE6C33562751(veh, 45.0f);
    Vector3 fwd = ENTITY::GET_ENTITY_FORWARD_VECTOR(veh);
    Vector3 vel = ENTITY::GET_ENTITY_SPEED_VECTOR(veh, 0);
    vel.x += fwd.x * 25.0f;
    vel.y += fwd.y * 25.0f;
    vel.z += fwd.z * 5.0f;
    ENTITY::SET_ENTITY_VELOCITY(veh, vel);
}

void SetSpawnWarp(bool on) {
    g_status.warpIntoVehicle = on;
    SaveCurrentConfig();
}

void SetDeleteOldVehicle(bool on) {
    g_status.deleteOldVehicle = on;
    SaveCurrentConfig();
}

bool SpawnVehicleByModel(uint64_t hash, const char* name) {
    if (!Injector::IsReady() || g_spawn.active || g_status.pedPtr == 0) {
        return false;
    }

    uint32_t model = 0;
    if (!LookupModel(hash, model)) {
        Injector::Notify("Unknown model: %s", name ? name : "?");
        return false;
    }

    const auto& t = Injector::GetTarget();
    const uint64_t reqAddr   = t.sharedAddr + offsetof(CaveIpc::SharedState, spawnReq);
    const uint64_t modelAddr = t.sharedAddr + offsetof(CaveIpc::SharedState, spawnModel);
    const uint64_t auxAddr   = t.sharedAddr + offsetof(CaveIpc::SharedState, spawnAux);

    uint16_t zeroReq = 0;
    uint8_t  zeroAux[16] = {};
    Injector::WriteValue(reqAddr, zeroReq);
    Injector::WriteValue(modelAddr, model);
    Injector::WriteMem(auxAddr, zeroAux, sizeof(zeroAux));

    g_spawn.active     = true;
    g_spawn.hash       = hash;
    g_spawn.startMs    = NowMs();
    g_spawn.name       = name;
    g_status.spawnBusy = true;

    Invoker::CallEngine(Offsets::StreamRequest,
                        reqAddr,
                        modelAddr,
                        t.ebootBase + Offsets::StreamCtx,
                        0, 9, 1, 0,
                        auxAddr);
    return true;
}

void NextWeather() {
    if (!Injector::IsReady()) {
        return;
    }
    const auto& t = Injector::GetTarget();
    // Temporarily allow CheatWeather to advance even if Freeze Weather is armed.
    if (g_status.freezeWeather) {
        uint8_t zero = 0;
        Injector::WriteValue(t.ebootBase + Offsets::WeatherBlockBool, zero);
    }
    Invoker::CallEngine(Offsets::CheatWeather);
    if (g_status.freezeWeather) {
        uint8_t one = 1;
        Injector::WriteValue(t.ebootBase + Offsets::WeatherBlockBool, one);
    }
    Injector::LogMsg("World: cycled weather via engine CheatWeather (0x%llx)",
                     static_cast<unsigned long long>(Offsets::CheatWeather));
}

void SetFreezeWeather(bool on) {
    if (!Injector::IsReady()) {
        return;
    }
    g_status.freezeWeather = on;
    uint8_t val = on ? 1u : 0u;
    Injector::WriteValue(Injector::GetTarget().ebootBase + Offsets::WeatherBlockBool, val);
    Injector::LogMsg("World: Freeze Weather %s (byte_D796D50=%u)", on ? "ON" : "OFF", val);
    SaveCurrentConfig();
}

void SetClockHour(int hour) {
    if (!Injector::IsReady()) {
        return;
    }
    if (hour < 0) hour = 0;
    if (hour > 23) hour = 23;
    g_status.frozenHour  = hour;
    g_status.clockHour   = hour;
    g_status.clockMinute = 0;
    Invoker::CallEngine(Offsets::ClockSetTime, static_cast<uint64_t>(hour), 0, 0);
    SaveCurrentConfig();
}

void SetFreezeTime(bool on) {
    g_status.freezeTime = on;
    if (on) {
        if (g_status.clockHour >= 0 && g_status.clockHour <= 23 && g_autoSaveReady) {
            g_status.frozenHour = g_status.clockHour;
        }
        Invoker::CallEngine(Offsets::ClockSetTime, static_cast<uint64_t>(g_status.frozenHour), 0, 0);
    }
    SaveCurrentConfig();
}

void SetPatchFps60(bool on) {
    if (!Injector::IsReady()) {
        return;
    }
    if (on && g_status.patchFps40) {
        SetPatchFps40(false);
    }
    CaptureOriginalTimingGlobals();
    ToggleViPatch("60 FPS", ViPatches::kFps60Patches, on, g_status.patchFps60);

    const auto& t = Injector::GetTarget();
    if (g_status.patchFps60) {
        uint32_t us = 16666u;
        Injector::WriteValue(t.ebootBase + Offsets::FrameTimeUsGlobal, us);
    } else if (!g_status.patchFps40) {
        Injector::WriteValue(t.ebootBase + Offsets::FrameTimeUsGlobal, g_origFrameTimeUs);
    }
}

void SetPatchFps40(bool on) {
    if (!Injector::IsReady()) {
        return;
    }
    if (on && g_status.patchFps60) {
        SetPatchFps60(false);
    }
    CaptureOriginalTimingGlobals();
    ToggleViPatch("40 FPS", ViPatches::kFps40Patches, on, g_status.patchFps40);

    const auto& t = Injector::GetTarget();
    if (g_status.patchFps40) {
        uint32_t us = 25000u;
        uint8_t lock = 3u;
        Injector::WriteValue(t.ebootBase + Offsets::FrameTimeUsGlobal, us);
        Injector::WriteValue(t.ebootBase + Offsets::VblankLockGlobal, lock);
    } else if (!g_status.patchFps60) {
        Injector::WriteValue(t.ebootBase + Offsets::FrameTimeUsGlobal, g_origFrameTimeUs);
        Injector::WriteValue(t.ebootBase + Offsets::VblankLockGlobal, g_origVblankLock);
    }
}

void SetPatch1080p(bool on) {
    ToggleViPatch("1080p", ViPatches::kRes1080pPatches, on, g_status.patchRes1080p);
}

void SetPatchWeatherFix(bool on) {
    ToggleViPatch("Weather fix", ViPatches::kWeatherFixPatches, on, g_status.patchWeatherFix);
}

void SetPatchCloseGameFix(bool on) {
    ToggleViPatch("Close game fix", ViPatches::kCloseGameFixPatches, on, g_status.patchCloseGameFix);
}

void SetPatchFirstPerson(bool on) {
    ToggleViPatch("First person", ViPatches::kFirstPersonPatches, on, g_status.patchFirstPerson);
}

void SetPatchSkipIntro(bool on) {
    ToggleViPatch("Skip intro logos", ViPatches::kSkipIntroPatches, on, g_status.patchSkipIntro);
}

void SetPatchMandyLucia(bool on) {
    ToggleViPatch("Mandy replaces Lucia", ViPatches::kMandyLuciaPatches, on, g_status.patchMandyLucia);
}

void SetPatchNoClothing(bool on) {
    ToggleViPatch("No clothing", ViPatches::kNoClothingPatches, on, g_status.patchNoClothing);
}

void SetPatchNoVignette(bool on) {
    ToggleViPatch("No Vignette", ViPatches::kNoVignettePatches, on, g_status.patchNoVignette);
}

void SetPatchNoDof(bool on) {
    ToggleViPatch("No depth of field", ViPatches::kNoDofPatches, on, g_status.patchNoDof);
}

void SetPatchNoLensFlare(bool on) {
    ToggleViPatch("No lens flare", ViPatches::kNoLensFlarePatches, on, g_status.patchNoLensFlare);
}

void SetDisplayMode(int mode) {
    if (mode < 0) mode = 0;
    if (mode > 3) mode = 3;
    g_status.colorMode = mode;
    const auto& t = Injector::GetTarget();
    if (Injector::IsReady() && t.sharedAddr) {
        Injector::WriteValue<uint32_t>(
            t.sharedAddr + offsetof(CaveIpc::SharedState, colorMode),
            static_cast<uint32_t>(mode));
    }
    SaveCurrentConfig();
}

} // namespace Cheats
