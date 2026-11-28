#pragma once
#include <stdint.h>

namespace Cheats {

struct Status {
    uint64_t pedPtr;
    uint64_t vehPtr;
    int      wantedLevel;
    int      clockHour;
    int      clockMinute;
    float    rainLevel;
    float    snowLevel;
    int      weatherSeason;
    int      weatherIndex;
    int      colorMode;
    bool     freezeWeather;
    bool     scrThreadReady;
    bool     godmode;
    bool     unlimitedStamina;
    bool     fastRun;
    bool     neverWanted;
    bool     policeIgnore;
    bool     infiniteAmmo;
    bool     vehicleGodmode;
    bool     warpIntoVehicle;
    bool     deleteOldVehicle;
    bool     spawnBusy;
    bool     freezeTime;
    int      frozenHour;
    int      wantedTarget;
    int      runSpeedPct; // 100..250

    // VI-Patch toggles (PPSA38500 01.002.001)
    bool     patchFps60;
    bool     patchFps40;
    bool     patchRes1080p;
    bool     patchWeatherFix;
    bool     patchCloseGameFix;
    bool     patchFirstPerson;
    bool     patchSkipIntro;
    bool     patchMandyLucia;
    bool     patchNoClothing;
    bool     patchNoVignette;
    bool     patchNoDof;
    bool     patchNoLensFlare;
};

void Init();
void Tick();
void Shutdown();

const Status& GetStatus();

void SetGodmode(bool on);
void SetUnlimitedStamina(bool on);
void SetFastRun(bool on, int speedPct);
void HealPlayer();

void SetNeverWanted(bool on);
void SetWantedLevel(int stars);
void WantedStep(int delta);
void SetPoliceIgnore(bool on);

void SetInfiniteAmmo(bool on);

void RepairVehicle();
void SetVehicleGodmode(bool on);
void BoostVehicle();

void SetSpawnWarp(bool on);
void SetDeleteOldVehicle(bool on);
bool SpawnVehicleByModel(uint64_t hash, const char* name);

// World & Weather
void NextWeather();
void SetFreezeWeather(bool on);
void SetClockHour(int hour);
void SetFreezeTime(bool on);

// VI-Patch controls
void SetPatchFps60(bool on);
void SetPatchFps40(bool on);
void SetPatch1080p(bool on);
void SetPatchWeatherFix(bool on);
void SetPatchCloseGameFix(bool on);
void SetPatchFirstPerson(bool on);
void SetPatchSkipIntro(bool on);
void SetPatchMandyLucia(bool on);
void SetPatchNoClothing(bool on);
void SetPatchNoVignette(bool on);
void SetPatchNoDof(bool on);
void SetPatchNoLensFlare(bool on);

void SetDisplayMode(int mode);

} // namespace Cheats
