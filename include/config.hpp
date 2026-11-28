#pragma once
#include <stdint.h>

namespace Config {

struct Data {
    bool godmode;
    bool unlimitedStamina;
    bool fastRun;
    int  runSpeedPct;
    bool neverWanted;
    bool policeIgnore;
    bool infiniteAmmo;
    bool vehicleGodmode;
    bool warpIntoVehicle;
    bool deleteOldVehicle;
    bool freezeWeather;
    bool freezeTime;
    int  clockHour;
    int  colorMode;

    // VI-Patch persistent toggles
    bool patchFps60;
    bool patchFps40;
    bool patchRes1080p;
    bool patchWeatherFix;
    bool patchCloseGameFix;
    bool patchFirstPerson;
    bool patchSkipIntro;
    bool patchMandyLucia;
    bool patchNoClothing;
    bool patchNoVignette;
    bool patchNoDof;
    bool patchNoLensFlare;
};

// Initializes defaults; returns true if an existing config.json was loaded from disk.
bool Load(Data& out);

// Writes current config.json to the writable PS5 storage path.
bool Save(const Data& in);

// Returns active config.json path (or "(none)" if unavailable).
const char* ActivePath();

} // namespace Config
