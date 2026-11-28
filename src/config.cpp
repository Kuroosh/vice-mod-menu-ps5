#include "config.hpp"
#include "injector.hpp"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

namespace Config {

namespace {

enum class Kind : uint8_t { Bool, Int };

struct FieldDesc {
    const char* key;
    Kind        kind;
    size_t      offset;
    int         minVal;
    int         maxVal;
};

constexpr FieldDesc kFields[] = {
    { "godmode",           Kind::Bool, offsetof(Data, godmode),           0,   1 },
    { "unlimitedStamina",  Kind::Bool, offsetof(Data, unlimitedStamina),  0,   1 },
    { "fastRun",           Kind::Bool, offsetof(Data, fastRun),           0,   1 },
    { "runSpeedPct",       Kind::Int,  offsetof(Data, runSpeedPct),       100, 250 },
    { "neverWanted",       Kind::Bool, offsetof(Data, neverWanted),       0,   1 },
    { "policeIgnore",      Kind::Bool, offsetof(Data, policeIgnore),      0,   1 },
    { "infiniteAmmo",      Kind::Bool, offsetof(Data, infiniteAmmo),      0,   1 },
    { "vehicleGodmode",    Kind::Bool, offsetof(Data, vehicleGodmode),    0,   1 },
    { "warpIntoVehicle",   Kind::Bool, offsetof(Data, warpIntoVehicle),   0,   1 },
    { "deleteOldVehicle",  Kind::Bool, offsetof(Data, deleteOldVehicle),  0,   1 },
    { "freezeWeather",     Kind::Bool, offsetof(Data, freezeWeather),     0,   1 },
    { "freezeTime",        Kind::Bool, offsetof(Data, freezeTime),        0,   1 },
    { "clockHour",         Kind::Int,  offsetof(Data, clockHour),         0,   23 },
    { "colorMode",         Kind::Int,  offsetof(Data, colorMode),         0,   3 },
    { "patchFps60",        Kind::Bool, offsetof(Data, patchFps60),        0,   1 },
    { "patchFps40",        Kind::Bool, offsetof(Data, patchFps40),        0,   1 },
    { "patchRes1080p",     Kind::Bool, offsetof(Data, patchRes1080p),     0,   1 },
    { "patchWeatherFix",   Kind::Bool, offsetof(Data, patchWeatherFix),   0,   1 },
    { "patchCloseGameFix", Kind::Bool, offsetof(Data, patchCloseGameFix), 0,   1 },
    { "patchFirstPerson",  Kind::Bool, offsetof(Data, patchFirstPerson),  0,   1 },
    { "patchSkipIntro",    Kind::Bool, offsetof(Data, patchSkipIntro),    0,   1 },
    { "patchMandyLucia",   Kind::Bool, offsetof(Data, patchMandyLucia),   0,   1 },
    { "patchNoClothing",   Kind::Bool, offsetof(Data, patchNoClothing),   0,   1 },
    { "patchNoVignette",   Kind::Bool, offsetof(Data, patchNoVignette),   0,   1 },
    { "patchNoDof",        Kind::Bool, offsetof(Data, patchNoDof),        0,   1 },
    { "patchNoLensFlare",  Kind::Bool, offsetof(Data, patchNoLensFlare),  0,   1 },
};

constexpr size_t kFieldCount = sizeof(kFields) / sizeof(kFields[0]);

struct PathCandidate {
    const char* parent1;
    const char* parent2;
    const char* file;
};

constexpr PathCandidate kCandidates[] = {
    { "/data",      "/data/ViceModMenu",      "/data/ViceModMenu/config.json" },
    { "/user/data", "/user/data/ViceModMenu", "/user/data/ViceModMenu/config.json" },
    { nullptr,      nullptr,                  "/tmp/ViceModMenu_config.json" },
};

char g_activePath[128] = "";

void EnsureDir(const char* dir) {
    if (!dir) {
        return;
    }
    if (mkdir(dir, 0777) != 0 && errno != EEXIST) {
        Injector::LogMsg("Config: mkdir('%s') errno=%d", dir, errno);
    }
}

void SetDefaults(Data& out) {
    memset(&out, 0, sizeof(out));
    out.runSpeedPct       = 150;
    out.clockHour         = 12;
    out.colorMode         = 0;
    out.patchFps60        = true;
    out.patchWeatherFix   = true;
    out.patchCloseGameFix = true;
}

const char* SkipWs(const char* p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        ++p;
    }
    return p;
}

void ParseJsonBuffer(const char* buf, Data& out) {
    auto* base = reinterpret_cast<uint8_t*>(&out);
    for (size_t i = 0; i < kFieldCount; ++i) {
        const auto& f = kFields[i];
        char needle[64];
        snprintf(needle, sizeof(needle), "\"%s\"", f.key);
        const char* pos = strstr(buf, needle);
        if (!pos) {
            continue;
        }
        pos += strlen(needle);
        pos = SkipWs(pos);
        if (*pos != ':') {
            continue;
        }
        pos = SkipWs(pos + 1);

        if (f.kind == Kind::Bool) {
            bool val = *reinterpret_cast<const bool*>(base + f.offset);
            if (strncmp(pos, "true", 4) == 0) {
                val = true;
            } else if (strncmp(pos, "false", 5) == 0) {
                val = false;
            } else if (*pos == '1' || *pos == '0') {
                val = (*pos == '1');
            }
            *reinterpret_cast<bool*>(base + f.offset) = val;
        } else {
            char* endPtr = nullptr;
            long v = strtol(pos, &endPtr, 10);
            if (endPtr != pos) {
                int iv = static_cast<int>(v);
                if (iv < f.minVal) iv = f.minVal;
                if (iv > f.maxVal) iv = f.maxVal;
                *reinterpret_cast<int*>(base + f.offset) = iv;
            }
        }
    }
}

bool SelectWritablePath() {
    if (g_activePath[0] != '\0') {
        return true;
    }
    for (const auto& c : kCandidates) {
        EnsureDir(c.parent1);
        EnsureDir(c.parent2);
        FILE* f = fopen(c.file, "a");
        if (f) {
            fclose(f);
            snprintf(g_activePath, sizeof(g_activePath), "%s", c.file);
            Injector::LogMsg("Config: selected writable path '%s'", g_activePath);
            return true;
        }
        Injector::LogMsg("Config: path '%s' not writable (errno=%d)", c.file, errno);
    }
    return false;
}

} // namespace

bool Load(Data& out) {
    SetDefaults(out);

    for (const auto& c : kCandidates) {
        FILE* f = fopen(c.file, "r");
        if (!f) {
            continue;
        }
        char buf[4096];
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        buf[n] = '\0';

        snprintf(g_activePath, sizeof(g_activePath), "%s", c.file);
        ParseJsonBuffer(buf, out);
        Injector::LogMsg("Config: loaded %zu bytes from '%s'", n, g_activePath);
        return true;
    }

    SelectWritablePath();
    Injector::LogMsg("Config: no existing config.json, using defaults (path='%s')",
                     g_activePath[0] ? g_activePath : "(unavailable)");
    return false;
}

bool Save(const Data& in) {
    if (!SelectWritablePath()) {
        return false;
    }

    FILE* f = fopen(g_activePath, "w");
    if (!f) {
        Injector::LogMsg("Config: save failed for '%s' (errno=%d)", g_activePath, errno);
        return false;
    }

    const auto* base = reinterpret_cast<const uint8_t*>(&in);
    fprintf(f, "{\n");
    for (size_t i = 0; i < kFieldCount; ++i) {
        const auto& fld = kFields[i];
        const char* comma = (i + 1 < kFieldCount) ? "," : "";
        if (fld.kind == Kind::Bool) {
            bool v = *reinterpret_cast<const bool*>(base + fld.offset);
            fprintf(f, "  \"%s\": %s%s\n", fld.key, v ? "true" : "false", comma);
        } else {
            int v = *reinterpret_cast<const int*>(base + fld.offset);
            fprintf(f, "  \"%s\": %d%s\n", fld.key, v, comma);
        }
    }
    fprintf(f, "}\n");
    fflush(f);
    fclose(f);
    Injector::LogMsg("Config: saved '%s'", g_activePath);
    return true;
}

const char* ActivePath() {
    return g_activePath[0] ? g_activePath : "(none)";
}

} // namespace Config
