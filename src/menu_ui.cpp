#include "menu_ui.hpp"
#include "cave_ipc.hpp"
#include "cheats.hpp"
#include "injector.hpp"
#include "ps5_types.hpp"
#include "vehicles.hpp"

#include <ps5/klog.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

namespace MenuUI {

namespace {

using PageFn = void (*)();

constexpr uint32_t kOpenCombo = Ps5Types::PAD_L3 | Ps5Types::PAD_R3;
constexpr uint32_t kBlockedWhileOpen =
    Ps5Types::PAD_UP | Ps5Types::PAD_DOWN | Ps5Types::PAD_LEFT |
    Ps5Types::PAD_RIGHT | Ps5Types::PAD_CROSS | Ps5Types::PAD_CIRCLE;

constexpr int kMaxDepth = 8;
constexpr int kMaxItems = 64;

struct MenuItem {
  char text[CaveIpc::kMaxTextLen];
  char value[CaveIpc::kMaxValLen];
  bool disabled;
};

struct Level {
  PageFn page;
  char title[CaveIpc::kMaxTextLen];
  int selected;
  Vehicles::Category vehCat;
};

Level g_stack[kMaxDepth]{};
int g_depth = 0;
bool g_open = false;

MenuItem g_items[kMaxItems]{};
int g_count = 0;

uint32_t g_held = 0;
uint32_t g_pressed = 0;
uint64_t g_downAtMs[32] = {};
uint64_t g_repeatMs[32] = {};
uint64_t g_lastToggleMs = 0;
bool g_comboLatch = false;

bool g_select = false;
bool g_left = false;
bool g_right = false;
PageFn g_nextPage = nullptr;
const char *g_nextTitle = nullptr;
Vehicles::Category g_nextVehCat = Vehicles::Category::Supercars;

// UI backing values (synced from Cheats::GetStatus() at page render time where
// applicable)
bool g_godmode = false;
bool g_unlimStamina = false;
bool g_fastRun = false;
int g_runSpeedPct = 150;
bool g_neverWanted = false;
int g_wantedStars = 0;
bool g_policeIgnore = false;
bool g_unlimAmmo = false;
bool g_vehGodmode = false;
bool g_warpIntoVeh = false;
bool g_deleteOldVeh = false;
bool g_freezeTime = false;
int g_clockHour = 12;
int g_colorMode = 0; // 0=Auto, 1=HDR10, 2=SDR-RGBA, 3=SDR-BGRA

uint64_t NowMs() {
  struct timeval tv{};
  gettimeofday(&tv, nullptr);
  return static_cast<uint64_t>(tv.tv_sec) * 1000ULL +
         static_cast<uint64_t>(tv.tv_usec) / 1000ULL;
}

void UpdateInput(uint32_t liveButtons) {
  uint32_t prev = g_held;
  g_held = liveButtons;
  g_pressed = g_held & ~prev;

  uint64_t now = NowMs();
  for (int i = 0; i < 32; ++i) {
    if (g_pressed & (1u << i)) {
      g_downAtMs[i] = now;
      g_repeatMs[i] = now;
    }
  }
}

bool Repeat(uint32_t button) {
  if (g_pressed & button) {
    return true;
  }
  if (!(g_held & button)) {
    return false;
  }
  int bit = __builtin_ctz(button);
  uint64_t now = NowMs();
  if (now - g_downAtMs[bit] > 350 && now - g_repeatMs[bit] > 90) {
    g_repeatMs[bit] = now;
    return true;
  }
  return false;
}

MenuItem *AddItem(const char *text, bool disabled) {
  if (g_count >= kMaxItems) {
    return nullptr;
  }
  MenuItem *it = &g_items[g_count++];
  snprintf(it->text, sizeof(it->text), "%s", text);
  it->value[0] = '\0';
  it->disabled = disabled;
  return it;
}

bool IsCurrent() { return (g_count - 1) == g_stack[g_depth].selected; }

bool Action(const char *text, bool disabled = false) {
  MenuItem *it = AddItem(text, disabled);
  return it && !disabled && IsCurrent() && g_select;
}

bool Toggle(const char *text, bool *value) {
  MenuItem *it = AddItem(text, false);
  if (!it) {
    return false;
  }
  bool changed = IsCurrent() && g_select;
  if (changed) {
    *value = !*value;
  }
  snprintf(it->value, sizeof(it->value), "%s", *value ? "ON" : "OFF");
  return changed;
}

bool IntSlider(const char *text, int *value, int minVal, int maxVal, int step) {
  MenuItem *it = AddItem(text, false);
  if (!it) {
    return false;
  }
  bool changed = false;
  if (IsCurrent()) {
    if (g_left) {
      *value = (*value - step < minVal) ? maxVal : (*value - step);
      changed = true;
    }
    if (g_right) {
      *value = (*value + step > maxVal) ? minVal : (*value + step);
      changed = true;
    }
    if (g_select) {
      changed = true;
    }
  }
  snprintf(it->value, sizeof(it->value), "< %d >", *value);
  return changed;
}

bool Choice(const char *text, int *value, const char *const *labels,
            int count) {
  MenuItem *it = AddItem(text, false);
  if (!it) {
    return false;
  }
  bool changed = false;
  if (IsCurrent()) {
    if (g_left) {
      *value = (*value - 1 + count) % count;
      changed = true;
    }
    if (g_right || g_select) {
      *value = (*value + 1) % count;
      changed = true;
    }
  }
  snprintf(it->value, sizeof(it->value), "< %s >", labels[*value]);
  return changed;
}

void Submenu(const char *text, PageFn page,
             Vehicles::Category cat = Vehicles::Category::Supercars) {
  MenuItem *it = AddItem(text, false);
  if (!it) {
    return;
  }
  snprintf(it->value, sizeof(it->value), ">");
  if (IsCurrent() && g_select) {
    g_nextPage = page;
    g_nextTitle = text;
    g_nextVehCat = cat;
  }
}

void Label(const char *text) { AddItem(text, true); }

void SpawnByName(const char *name) {
  for (int i = 0; i < Vehicles::kModelCount; ++i) {
    const char *a = Vehicles::kModels[i].name;
    const char *b = name;
    while (*a && *b && ((*a | 32) == (*b | 32))) {
      ++a;
      ++b;
    }
    if (!*a && !*b) {
      Cheats::SpawnVehicleByModel(Vehicles::kModels[i].hash,
                                  Vehicles::kModels[i].name);
      return;
    }
  }
}

void PlayerPage() {
  const auto &st = Cheats::GetStatus();
  g_godmode = st.godmode;
  g_unlimStamina = st.unlimitedStamina;
  g_fastRun = st.fastRun;
  g_runSpeedPct = st.runSpeedPct;

  if (Toggle("Godmode", &g_godmode)) {
    Cheats::SetGodmode(g_godmode);
  }
  if (Toggle("Unlimited Stamina", &g_unlimStamina)) {
    Cheats::SetUnlimitedStamina(g_unlimStamina);
  }
  if (Toggle("Fast Run", &g_fastRun)) {
    Cheats::SetFastRun(g_fastRun, g_runSpeedPct);
  }
  if (IntSlider("Run Speed (%)", &g_runSpeedPct, 100, 250, 15)) {
    if (g_fastRun) {
      Cheats::SetFastRun(true, g_runSpeedPct);
    }
  }
  if (Action("Heal Player")) {
    Cheats::HealPlayer();
  }
}

void WantedPage() {
  const auto &st = Cheats::GetStatus();
  g_neverWanted = st.neverWanted;
  g_policeIgnore = st.policeIgnore;

  if (Toggle("Never Wanted", &g_neverWanted)) {
    Cheats::SetNeverWanted(g_neverWanted);
  }
  if (IntSlider("Wanted Level (0-6)", &g_wantedStars, 0, 6, 1)) {
    Cheats::SetWantedLevel(g_wantedStars);
    g_neverWanted = Cheats::GetStatus().neverWanted;
  }
  if (Action("Wanted Level +1")) {
    Cheats::WantedStep(+1);
  }
  if (Action("Wanted Level -1")) {
    Cheats::WantedStep(-1);
  }
  if (Toggle("Police Ignore Player", &g_policeIgnore)) {
    Cheats::SetPoliceIgnore(g_policeIgnore);
  }
}

void WeaponsPage() {
  const auto &st = Cheats::GetStatus();
  g_unlimAmmo = st.infiniteAmmo;

  if (Toggle("Infinite Ammo", &g_unlimAmmo)) {
    Cheats::SetInfiniteAmmo(g_unlimAmmo);
  }
  Label("Give Weapons: Offline Blocked");
  Label("GIVE_ITEM fails (No Inventory)");
}

void VehicleCategoryPage() {
  const Vehicles::Category cat = g_stack[g_depth].vehCat;
  const bool busy = Cheats::GetStatus().spawnBusy;

  for (int i = 0; i < Vehicles::kModelCount; ++i) {
    const auto &m = Vehicles::kModels[i];
    if (m.category == cat) {
      if (Action(m.name, busy)) {
        Cheats::SpawnVehicleByModel(m.hash, m.name);
      }
    }
  }
}

void VehicleSpawnerPage() {
  const bool busy = Cheats::GetStatus().spawnBusy;
  if (Toggle("Warp Into Vehicle", &g_warpIntoVeh)) {
    Cheats::SetSpawnWarp(g_warpIntoVeh);
  }
  if (Toggle("Delete Previous Vehicle", &g_deleteOldVeh)) {
    Cheats::SetDeleteOldVehicle(g_deleteOldVeh);
  }
  if (Action("Quick: Zorrusso", busy))
    SpawnByName("zorrusso");
  if (Action("Quick: Annihilator", busy))
    SpawnByName("annihilator");
  if (Action("Quick: Sanchez", busy))
    SpawnByName("sanchez");

  constexpr int catCount =
      sizeof(Vehicles::kCategories) / sizeof(Vehicles::kCategories[0]);
  for (int i = 0; i < catCount; ++i) {
    Submenu(Vehicles::kCategories[i].title, VehicleCategoryPage,
            Vehicles::kCategories[i].id);
  }
}

void VehiclePage() {
  Submenu("Vehicle Spawner", VehicleSpawnerPage);
  if (Action("Repair Vehicle")) {
    Cheats::RepairVehicle();
  }
  if (Toggle("Vehicle Godmode", &g_vehGodmode)) {
    Cheats::SetVehicleGodmode(g_vehGodmode);
  }
  if (Action("Vehicle Boost")) {
    Cheats::BoostVehicle();
  }
}

void WorldPage() {
  const auto &st = Cheats::GetStatus();
  bool weatherFix = st.patchWeatherFix;
  bool freezeWeather = st.freezeWeather;
  g_freezeTime = st.freezeTime;
  g_clockHour = st.frozenHour;

  if (Action("Next Weather (Engine Cycle)")) {
    Cheats::NextWeather();
  }
  if (Toggle("Weather Fix (Seasons/Rain)", &weatherFix)) {
    Cheats::SetPatchWeatherFix(weatherFix);
  }
  if (Toggle("Freeze Weather", &freezeWeather)) {
    Cheats::SetFreezeWeather(freezeWeather);
  }
  if (IntSlider("Set Clock Hour (0-23)", &g_clockHour, 0, 23, 1)) {
    Cheats::SetClockHour(g_clockHour);
  }
  if (Toggle("Freeze Time", &g_freezeTime)) {
    Cheats::SetFreezeTime(g_freezeTime);
  }

  char line[CaveIpc::kMaxTextLen];
  snprintf(line, sizeof(line), "Weather #%d S%d | Clock %02d:%02d",
           st.weatherIndex, st.weatherSeason, st.clockHour, st.clockMinute);
  Label(line);
  snprintf(line, sizeof(line), "Rain %.2f | Snow %.2f", st.rainLevel,
           st.snowLevel);
  Label(line);
}

void ViPatchPage() {
  const auto &st = Cheats::GetStatus();
  bool fps60 = st.patchFps60;
  bool fps40 = st.patchFps40;
  bool res1080p = st.patchRes1080p;
  bool weatherFix = st.patchWeatherFix;
  bool closeFix = st.patchCloseGameFix;
  bool firstPers = st.patchFirstPerson;
  bool noCloth = st.patchNoClothing;
  bool skipIntro = st.patchSkipIntro;
  bool mandyLucia = st.patchMandyLucia;
  bool noVig = st.patchNoVignette;
  bool noDof = st.patchNoDof;
  bool noLens = st.patchNoLensFlare;

  if (Toggle("60 FPS (Needs 120 Hz)", &fps60)) {
    Cheats::SetPatchFps60(fps60);
  }
  if (Toggle("40 FPS (Needs 120 Hz)", &fps40)) {
    Cheats::SetPatchFps40(fps40);
  }
  if (Toggle("1080p Render Mode", &res1080p)) {
    Cheats::SetPatch1080p(res1080p);
  }
  if (Toggle("Weather Fix", &weatherFix)) {
    Cheats::SetPatchWeatherFix(weatherFix);
  }
  if (Toggle("Close Game Fix", &closeFix)) {
    Cheats::SetPatchCloseGameFix(closeFix);
  }
  if (Toggle("First Person (R3 + Right)", &firstPers)) {
    Cheats::SetPatchFirstPerson(firstPers);
  }
  if (Toggle("No Clothing (Down + R3)", &noCloth)) {
    Cheats::SetPatchNoClothing(noCloth);
  }
  if (Toggle("Skip Intro Logos", &skipIntro)) {
    Cheats::SetPatchSkipIntro(skipIntro);
  }
  if (Toggle("Mandy -> Lucia (New Game)", &mandyLucia)) {
    Cheats::SetPatchMandyLucia(mandyLucia);
  }
  if (Toggle("No Vignette", &noVig)) {
    Cheats::SetPatchNoVignette(noVig);
  }
  if (Toggle("No Depth of Field", &noDof)) {
    Cheats::SetPatchNoDof(noDof);
  }
  if (Toggle("No Lens Flare", &noLens)) {
    Cheats::SetPatchNoLensFlare(noLens);
  }
  Label("Uncensored AU/NZ: N/A (No data)");
}

void InfoPage() {
  const auto &st = Cheats::GetStatus();
  char line[CaveIpc::kMaxTextLen];
  g_colorMode = st.colorMode;

  static const char *const kColorLabels[] = {"Auto", "HDR10", "SDR-RGBA",
                                             "SDR-BGRA"};
  if (Choice("Display Mode", &g_colorMode, kColorLabels, 4)) {
    Cheats::SetDisplayMode(g_colorMode);
  }

  snprintf(line, sizeof(line), "Title: PPSA38500 01.002.001");
  Label(line);
  snprintf(line, sizeof(line), "Ped: 0x%llX",
           static_cast<unsigned long long>(st.pedPtr));
  Label(line);
  snprintf(line, sizeof(line), "Veh: 0x%llX",
           static_cast<unsigned long long>(st.vehPtr));
  Label(line);
  snprintf(line, sizeof(line), "Wanted: %d | Clock: %02d:%02d", st.wantedLevel,
           st.clockHour, st.clockMinute);
  Label(line);
  snprintf(line, sizeof(line), "Script Thread: %s",
           st.scrThreadReady ? "Active" : "Inactive (Engine)");
  Label(line);
}

void PremiumPage() {
  Label("VICE MOD MENU - PREMIUM");
  Label("All 254 Vehicles & VIP Features");
  Label("Exclusive Updates & Support");
  Label("Join Discord now:");
  Label("https://discord.gg/qREf3Kepmb");
}

void RootPage() {
  Submenu("Player", PlayerPage);
  Submenu("Wanted / Police", WantedPage);
  Submenu("Weapons", WeaponsPage);
  Submenu("Vehicle", VehiclePage);
  Submenu("Vehicle Spawner", VehicleSpawnerPage);
  Submenu("World & Weather", WorldPage);
  Submenu("VI-Patch Mods", ViPatchPage);
  Submenu("Info & Display", InfoPage);
  Submenu("\x01 Premium Version", PremiumPage);
}

static CaveIpc::OverlaySnapshot g_lastSnap{};
static bool g_hasLastSnap = false;

static void FitFieldChars(char *buf, size_t bufCap, size_t maxChars) {
  if (!buf || bufCap == 0) {
    return;
  }
  if (maxChars >= bufCap) {
    maxChars = bufCap - 1;
  }
  const size_t cur = strlen(buf);
  if (cur <= maxChars) {
    return;
  }
  if (maxChars >= 3) {
    buf[maxChars - 2] = '.';
    buf[maxChars - 1] = '.';
  }
  buf[maxChars] = '\0';
}

void PublishSnapshot() {
  const auto &target = Injector::GetTarget();
  if (!Injector::IsReady() || !target.sharedAddr) {
    return;
  }

  const uint64_t overlayAddr =
      target.sharedAddr + offsetof(CaveIpc::SharedState, overlay);

  if (!g_open) {
    Injector::WriteValue<uint32_t>(
        overlayAddr + offsetof(CaveIpc::OverlaySnapshot, menuOpen), 0);
    Injector::WriteValue<uint32_t>(
        target.sharedAddr + offsetof(CaveIpc::SharedState, padBlockMask), 0);
    g_hasLastSnap = false;
    return;
  }

  struct TierMetrics {
    uint32_t width;
    uint32_t padX;
    uint32_t scale;
    uint32_t titleScale;
    uint32_t subScale;
  };
  static constexpr TierMetrics kTierMetrics[4] = {
      {1024u, 24u, 3u, 5u, 3u},
      {640u, 20u, 2u, 3u, 2u},
      {512u, 16u, 2u, 3u, 1u},
      {512u, 16u, 1u, 2u, 1u},
  };
  uint32_t tierIdx = 0;
  Injector::ReadValue(
      target.sharedAddr + offsetof(CaveIpc::SharedState, gpuRenderTier),
      tierIdx);
  if (tierIdx > 3u) {
    tierIdx = 0u;
  }
  const TierMetrics &tm = kTierMetrics[tierIdx];
  const uint32_t innerPx = tm.width - 2u * tm.padX;
  const uint32_t rowGlyph = 8u * tm.scale;
  const uint32_t subGlyph = 8u * tm.subScale;
  const uint32_t titleGlyph = 8u * tm.titleScale;

  CaveIpc::OverlaySnapshot snap{};
  snap.menuOpen = 1;
  snap.busy = 0;
  snprintf(snap.title, sizeof(snap.title), "VICE MOD MENU");
  if (g_depth == 0) {
    snprintf(snap.subtitle, sizeof(snap.subtitle),
             "HOME  |  PPSA38500  |  L3+R3");
  } else {
    snprintf(snap.subtitle, sizeof(snap.subtitle), "HOME > %s",
             g_stack[g_depth].title);
  }
  FitFieldChars(snap.title, sizeof(snap.title), innerPx / titleGlyph);
  FitFieldChars(snap.subtitle, sizeof(snap.subtitle), innerPx / subGlyph);

  uint32_t maxRowsRaw = 0;
  int maxVis = CaveIpc::kMaxRows;
  if (Injector::ReadValue(
          target.sharedAddr + offsetof(CaveIpc::SharedState, gpuMaxRows),
          maxRowsRaw) &&
      maxRowsRaw >= 1u && maxRowsRaw <= static_cast<uint32_t>(CaveIpc::kMaxRows)) {
    maxVis = static_cast<int>(maxRowsRaw);
  }

  const int selected = g_stack[g_depth].selected;
  const int first = selected >= maxVis ? (selected - maxVis + 1) : 0;
  int visible = g_count - first;
  if (visible > maxVis)
    visible = maxVis;
  if (visible < 0)
    visible = 0;

  snap.count = visible;
  snap.selected = selected;
  snap.first = first;
  snprintf(snap.footer, sizeof(snap.footer), "[X] OK  [O] Back  [</>] Adj");
  snprintf(snap.counter, sizeof(snap.counter), "%d/%d",
           g_count ? (selected + 1) : 0, g_count);
  snprintf(snap.promoFooter, sizeof(snap.promoFooter),
           "Paid soon: discord.gg/qREf3Kepmb");
  const uint32_t counterPx =
      static_cast<uint32_t>(strlen(snap.counter)) * subGlyph + 16u;
  const uint32_t footMaxPx =
      (innerPx > counterPx) ? (innerPx - counterPx) : 0u;
  FitFieldChars(snap.footer, sizeof(snap.footer), footMaxPx / subGlyph);
  FitFieldChars(snap.promoFooter, sizeof(snap.promoFooter),
                innerPx / subGlyph);

  for (int i = 0; i < visible; ++i) {
    snprintf(snap.rows[i].text, sizeof(snap.rows[i].text), "%s",
             g_items[first + i].text);
    snprintf(snap.rows[i].value, sizeof(snap.rows[i].value), "%s",
             g_items[first + i].value);
    const size_t vLen = strlen(snap.rows[i].value);
    const uint32_t valPx =
        vLen ? (static_cast<uint32_t>(vLen) * rowGlyph + 16u) : 0u;
    const uint32_t rowMaxPx = (innerPx > valPx) ? (innerPx - valPx) : 0u;
    FitFieldChars(snap.rows[i].text, sizeof(snap.rows[i].text),
                  rowMaxPx / rowGlyph);
    snap.rows[i].disabled = g_items[first + i].disabled ? 1 : 0;
  }

  // Avoid redundant busy=1 IPC writes when snapshot contents have not changed
  // (eliminates idle flash in large submenus).
  if (g_hasLastSnap && memcmp(&snap, &g_lastSnap, sizeof(snap)) == 0) {
    return;
  }

  const size_t payloadBytes =
      (visible > 10)
          ? (offsetof(CaveIpc::OverlaySnapshot, rows) +
             static_cast<size_t>(visible) * sizeof(CaveIpc::OverlayRow) -
             offsetof(CaveIpc::OverlaySnapshot, title))
          : (sizeof(snap) - offsetof(CaveIpc::OverlaySnapshot, title));

  static uint32_t s_snapSeq = 0;
  ++s_snapSeq;
  if (s_snapSeq == 0) {
    ++s_snapSeq;
  }

  Injector::WriteValue<uint32_t>(
      overlayAddr + offsetof(CaveIpc::OverlaySnapshot, busy), 1);
  Injector::WriteMem(overlayAddr + offsetof(CaveIpc::OverlaySnapshot, title),
                     &snap.title, payloadBytes);
  Injector::WriteValue<uint32_t>(
      target.sharedAddr + offsetof(CaveIpc::SharedState, snapshotSeq),
      s_snapSeq);
  Injector::WriteValue<uint32_t>(
      overlayAddr + offsetof(CaveIpc::OverlaySnapshot, menuOpen), 1);
  Injector::WriteValue<uint32_t>(
      overlayAddr + offsetof(CaveIpc::OverlaySnapshot, busy), 0);
  if (!g_hasLastSnap) {
    Injector::WriteValue<uint32_t>(
        target.sharedAddr + offsetof(CaveIpc::SharedState, padBlockMask),
        kBlockedWhileOpen);
  }

  g_lastSnap = snap;
  g_hasLastSnap = true;
}

} // namespace

void Init() {
  g_depth = 0;
  g_open = false;
  g_held = 0;
  g_pressed = 0;
  g_lastToggleMs = 0;
  g_comboLatch = false;
  g_hasLastSnap = false;
  memset(&g_lastSnap, 0, sizeof(g_lastSnap));
  g_stack[0].page = RootPage;
  g_stack[0].selected = 0;
  g_stack[0].vehCat = Vehicles::Category::Supercars;
  snprintf(g_stack[0].title, sizeof(g_stack[0].title), "Vice Mod Menu");
}

void Tick(uint32_t liveButtons) {
  UpdateInput(liveButtons);

  const uint64_t now = NowMs();
  const bool comboDown = (g_held & kOpenCombo) == kOpenCombo;
  if (!comboDown) {
    g_comboLatch = false;
  }

  const bool comboTrigger =
      comboDown && !g_comboLatch && (now - g_lastToggleMs >= 250ULL);
  if (comboTrigger) {
    g_comboLatch = true;
    g_lastToggleMs = now;
    g_open = !g_open;

    printf("[ViceModMenu] Menu %s (buttons=0x%08x)\n",
           g_open ? "OPEN" : "CLOSE", liveButtons);
    fflush(stdout);
    klog_printf("ViceModMenu: Menu %s (buttons=0x%08x)\n",
                g_open ? "OPEN" : "CLOSE", liveButtons);

    if (g_open) {
      g_count = 0;
      g_nextPage = nullptr;
      g_select = g_left = g_right = false;
      g_stack[g_depth].page();
    }
    PublishSnapshot();
    return;
  }

  if (!g_open) {
    return;
  }

  Level &lvl = g_stack[g_depth];
  g_select = (g_pressed & Ps5Types::PAD_CROSS) != 0;
  g_left = Repeat(Ps5Types::PAD_LEFT);
  g_right = Repeat(Ps5Types::PAD_RIGHT);
  bool up = Repeat(Ps5Types::PAD_UP);
  bool down = Repeat(Ps5Types::PAD_DOWN);
  bool back = (g_pressed & Ps5Types::PAD_CIRCLE) != 0;

  g_count = 0;
  g_nextPage = nullptr;
  g_nextTitle = nullptr;
  lvl.page();

  if (g_count > 0) {
    if (up) {
      lvl.selected = (lvl.selected - 1 + g_count) % g_count;
    }
    if (down) {
      lvl.selected = (lvl.selected + 1) % g_count;
    }
    if (lvl.selected >= g_count) {
      lvl.selected = g_count - 1;
    }
  }

  if (g_nextPage && g_depth < kMaxDepth - 1) {
    Level &next = g_stack[++g_depth];
    next.page = g_nextPage;
    next.selected = 0;
    next.vehCat = g_nextVehCat;
    snprintf(next.title, sizeof(next.title), "%s",
             g_nextTitle ? g_nextTitle : "Vice Mod Menu");
    g_count = 0;
    g_select = g_left = g_right = false;
    next.page();
  } else if (back) {
    if (g_depth > 0) {
      --g_depth;
      g_count = 0;
      g_select = g_left = g_right = false;
      g_stack[g_depth].page();
    } else {
      g_open = false;
    }
  }

  static uint32_t s_idlePublish = 0;
  const bool anyInput = up || down || g_select || g_left || g_right || back;
  if (anyInput || (++s_idlePublish % 15u) == 0u || !g_open) {
    PublishSnapshot();
  }
}

bool IsOpen() { return g_open; }

} // namespace MenuUI
