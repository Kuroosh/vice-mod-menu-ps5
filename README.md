## First Mod Menu for GTA VI

<img src="assets/1.jpg" alt="GPU Mod Menu Ingame auf PS5" width="720" />
<img src="assets/2.jpg" alt="GPU Mod Menu Ingame auf PS5" width="720" />
<img src="assets/3.jpg" alt="GPU Mod Menu Ingame auf PS5" width="720" />
## Vice Mod Menu Free (PS5)

A standalone PS5 payload (`Vice_Mod_Menu.elf`) for **Grand Theft Auto VI** (`PPSA38500`, Version `01.002.001`) tested on PS5 Firmwares `12.20` and `13.60`. Renders a flicker-free **Miami Vice Neon** hardware overlay on the right side of the screen directly inside the game via a **GPU/DCB render path** (`PACKET3_DMA_DATA` in `DcbSetFlipHook`) with HDR10 & SDR auto-detection, tiered `WC_GARLIC` DirectMemory allocation, shader-guarded swapchain buffer verification, persistent JSON settings, and integrated `VI-Patch` toggles.

---

## PS5 Firmware Compatibility (`PPSA38500 v01.002.001`)

| PS5 Firmware | Mod / Cheat Status | Notes |
|---|---|---|
| **12.20** | **Tested / Working** | Fully tested baseline (cheats, `VI-Patch`, GPU/DCB overlay) |
| **13.60** | **Tested / Working** | Verified stable after FW `13.60` tiered DirectMemory, shader-guard & swapchain buffer discovery fixes |
| **Other Firmwares** *(e.g. `< 12.20`, `12.40`–`13.50`, `> 13.60`)* | **Untested** | May require different offsets or buffer layouts; no guarantees on untested firmware versions |

---

## Architecture & Rendering

- **Pure GPU/DCB Overlay (`VICE_ENABLE_CPU_BLIT = 0`)**:
  - No asynchronous CPU writes into active swapchain framebuffers.
  - Allocates a `WC_GARLIC` GPU+CPU DirectMemory buffer with adaptive size tiers (`Tier 0`: `1024×640` / `0x280000`, `Tier 1`: `640×384` / `0x0F0000`, `Tier 2`: `512×256` / `0x080000`, `Tier 3`: `512×128` / `0x040000`) aligned to PS5 `128×128` 64 KB macro-tiles at the right edge of the 4K framebuffer (`X = 3840 - tilesW × 128`, `Y = 256`).
  - **Shader-Guard & Swapchain Discovery**: Rejects memory ranges containing AMD RDNA2/GCN shader markers (`S_ENDPGM` / `S_WAITCNT`) or PM4/pointer tables, and verifies true display swapchain targets before enabling GPU DMA.
  - **`snapshotSeq` Caching**: Pixels are only re-rendered into the GPU buffer when the menu snapshot changes; steady frames only enqueue lightweight PM4 `PACKET3_DMA_DATA` packets (7 Dwords / 28 bytes per tile row).
  - **DCB Bounds Protection**: Enqueued into the active Flip-DCB right before `sceAgcDcbSetFlip` after verifying the DCB cursor (`+0x10`) and available ring headroom (`+0x120` bytes reserve for `sceAgcDcbSetFlip`), preventing ring overflows, GPU faults, and gameplay light/shadow flickering.
- **Safe Re-Inject**:
  - Uses a `0x1800`-byte RX code cave (`0x08F6A800`), disarms `ready` and restores GOT hooks with a `50 ms` drain before updating the cave stub, and reuses an already-allocated GPU overlay buffer on re-attach.

---

## Features

- **Player**: Godmode, Unlimited Stamina, Fast Run (`100%`–`250%`), Heal Player
- **Wanted / Police**: Never Wanted, Wanted Level (`0`–`6`), Wanted Level `+1` / `-1`, Police Ignore Player
- **Weapons**: Infinite Ammo (offline memory-cave patch; `GIVE_ITEM` is inventory-service gated offline)
- **Vehicle & 254-Vehicle Spawner**:
  - **254 categorized vehicles** across 15 categories
  - Quick spawns (`Zorrusso`, `Annihilator`, `Sanchez`), Warp Into Vehicle, Delete Previous Vehicle
  - Repair Vehicle, Vehicle Godmode, Vehicle Boost
- **World & Weather**:
  - `Next Weather (Engine Cycle)`, `Weather Fix (Seasons/Rain)`, `Freeze Weather`
  - Live `Weather` / `Season` index plus `Rain` & `Snow` level readout
  - `Set Clock Hour (0–23)` and `Freeze Time`
- **Integrated `VI-Patch` Mods (`PPSA38500 01.002.001`)**:
  - **Enabled by default on injection**: `60 FPS`, `Close Game Fix`, `Weather Fix`
  - **Mutually exclusive frame-rate locks**: `60 FPS` vs. `40 FPS` (switching cleanly restores stock bytes before applying the other)
  - Optional toggles: `1080p Render Mode`, `First Person`, `No Clothing`, `Skip Intro Logos`, `Mandy -> Lucia (New Game)`, `No Vignette`, `No Depth of Field`, `No Lens Flare`
- **Persistent Config (`config.json`)**:
  - Automatically loads and saves all toggles, `VI-Patch` selections, clock/weather states, and display mode to `/data/ViceModMenu/config.json` (with fallback to `/user/data/ViceModMenu/config.json` or `/tmp/ViceModMenu_config.json`)
- **Info & Display**: Manual override or auto-detection for `HDR10` / `SDR-RGBA` / `SDR-BGRA`, live Ped/Vehicle pointers, clock, wanted level, and script thread status.

---

## Controls

| Input | Action |
|---|---|
| **`L3 + R3`** | Open / Close Menu (masked on toggle frame to prevent in-game R3 focus) |
| **D-Pad Up / Down** | Navigate menu items |
| **D-Pad Left / Right** | Adjust sliders / cycle options |
| **`Cross (X)`** | Confirm / Toggle |
| **`Circle (O)`** | Back / Close menu |
| **`R3 + D-Pad Right`** *(in-game)* | Toggle First Person on foot *(when `First Person` patch is ON)* |
| **Hold `D-Pad Down` + `R3`** *(in-game)* | Toggle No Clothing on Jason / Lucia / Mandy *(when `No Clothing` patch is ON)* |

---

## Build & Deployment

### Prerequisites
- [`ps5-payload-sdk`](https://github.com/ps5-payloaddev/sdk) checked out at `../ps5-payload-sdk` (or set `PS5_PAYLOAD_SDK=/path/to/sdk`)
- `clang`, `ld.lld`, `llvm-objcopy`, `llvm-nm`, and `python3`

### Compile
```bash
make clean && make -j4
```
Produces the position-independent in-game cave stub (`build/cave_stub.bin`) embedded into `Vice_Mod_Menu.elf`.

### Deploy to PS5
Start GTA VI (`PPSA38500 01.002.001`), then send `Vice_Mod_Menu.elf` via your payload loader:
```bash
make deploy PS5_HOST=<PS5_IP> PS5_PORT=9021
```
Monitor diagnostic logs (PID lookup, version check, GOT hooks, `GpuDma` buffer allocation/cursor diagnostics, `VI-Patch` status, and `config.json` path) via `klogsrv`. On successful attachment a PS5 notification confirms:
`Vice Mod Menu Free active! L3 + R3 | discord.gg/qREf3Kepmb`

---

## Paid Version & Discord

**Coming Soon — Vice Mod Menu Paid:**
A **Paid Version** with significantly more features, expanded modding tools, VIP updates, and priority support is releasing soon!

Join our Discord for news, updates, and early access: **https://discord.gg/qREf3Kepmb**

---

## Credits

- **HoldMySocks** ([github.com/holdmysocks](https://github.com/holdmysocks)) — Special thanks for performing the first PS5 Firmware `13.60` tests and helping stabilize and bring up the mod menu cleanly on FW `13.60`.

---

## Disclaimer

This project is intended strictly for educational purposes, reverse-engineering research, and offline single-player modding on jailbroken PS5 consoles running `Grand Theft Auto VI (PPSA38500 v01.002.001)`. Do not use online or to disrupt other players.
