#include "cave_ipc.hpp"
#include "font8x8.hpp"
#include <stdint.h>

// GPU-/DCB-Overlay-Pfad: CPU-Blitting in Swapchain-Framebuffer ist komplett deaktiviert.
#define VICE_ENABLE_CPU_BLIT 0

// Position-independent code stub injected into eboot.bin's RX code cave
// (0x08F6A800). Must have zero external library dependencies and zero
// relocations.

// Placed at exact offset 0x00 of the flat binary by scripts/cave.ld.
extern "C" {
[[gnu::section(".cave.header"), gnu::used]]
volatile CaveIpc::CaveHeader g_caveHeader = {
    CaveIpc::kHeaderMagic,
    CaveIpc::kHeaderVer,
    0, 0,
    0, 0, 0, 0,
    0, 0, 0, 0, 0, 0
};
}

namespace {

using PadReadState_t = int32_t (*)(int32_t, uint32_t *);
using RegisterBuffers2_t = int32_t (*)(int32_t, int32_t, int32_t,
                                       const uint64_t *, int32_t, const void *,
                                       int32_t, void *);
using SubmitFlip_t = int32_t (*)(int32_t, int32_t, uint32_t, int64_t);
using DcbSetFlip_t = uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t,
                                  uint64_t, uint64_t);
using NativeHandler_t = void (*)(CaveIpc::NativeCallContext *);
using EngineFn8_t = uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t,
                                 uint64_t, uint64_t, uint64_t, uint64_t);

inline const volatile CaveIpc::CaveHeader *Header() { return &g_caveHeader; }

inline CaveIpc::SharedState *Shared() {
  const volatile CaveIpc::CaveHeader *h = Header();
  if (!h->ready) {
    return nullptr;
  }
  uint64_t addr = h->sharedAddr;
  return addr ? reinterpret_cast<CaveIpc::SharedState *>(addr) : nullptr;
}

// ---------------------------------------------------------------------------
// GPU-/DCB-Overlay-Pfad: PM4 PACKET3_DMA_DATA (Opcode 0x50) + Adaptive Tiers
// ---------------------------------------------------------------------------
// 3840x2160 Framebuffer: 30 x 128x128 (64 KB) Makro-Kacheln pro Zeile.
// Unterstuetzte Tiers je nach verfuegbarem DirectMemory:
//   Tier 0: 8x5 (1024x640, 2.5 MB = 0x280000)
//   Tier 1: 5x3 ( 640x384, 960 KB = 0x0F0000)
//   Tier 2: 4x2 ( 512x256, 512 KB = 0x080000)
//   Tier 3: 4x1 ( 512x128, 256 KB = 0x040000)
constexpr uint32_t kBlocksPerRow = 30;
constexpr uint32_t kTileY0 = 2; // Y = 256
constexpr uint32_t kTileBytes = 65536u;
constexpr uint32_t kRows = CaveIpc::kMaxRows; // 8
constexpr uint32_t kMaxHeaderH = 120;
constexpr uint32_t kBorder = 2;
constexpr uint32_t kLeftBar = 6;

struct UiLayout {
  uint8_t tilesW, tilesH;
  uint8_t scale, titleScale, subScale, padX;
  uint8_t headerH, lineH, rowH, footerH;
  uint8_t titleY, subY, footY1, footY2;
};

static const UiLayout kLayouts[4] = {
    {8, 5, 3, 5, 3, 24, 120, 4, 52, 100, 18, 74, 16, 54}, // Tier 0: 1024x640
    {5, 3, 2, 3, 2, 20,  68, 2, 32,  58, 10, 42, 10, 34}, // Tier 1:  640x384
    {4, 2, 2, 3, 1, 16,  54, 2, 26,  44,  8, 38,  8, 24}, // Tier 2:  512x256
    {4, 1, 1, 2, 1, 16,  28, 2, 14,  28,  2, 19,  4, 16}, // Tier 3:  512x128
};

[[gnu::noinline]] uint32_t PackColor(uint8_t r, uint8_t g, uint8_t b,
                                     uint32_t effMode) {
  if (effMode == CaveIpc::COLOR_HDR10) {
    uint32_t r10 = (static_cast<uint32_t>(r) * 640u) / 255u;
    uint32_t g10 = (static_cast<uint32_t>(g) * 640u) / 255u;
    uint32_t b10 = (static_cast<uint32_t>(b) * 640u) / 255u;
    return (3u << 30) | (b10 << 20) | (g10 << 10) | r10;
  }
  if (effMode == CaveIpc::COLOR_SDR_BGRA) {
    return static_cast<uint32_t>(b) | (static_cast<uint32_t>(g) << 8) |
           (static_cast<uint32_t>(r) << 16) | 0xFF000000u;
  }
  return static_cast<uint32_t>(r) | (static_cast<uint32_t>(g) << 8) |
         (static_cast<uint32_t>(b) << 16) | 0xFF000000u;
}

inline uint32_t IntraTileOffset(uint32_t x, uint32_t y) {
  return ((x & 3u) << 2) | ((y & 7u) << 4) | (((x >> 2) & 1u) << 7) |
         ((((x >> 3) ^ (y >> 3)) & 1u) << 8) |
         ((((x >> 4) ^ (y >> 4)) & 1u) << 9) |
         ((((x >> 6) ^ (y >> 5)) & 1u) << 10) |
         ((((x >> 5) ^ (y >> 6)) & 1u) << 11) |
         (((y >> 3) & 1u) << 12) | (((x >> 4) & 1u) << 13) |
         (((y >> 6) & 1u) << 14) | (((x >> 6) & 1u) << 15);
}

inline uint32_t StrLen(const char *s, uint32_t maxLen) {
  uint32_t n = 0;
  while (n < maxLen && s[n] != '\0') {
    ++n;
  }
  return n;
}

[[gnu::noinline]] bool TextAtScaled(const char *s, uint32_t len, uint32_t ox,
                                    uint32_t oy, uint32_t scale, uint32_t px,
                                    uint32_t py) {
  uint32_t glyph = 8u * scale;
  if (py < oy || py >= oy + glyph || px < ox) {
    return false;
  }
  uint32_t ci = (px - ox) / glyph;
  if (ci >= len) {
    return false;
  }
  unsigned char ch = static_cast<unsigned char>(s[ci]);
  if (ch > 127) {
    ch = '?';
  }
  uint32_t col = ((px - ox) % glyph) / scale;
  uint32_t row = (py - oy) / scale;
  return (font8x8_basic[ch][row] & (1u << col)) != 0;
}

inline bool TextAtBold(const char *s, uint32_t len, uint32_t ox, uint32_t oy,
                       uint32_t scale, uint32_t px, uint32_t py) {
  if (TextAtScaled(s, len, ox, oy, scale, px, py)) {
    return true;
  }
  return px >= ox + 2u && TextAtScaled(s, len, ox, oy, scale, px - 2u, py);
}

struct Palette {
  uint32_t panelBg;
  uint32_t rowAlt;
  uint32_t cyan;
  uint32_t selBg;
  uint32_t text;
  uint32_t textDim;
  uint32_t valOff;
  uint32_t footerText;
};

[[gnu::noinline]] uint32_t SamplePixel(
    const UiLayout &lay, const CaveIpc::OverlaySnapshot &s, const Palette &pal,
    const uint32_t *headerGrad, const uint32_t *textLen, const uint32_t *valLen,
    const uint32_t *valX, uint32_t titleLen, uint32_t subLen,
    uint32_t footerLen, uint32_t counterLen, uint32_t counterX,
    uint32_t promoLen, uint32_t x, uint32_t y) {
  const uint32_t w = static_cast<uint32_t>(lay.tilesW) * 128u;
  const uint32_t h = static_cast<uint32_t>(lay.tilesH) * 128u;
  const uint32_t rowsTop =
      static_cast<uint32_t>(lay.headerH) + static_cast<uint32_t>(lay.lineH);

  if (x < kBorder || x >= w - kBorder || y < kBorder || y >= h - kBorder) {
    return pal.cyan;
  }
  if (y < lay.headerH) {
    if (x < kBorder + kLeftBar) {
      return pal.cyan;
    }
    if (TextAtBold(s.title, titleLen, lay.padX, lay.titleY, lay.titleScale, x,
                   y)) {
      return pal.text;
    }
    if (TextAtScaled(s.subtitle, subLen, lay.padX, lay.subY, lay.subScale, x,
                     y)) {
      return pal.cyan;
    }
    return headerGrad[y];
  }
  if (y < rowsTop) {
    return pal.cyan;
  }
  if (y >= h - lay.footerH) {
    uint32_t fTop = h - lay.footerH;
    if (y - fTop < 2u) {
      return pal.cyan;
    }
    if (TextAtScaled(s.footer, footerLen, lay.padX, fTop + lay.footY1,
                     lay.subScale, x, y)) {
      return pal.footerText;
    }
    if (counterLen > 0u && x >= counterX &&
        TextAtScaled(s.counter, counterLen, counterX, fTop + lay.footY1,
                     lay.subScale, x, y)) {
      return pal.cyan;
    }
    if (TextAtScaled(s.promoFooter, promoLen, lay.padX, fTop + lay.footY2,
                     lay.subScale, x, y)) {
      return pal.cyan;
    }
    return pal.panelBg;
  }

  uint32_t r = (y - rowsTop) / lay.rowH;
  if (static_cast<int32_t>(r) >= s.count || r >= kRows) {
    return pal.panelBg;
  }

  const CaveIpc::OverlayRow &it = s.rows[r];
  bool sel = (s.first + static_cast<int32_t>(r)) == s.selected;
  uint32_t rTop = rowsTop + r * lay.rowH;
  if (sel) {
    if (x < kBorder + kLeftBar || y == rTop || y == rTop + lay.rowH - 1u) {
      return pal.cyan;
    }
  }
  uint32_t bg = sel ? pal.selBg : ((r & 1u) ? pal.rowAlt : pal.panelBg);

  uint32_t fg = it.disabled ? pal.textDim : pal.text;
  if (it.disabled && textLen[r] >= 8u && it.text[0] == 'h' &&
      it.text[1] == 't' && it.text[4] == 's') {
    fg = pal.cyan;
  }
  uint32_t glyph = 8u * lay.scale;
  uint32_t ty = rTop + (lay.rowH - glyph) / 2u;

  if (y >= ty && y < ty + glyph) {
    if (x >= lay.padX &&
        TextAtScaled(it.text, textLen[r], lay.padX, ty, lay.scale, x, y)) {
      return fg;
    }
    if (valLen[r] > 0u && x >= valX[r] &&
        TextAtScaled(it.value, valLen[r], valX[r], ty, lay.scale, x, y)) {
      if (valLen[r] == 2u && it.value[0] == 'O' && it.value[1] == 'N') {
        return pal.cyan;
      }
      if (valLen[r] == 3u && it.value[0] == 'O' && it.value[1] == 'F') {
        return pal.valOff;
      }
      return sel ? pal.cyan : fg;
    }
  }
  return bg;
}

[[gnu::noinline]] void RenderOverlayToBuf(uint8_t *dstBuf, uint32_t tileX0,
                                          uint32_t tileY0, uint32_t blockStride,
                                          const UiLayout &lay,
                                          const CaveIpc::SharedState *st) {
  const CaveIpc::OverlaySnapshot &snap = st->overlay;
  int32_t count = snap.count;
  if (count < 1) count = 1;
  if (count > static_cast<int32_t>(kRows)) count = static_cast<int32_t>(kRows);

  uint32_t effMode = st->colorMode;
  if (effMode == CaveIpc::COLOR_AUTO) {
    effMode = st->detectedHdr ? CaveIpc::COLOR_HDR10 : CaveIpc::COLOR_SDR_RGBA;
  }

  const Palette pal = {
      PackColor(14, 10, 28, effMode),
      PackColor(20, 14, 38, effMode),
      PackColor(0, 238, 255, effMode),
      PackColor(210, 25, 130, effMode),
      PackColor(246, 244, 255, effMode),
      PackColor(185, 175, 215, effMode),
      PackColor(150, 140, 175, effMode),
      PackColor(210, 204, 235, effMode),
  };

  uint32_t headerGrad[kMaxHeaderH];
  const uint32_t hDenom = (lay.headerH > 1u) ? (lay.headerH - 1u) : 1u;
  for (uint32_t hy = 0; hy < lay.headerH; ++hy) {
    uint32_t t = (hy * 256u) / hDenom;
    headerGrad[hy] = PackColor(static_cast<uint8_t>(220u - ((175u * t) >> 8)),
                               static_cast<uint8_t>(30u - ((12u * t) >> 8)),
                               static_cast<uint8_t>(140u - ((55u * t) >> 8)),
                               effMode);
  }

  const uint32_t w = static_cast<uint32_t>(lay.tilesW) * 128u;
  const uint32_t h = static_cast<uint32_t>(lay.tilesH) * 128u;
  const uint32_t glyph = 8u * lay.scale;
  uint32_t textLen[kRows];
  uint32_t valLen[kRows];
  uint32_t valX[kRows];
  for (int32_t i = 0; i < count; ++i) {
    textLen[i] = StrLen(snap.rows[i].text, CaveIpc::kMaxTextLen);
    valLen[i] = StrLen(snap.rows[i].value, CaveIpc::kMaxValLen);
    uint32_t vw = valLen[i] * glyph;
    valX[i] = (vw + lay.padX < w) ? (w - lay.padX - vw) : lay.padX;
  }
  uint32_t titleLen = StrLen(snap.title, CaveIpc::kMaxTextLen);
  uint32_t subLen = StrLen(snap.subtitle, CaveIpc::kMaxTextLen);
  uint32_t footerLen = StrLen(snap.footer, 32);
  uint32_t counterLen = StrLen(snap.counter, 12);
  uint32_t cw = counterLen * (8u * lay.subScale);
  uint32_t counterX = (cw + lay.padX < w) ? (w - lay.padX - cw) : lay.padX;
  uint32_t promoLen = StrLen(snap.promoFooter, CaveIpc::kMaxTextLen);

  for (uint32_t y = 0; y < h; ++y) {
    for (uint32_t x = 0; x < w; ++x) {
      uint32_t px =
          SamplePixel(lay, snap, pal, headerGrad, textLen, valLen, valX,
                      titleLen, subLen, footerLen, counterLen, counterX,
                      promoLen, x, y);
      uint64_t tile =
          static_cast<uint64_t>(tileY0 + (y >> 7)) * blockStride +
          (tileX0 + (x >> 7));
      *reinterpret_cast<volatile uint32_t *>(
          dstBuf + ((tile << 16) | IntraTileOffset(x, y))) = px;
    }
  }
}

[[gnu::noinline]] bool ValidVa(uint64_t addr, uint64_t alignMask) {
  return addr >= 0x100000000ULL && addr < 0x1000000000000ULL &&
         (addr & alignMask) == 0;
}

[[gnu::noinline]] bool DropDma(CaveIpc::SharedState *s, uint32_t reason) {
  s->gpuLastDropReason = reason;
  s->gpuDmaDropped = s->gpuDmaDropped + 1u;
  return false;
}

// Schreibt lay.tilesH PM4 PACKET3_DMA_DATA-Pakete (je 7 Dwords = 28 Bytes)
// in den DCB-Ring, um die aktiven Kachelzeilen (je tilesW * 64 KB) in den
// Swapchain-Framebuffer zu kopieren.
[[gnu::noinline]] bool EnqueueGpuOverlayDma(CaveIpc::SharedState *s,
                                            uint64_t dcbObjPtr,
                                            uint64_t targetFbAddr,
                                            const UiLayout &lay) {
  if (s->gpuDmaEnabled != 1u || s->gpuAllocMethod != 1u) {
    return DropDma(s, 1);
  }
  uint64_t srcBase = s->gpuOverlayGpuVa;
  if (!ValidVa(srcBase, 0x3FFFULL)) {
    return DropDma(s, 5);
  }
  s->gpuLastTargetFb = targetFbAddr;
  if (!ValidVa(targetFbAddr, 0x3FFFULL)) {
    return DropDma(s, 6);
  }
  if (!ValidVa(dcbObjPtr, 7ULL)) {
    return DropDma(s, 7);
  }

  volatile uint64_t *dcbQ = reinterpret_cast<volatile uint64_t *>(dcbObjPtr);
  uint64_t startPtr = dcbQ[0];
  uint64_t cursorPtr = dcbQ[2]; // Verifizierter DCB-Cursor bei +0x10
  s->gpuLastDcbCursor = cursorPtr;

  if (!ValidVa(cursorPtr, 3ULL)) {
    return DropDma(s, 2);
  }
  if (ValidVa(startPtr, 0ULL) &&
      (cursorPtr < startPtr || (cursorPtr - startPtr) > 0x1000000ULL)) {
    return DropDma(s, 2);
  }

  // Suche engsten gueltigen End-Bound > cursorPtr im DCB-Struct (+0x00..+0x78).
  uint64_t endPtr = 0;
  for (uint32_t i = 0; i < 16u; ++i) {
    uint64_t p = dcbQ[i];
    if (p > cursorPtr && (p - cursorPtr) <= 0x400000ULL && (p & 3ULL) == 0) {
      if (endPtr == 0 || p < endPtr) {
        endPtr = p;
      }
    }
  }
  s->gpuLastDcbEndBound = endPtr;

  const uint32_t tilesW = lay.tilesW;
  const uint32_t tilesH = lay.tilesH;
  const uint32_t tileRowBytes = tilesW * kTileBytes;
  const uint32_t fbTileX0 = kBlocksPerRow - tilesW;
  const uint32_t pm4Bytes = tilesH * 7u * 4u;
  constexpr uint64_t kFlipReserve = 0x120ULL;
  const uint64_t needed = static_cast<uint64_t>(pm4Bytes) + kFlipReserve;

  bool hasRoom = (endPtr != 0)
                     ? ((endPtr - cursorPtr) >= needed)
                     : (((cursorPtr & 0x3FFFULL) + needed) <= 0x4000ULL);
  if (!hasRoom) {
    return DropDma(s, 3);
  }

  volatile uint32_t *ring = reinterpret_cast<volatile uint32_t *>(cursorPtr);

  for (uint32_t tr = 0; tr < tilesH; ++tr) {
    uint64_t srcVa = srcBase + static_cast<uint64_t>(tr) * tileRowBytes;
    uint64_t dstTileIdx =
        static_cast<uint64_t>(kTileY0 + tr) * kBlocksPerRow + fbTileX0;
    uint64_t dstVa = targetFbAddr + (dstTileIdx << 16);

    uint32_t baseDw = tr * 7u;
    ring[baseDw + 0] = 0xC0055000u;
    ring[baseDw + 1] = (tr + 1u == tilesH) ? 0x80000000u : 0x00000000u;
    ring[baseDw + 2] = static_cast<uint32_t>(srcVa & 0xFFFFFFFFu);
    ring[baseDw + 3] = static_cast<uint32_t>((srcVa >> 32) & 0xFFFFFFFFu);
    ring[baseDw + 4] = static_cast<uint32_t>(dstVa & 0xFFFFFFFFu);
    ring[baseDw + 5] = static_cast<uint32_t>((dstVa >> 32) & 0xFFFFFFFFu);
    ring[baseDw + 6] = tileRowBytes & 0x001FFFFFu;
  }

  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  dcbQ[2] = cursorPtr + pm4Bytes;
  s->gpuDmaFrames = s->gpuDmaFrames + 1u;
  s->gpuLastDropReason = 0;
  return true;
}

void DrawOverlayGpuIfReady(CaveIpc::SharedState *s, uint64_t dcbObjPtr,
                           int32_t requestedIdx, int32_t lastIdx) {
  if (!s || !s->overlay.menuOpen || s->overlay.busy) {
    return;
  }
  const uint32_t method = s->gpuAllocMethod;
  const bool isGpuDma = (method == 1u && s->gpuDmaEnabled == 1u);
  const bool isSafeCpuFallback = (method == 3u);
  if (!isGpuDma && !isSafeCpuFallback) {
    s->gpuLastDropReason = 1;
    return;
  }

  // Non-blocking TryLock: sofort abbrechen bei Konkurrenz.
  if (__atomic_exchange_n(&s->drawLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
    return;
  }
  uint64_t gpuBuf = s->gpuOverlayGpuVa;
  if (!s->overlay.menuOpen || s->overlay.busy ||
      (isGpuDma && !ValidVa(gpuBuf, 0x3FFFULL))) {
    __atomic_store_n(&s->drawLock, 0u, __ATOMIC_RELEASE);
    return;
  }

  uint32_t n = s->numActiveBuffers;
  if (n == 0 || n > CaveIpc::kMaxBuffers) {
    n = 2u;
  }
  uint32_t cur = (requestedIdx >= 0 && static_cast<uint32_t>(requestedIdx) < n)
                     ? static_cast<uint32_t>(requestedIdx)
                     : 0u;
  uint32_t prev = (lastIdx >= 0 && static_cast<uint32_t>(lastIdx) < n)
                      ? static_cast<uint32_t>(lastIdx)
                      : cur;

  uint64_t targetAddr = 0;
  for (uint32_t ci = 0; ci < n + 2u; ++ci) {
    uint32_t idx = (ci == 0u) ? cur : ((ci == 1u) ? prev : (ci - 2u));
    if (s->activeWritable[idx] != 0 &&
        ValidVa(s->activeBuffers[idx], 0x3FFFULL)) {
      targetAddr = s->activeBuffers[idx];
      break;
    }
  }
  if (targetAddr == 0) {
    s->gpuLastTargetFb = 0;
    DropDma(s, 4);
    __atomic_store_n(&s->drawLock, 0u, __ATOMIC_RELEASE);
    return;
  }

  uint32_t tier = s->gpuRenderTier;
  if (tier > 3u) {
    tier = 0u;
  }
  const UiLayout &lay = kLayouts[tier];

  uint32_t curSeq = s->snapshotSeq;
  if (isSafeCpuFallback || s->gpuRenderedSeq == 0 ||
      s->gpuRenderedSeq != curSeq) {
    if (isSafeCpuFallback) {
      // Bounds-gepruefter CPU-Fallback (keine DCB-Writes, kein GPU-DMA).
      s->gpuLastTargetFb = targetAddr;
      RenderOverlayToBuf(reinterpret_cast<uint8_t *>(targetAddr),
                         kBlocksPerRow - lay.tilesW, kTileY0, kBlocksPerRow, lay,
                         s);
      __atomic_thread_fence(__ATOMIC_SEQ_CST);
      s->gpuDmaFrames = s->gpuDmaFrames + 1u;
      s->gpuLastDropReason = 0;
    } else {
      RenderOverlayToBuf(reinterpret_cast<uint8_t *>(gpuBuf), 0u, 0u,
                         lay.tilesW, lay, s);
      __atomic_thread_fence(__ATOMIC_SEQ_CST);
      s->gpuRenderedSeq = curSeq ? curSeq : 1u;
    }
  }

  if (isGpuDma) {
    EnqueueGpuOverlayDma(s, dcbObjPtr, targetAddr, lay);
  }
  __atomic_store_n(&s->drawLock, 0u, __ATOMIC_RELEASE);
}

void ServiceRpc(CaveIpc::SharedState *s) {
  uint32_t cmd = s->rpc.pending;
  if (cmd == CaveIpc::RPC_NONE) {
    return;
  }

  uint64_t target = s->rpc.targetAddr;
  if (cmd == CaveIpc::RPC_NATIVE && target != 0 && s->scrThreadReady != 0) {
    alignas(16) uint64_t localReturnBuf[8];
    for (int i = 0; i < 8; ++i) {
      localReturnBuf[i] = 0;
    }

    alignas(16) uint64_t localArgsBuf[CaveIpc::kMaxRpcArgs];
    uint32_t argCount = s->rpc.argCount;
    if (argCount > CaveIpc::kMaxRpcArgs) {
      argCount = CaveIpc::kMaxRpcArgs;
    }
    for (uint32_t i = 0; i < CaveIpc::kMaxRpcArgs; ++i) {
      localArgsBuf[i] = (i < argCount) ? s->rpc.args[i] : 0;
    }

    CaveIpc::NativeCallContext ctx;
    auto *ctxWords = reinterpret_cast<uint64_t *>(&ctx);
    for (uint32_t i = 0; i < sizeof(ctx) / sizeof(uint64_t); ++i) {
      ctxWords[i] = 0;
    }
    ctx.m_return_value = &localReturnBuf[0];
    ctx.m_arg_count = argCount;
    ctx.m_args = &localArgsBuf[0];
    ctx.m_data_count = 0;

    auto fn = reinterpret_cast<NativeHandler_t>(target);
    fn(&ctx);

    for (int i = 0; i < 4; ++i) {
      s->rpc.ret[i] = localReturnBuf[i];
    }
  } else if (cmd == CaveIpc::RPC_ENGINE && target != 0) {
    auto fn = reinterpret_cast<EngineFn8_t>(target);
    s->rpc.ret[0] =
        fn(s->rpc.args[0], s->rpc.args[1], s->rpc.args[2], s->rpc.args[3],
           s->rpc.args[4], s->rpc.args[5], s->rpc.args[6], s->rpc.args[7]);
  }

  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  s->rpc.seq = s->rpc.seq + 1;
  s->rpc.pending = CaveIpc::RPC_NONE;
}

} // namespace

extern "C" {

[[gnu::used]]
int32_t PadReadStateHook(int32_t handle, uint32_t *padData) {
  uint64_t origAddr = Header()->origPadReadState;
  if (!origAddr) {
    return -1;
  }
  auto orig = reinterpret_cast<PadReadState_t>(origAddr);
  int32_t ret = orig(handle, padData);

  CaveIpc::SharedState *s = Shared();
  if (s) {
    s->padHookCalls = s->padHookCalls + 1;
    if (ret == 0 && padData) {
      uint32_t buttons = padData[0];
      uint32_t sticks = padData[1];
      int32_t primary = s->primaryPadHandle;

      // Lock onto the active connected controller; ignore secondary/zeroed pad
      // handles.
      if (primary < 0) {
        if (buttons != 0 || sticks != 0) {
          s->primaryPadHandle = handle;
          primary = handle;
        }
      } else if (handle != primary && buttons != 0) {
        // Player switched active controller and pressed a button on the new
        // handle.
        s->primaryPadHandle = handle;
        primary = handle;
      }

      if (handle == primary) {
        s->padButtons = buttons;
        // Mask L3+R3 (0x0006) whenever both are pressed simultaneously so
        // toggling the menu does not trigger in-game R3 camera/focus on the
        // toggle frame. Single L3/R3 stays intact.
        uint32_t mask = s->padBlockMask;
        if ((buttons & 0x0006u) == 0x0006u) {
          mask |= 0x0006u;
        }
        padData[0] = buttons & ~mask;
      }
    }
    s->tickCount = s->tickCount + 1;
    ServiceRpc(s);
  }
  return ret;
}

[[gnu::used]]
int32_t RegisterBuffers2Hook(int32_t handle, int32_t set, int32_t start,
                             const uint64_t *buffers, int32_t num,
                             const void *attr, int32_t category, void *option) {
  uint64_t origAddr = Header()->origRegisterBuffers2;
  if (!origAddr) {
    return -1;
  }
  auto orig = reinterpret_cast<RegisterBuffers2_t>(origAddr);
  int32_t ret = orig(handle, set, start, buffers, num, attr, category, option);

  CaveIpc::SharedState *s = Shared();
  if (s) {
    s->videoHandle = handle;
    if (buffers && num > 0) {
      for (int32_t i = 0; i < num; ++i) {
        int32_t slot = start + i;
        if (slot >= 0 && slot < 16) {
          s->registeredBuffers[slot] = buffers[i * 4];
        }
      }
    }
  }
  return ret;
}

[[gnu::used]]
int32_t SubmitFlipHook(int32_t handle, int32_t index, uint32_t mode,
                       int64_t arg) {
  CaveIpc::SharedState *s = Shared();
  if (s) {
    s->videoHandle = handle;
    s->submitFlipSeen = 1;
    s->submitFlipCalls = s->submitFlipCalls + 1;
    s->currentFlipBuffer = index;
    s->lastFlipBuffer = index;
    if (index > s->maxFlipIndex && index < CaveIpc::kMaxBuffers) {
      s->maxFlipIndex = index;
    }
  }
  uint64_t origAddr = Header()->origSubmitFlip;
  if (!origAddr) {
    return -1;
  }
  auto orig = reinterpret_cast<SubmitFlip_t>(origAddr);
  return orig(handle, index, mode, arg);
}

[[gnu::used]]
uint64_t DcbSetFlipHook(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                        uint64_t e, uint64_t f) {
  CaveIpc::SharedState *s = Shared();
  if (s) {
    s->videoHandle = static_cast<int32_t>(b);
    s->dcbFlipCalls = s->dcbFlipCalls + 1;
    if (a != s->lastDcbPtr) {
      s->lastDcbPtr = a;
      s->dcbPtrChanges = s->dcbPtrChanges + 1;
    }
    s->lastDcbFlipMode = static_cast<uint32_t>(d);
    s->lastDcbFlipArg = e;
    if (!s->submitFlipSeen) {
      int32_t idx = static_cast<int32_t>(c);
      int32_t prev = s->lastFlipBuffer;
      s->currentFlipBuffer = idx;
      s->lastFlipBuffer = idx;
      if (idx > s->maxFlipIndex && idx < CaveIpc::kMaxBuffers) {
        s->maxFlipIndex = idx;
      }
      // GPU-PM4-Befehle VOR origDcbSetFlip einreihen, damit sie auf der GPU
      // unmittelbar vor dem Flip ausgefuehrt werden (nach allen Render-Passes).
      DrawOverlayGpuIfReady(s, a, idx, prev);
    }
  }

  uint64_t origAddr = Header()->origDcbSetFlip;
  if (!origAddr) {
    return 0;
  }
  auto orig = reinterpret_cast<DcbSetFlip_t>(origAddr);
  return orig(a, b, c, d, e, f);
}

} // extern "C"
