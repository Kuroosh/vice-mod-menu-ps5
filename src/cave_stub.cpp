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
// GPU-/DCB-Overlay-Pfad: PM4 PACKET3_DMA_DATA (Opcode 0x50)
// ---------------------------------------------------------------------------
// 3840x2160 Framebuffer: 30 x 128x128 (64 KB) Makro-Kacheln pro Zeile.
// Overlay liegt exakt auf Kachelgrenzen: X=2560 (20*128), Y=256 (2*128),
// Breite=1024 (8 Kacheln), Hoehe=640 (5 Kachelzeilen) => 5 x 512 KB = 2.5 MB.
constexpr uint32_t kBlocksPerRow = 30;
constexpr uint32_t kTileX0 = 20; // 2560 / 128
constexpr uint32_t kTileY0 = 2;  // 256 / 128
constexpr uint32_t kTilesW = 8;  // 1024 / 128
constexpr uint32_t kTilesH = 5;  // 640 / 128
constexpr uint32_t kTileBytes = 65536u;
constexpr uint32_t kTileRowBytes = kTilesW * kTileBytes; // 524,288 Bytes (512 KB)

constexpr int      kScale      = 3;
constexpr uint32_t kGlyph      = 8 * kScale; // 24 px
constexpr int      kTitleScale = 5;
constexpr int      kSubScale   = 3;
constexpr uint32_t kRows       = CaveIpc::kMaxRows; // 8
constexpr uint32_t kHeaderH    = 124;
constexpr uint32_t kLineH      = 4;
constexpr uint32_t kRowsTop    = kHeaderH + kLineH; // 128
constexpr uint32_t kRowH       = 52;                // 8 * 52 = 416
constexpr uint32_t kFooterH    = 96;                // 128 + 416 + 96 = 640
constexpr uint32_t kW          = kTilesW * 128u;    // 1024
constexpr uint32_t kH          = kTilesH * 128u;    // 640
constexpr uint32_t kPadX       = 24;
constexpr uint32_t kBorder     = 2;
constexpr uint32_t kLeftBar    = 4;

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

// Intra-Tile-Offset innerhalb einer 128x128 Kachel + Ziel-Kachelindex im
// privaten GPU-Overlay-Puffer (8 Kacheln breit, 5 Kacheln hoch).
inline uint64_t OverlayBufTiledOffset(uint32_t x, uint32_t y) {
  uint32_t o = ((x & 3u) << 2) | ((y & 7u) << 4) | (((x >> 2) & 1u) << 7) |
               ((((x >> 3) ^ (y >> 3)) & 1u) << 8) |
               ((((x >> 4) ^ (y >> 4)) & 1u) << 9) |
               ((((x >> 6) ^ (y >> 5)) & 1u) << 10) |
               ((((x >> 5) ^ (y >> 6)) & 1u) << 11) |
               (((y >> 3) & 1u) << 12) | (((x >> 4) & 1u) << 13) |
               (((y >> 6) & 1u) << 14) | (((x >> 6) & 1u) << 15);
  uint64_t tile = static_cast<uint64_t>(y >> 7) * kTilesW + (x >> 7);
  return (tile << 16) | o;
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
  uint32_t selAccent;
  uint32_t text;
  uint32_t textDim;
  uint32_t valOn;
  uint32_t valOff;
  uint32_t footerText;
  uint32_t promoCyan;
};

inline uint32_t SamplePixel(const CaveIpc::OverlaySnapshot &s,
                            const Palette &pal, const uint32_t *headerGrad,
                            const uint32_t *textLen, const uint32_t *valLen,
                            const uint32_t *valX, uint32_t titleLen,
                            uint32_t subLen, uint32_t footerLen,
                            uint32_t promoLen, uint32_t x, uint32_t y) {
  if (x < kBorder || x >= kW - kBorder || y < kBorder || y >= kH - kBorder) {
    return pal.cyan;
  }
  if (y < kHeaderH) {
    if (TextAtBold(s.title, titleLen, kPadX, 16u, kTitleScale, x, y)) {
      return pal.text;
    }
    if (TextAtScaled(s.subtitle, subLen, kPadX, 72u, kSubScale, x, y)) {
      return pal.cyan;
    }
    return headerGrad[y];
  }
  if (y < kRowsTop) {
    return pal.cyan;
  }
  if (y >= kH - kFooterH) {
    uint32_t fTop = kH - kFooterH;
    if (y - fTop < 2u) {
      return pal.cyan;
    }
    if (TextAtScaled(s.footer, footerLen, kPadX, fTop + 14u, kSubScale, x, y)) {
      return pal.footerText;
    }
    if (TextAtScaled(s.promoFooter, promoLen, kPadX, fTop + 50u, kSubScale, x,
                     y)) {
      return pal.promoCyan;
    }
    return pal.panelBg;
  }

  uint32_t r = (y - kRowsTop) / kRowH;
  if (static_cast<int32_t>(r) >= s.count) {
    return pal.panelBg;
  }

  const CaveIpc::OverlayRow &it = s.rows[r];
  bool sel = (s.first + static_cast<int32_t>(r)) == s.selected;
  if (sel && x < kBorder + kLeftBar) {
    return pal.selAccent;
  }
  uint32_t bg = sel ? pal.selBg : ((r & 1u) ? pal.rowAlt : pal.panelBg);

  uint32_t fg = it.disabled ? pal.textDim : pal.text;
  if (it.disabled && textLen[r] >= 8u && it.text[0] == 'h' &&
      it.text[1] == 't' && it.text[4] == 's') {
    fg = pal.promoCyan;
  }
  uint32_t ty = kRowsTop + r * kRowH + (kRowH - kGlyph) / 2u;

  if (y >= ty && y < ty + kGlyph) {
    if (x >= kPadX &&
        TextAtScaled(it.text, textLen[r], kPadX, ty, kScale, x, y)) {
      return fg;
    }
    if (valLen[r] > 0u && x >= valX[r] &&
        TextAtScaled(it.value, valLen[r], valX[r], ty, kScale, x, y)) {
      if (valLen[r] == 4u && it.value[0] == '[' && it.value[1] == 'O' &&
          it.value[2] == 'N') {
        return pal.valOn;
      }
      if (valLen[r] == 5u && it.value[0] == '[' && it.value[1] == 'O' &&
          it.value[2] == 'F') {
        return pal.valOff;
      }
      return fg;
    }
  }
  return bg;
}

[[gnu::noinline]] void RenderOverlayToGpuBuf(
    uint8_t *gpuBuf, const CaveIpc::OverlaySnapshot &snap, const Palette &pal,
    const uint32_t *headerGrad, const uint32_t *textLen, const uint32_t *valLen,
    const uint32_t *valX, uint32_t titleLen, uint32_t subLen,
    uint32_t footerLen, uint32_t promoLen) {
  for (uint32_t y = 0; y < kH; ++y) {
    for (uint32_t x = 0; x < kW; ++x) {
      uint32_t px = SamplePixel(snap, pal, headerGrad, textLen, valLen, valX,
                                titleLen, subLen, footerLen, promoLen, x, y);
      *reinterpret_cast<volatile uint32_t *>(
          gpuBuf + OverlayBufTiledOffset(x, y)) = px;
    }
  }
}

// Schreibt kTilesH (5) PM4 PACKET3_DMA_DATA-Pakete (je 7 Dwords = 28 Bytes,
// gesamt 140 Bytes) in den DCB-Ring, um die 5 Kachelzeilen (je 512 KB) aus
// dem GPU-Overlay-Puffer in den aktuellen Swapchain-Framebuffer zu kopieren.
[[gnu::noinline]] bool EnqueueGpuOverlayDma(CaveIpc::SharedState *s,
                                            uint64_t dcbObjPtr,
                                            uint64_t targetFbAddr) {
  if (!dcbObjPtr || dcbObjPtr < 0x100000000ULL ||
      dcbObjPtr >= 0x10000000000ULL || (dcbObjPtr & 7ULL) != 0) {
    s->gpuLastDropReason = 2;
    s->gpuDmaDropped = s->gpuDmaDropped + 1u;
    return false;
  }

  volatile uint64_t *dcbQ = reinterpret_cast<volatile uint64_t *>(dcbObjPtr);
  uint64_t startPtr = dcbQ[0];
  uint64_t cursorPtr = dcbQ[2]; // Verifizierter DCB-Cursor bei +0x10
  s->gpuLastDcbCursor = cursorPtr;

  if ((cursorPtr & 3ULL) != 0 || cursorPtr < 0x100000000ULL ||
      cursorPtr >= 0x10000000000ULL) {
    s->gpuLastDropReason = 2;
    s->gpuDmaDropped = s->gpuDmaDropped + 1u;
    return false;
  }
  if (startPtr >= 0x100000000ULL && startPtr < 0x10000000000ULL &&
      cursorPtr < startPtr) {
    s->gpuLastDropReason = 2;
    s->gpuDmaDropped = s->gpuDmaDropped + 1u;
    return false;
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

  // 5 Pakete * 7 Dwords * 4 Bytes = 140 Bytes (0x8C), plus 0x120 Bytes Reserve
  // fuer sceAgcDcbSetFlip (welches 0x100 Bytes schreibt).
  constexpr uint32_t kPm4Bytes = kTilesH * 7u * 4u; // 140 Bytes
  constexpr uint64_t kFlipReserve = 0x120ULL;
  constexpr uint64_t kNeeded = kPm4Bytes + kFlipReserve;

  if (endPtr != 0) {
    if ((endPtr - cursorPtr) < kNeeded) {
      s->gpuLastDropReason = 3;
      s->gpuDmaDropped = s->gpuDmaDropped + 1u;
      return false;
    }
  } else {
    // Kein expliziter End-Bound gefunden: strikt innerhalb der aktuellen 16-KB-Seite bleiben.
    if (((cursorPtr & 0x3FFFULL) + kNeeded) > 0x4000ULL) {
      s->gpuLastDropReason = 3;
      s->gpuDmaDropped = s->gpuDmaDropped + 1u;
      return false;
    }
  }

  uint64_t srcBase = s->gpuOverlayGpuVa;
  volatile uint32_t *ring = reinterpret_cast<volatile uint32_t *>(cursorPtr);

  for (uint32_t tr = 0; tr < kTilesH; ++tr) {
    uint64_t srcVa = srcBase + static_cast<uint64_t>(tr) * kTileRowBytes;
    uint64_t dstTileIdx =
        static_cast<uint64_t>(kTileY0 + tr) * kBlocksPerRow + kTileX0;
    uint64_t dstVa = targetFbAddr + (dstTileIdx << 16);

    uint32_t baseDw = tr * 7u;
    // PACKET3(DMA_DATA = 0x50, 5) -> 1 Header + 6 Body-Dwords = 7 Dwords
    ring[baseDw + 0] = 0xC0055000u;
    // DW1: engine=ME(0), dst_sel=0 (DAS/Memory), src_sel=0 (DAS/Memory)
    ring[baseDw + 1] = 0x00000000u;
    ring[baseDw + 2] = static_cast<uint32_t>(srcVa & 0xFFFFFFFFu);
    ring[baseDw + 3] = static_cast<uint32_t>((srcVa >> 32) & 0xFFFFFFFFu);
    ring[baseDw + 4] = static_cast<uint32_t>(dstVa & 0xFFFFFFFFu);
    ring[baseDw + 5] = static_cast<uint32_t>((dstVa >> 32) & 0xFFFFFFFFu);
    // DW6: byte_count (Bits 25:0), CP_SYNC (Bit 31) beim letzten Paket
    uint32_t cmd = kTileRowBytes & 0x03FFFFFFu;
    if (tr + 1u == kTilesH) {
      cmd |= 0x80000000u;
    }
    ring[baseDw + 6] = cmd;
  }

  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  dcbQ[2] = cursorPtr + kPm4Bytes;
  s->gpuDmaFrames = s->gpuDmaFrames + 1u;
  s->gpuLastDropReason = 0;
  return true;
}

void DrawOverlayGpuIfReady(CaveIpc::SharedState *s, uint64_t dcbObjPtr,
                           int32_t requestedIdx, int32_t lastIdx) {
  if (!s || !s->overlay.menuOpen || s->overlay.busy) {
    return;
  }
  if (!s->gpuDmaEnabled || !s->gpuOverlayGpuVa) {
    s->gpuLastDropReason = 1;
    return;
  }

  // Non-blocking TryLock: sofort abbrechen bei Konkurrenz.
  if (__atomic_exchange_n(&s->drawLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
    return;
  }
  if (!s->overlay.menuOpen || s->overlay.busy) {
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

  uint64_t targetAddr = 0;
  if (s->activeWritable[cur] != 0 && s->activeBuffers[cur] != 0) {
    targetAddr = s->activeBuffers[cur];
  } else if (lastIdx >= 0 && static_cast<uint32_t>(lastIdx) < n) {
    uint32_t prev = static_cast<uint32_t>(lastIdx);
    if (s->activeWritable[prev] != 0 && s->activeBuffers[prev] != 0) {
      targetAddr = s->activeBuffers[prev];
    }
  }
  if (targetAddr == 0) {
    for (uint32_t i = 0; i < n; ++i) {
      if (s->activeWritable[i] != 0 && s->activeBuffers[i] != 0) {
        targetAddr = s->activeBuffers[i];
        break;
      }
    }
  }
  if (targetAddr == 0) {
    s->gpuLastDropReason = 4;
    s->gpuDmaDropped = s->gpuDmaDropped + 1u;
    __atomic_store_n(&s->drawLock, 0u, __ATOMIC_RELEASE);
    return;
  }

  // Pixel nur neu in gpuOverlayGpuVa rendern, wenn sich der Snapshot geaendert hat.
  uint32_t curSeq = s->snapshotSeq;
  if (s->gpuRenderedSeq == 0 || s->gpuRenderedSeq != curSeq) {
    const CaveIpc::OverlaySnapshot &snap = s->overlay;
    int32_t count = snap.count;
    if (count < 1) count = 1;
    if (count > static_cast<int32_t>(kRows)) count = static_cast<int32_t>(kRows);

    uint32_t effMode = s->colorMode;
    if (effMode == CaveIpc::COLOR_AUTO) {
      effMode = s->detectedHdr ? CaveIpc::COLOR_HDR10 : CaveIpc::COLOR_SDR_RGBA;
    }

    const Palette pal = {
        PackColor(14, 10, 28, effMode),
        PackColor(20, 14, 38, effMode),
        PackColor(0, 235, 255, effMode),
        PackColor(210, 25, 130, effMode),
        PackColor(0, 240, 255, effMode),
        PackColor(246, 244, 255, effMode),
        PackColor(185, 175, 215, effMode),
        PackColor(0, 245, 255, effMode),
        PackColor(150, 140, 175, effMode),
        PackColor(210, 204, 235, effMode),
        PackColor(0, 240, 255, effMode),
    };

    uint32_t headerGrad[kHeaderH];
    for (uint32_t hy = 0; hy < kHeaderH; ++hy) {
      uint32_t r = 220u - ((220u - 45u) * hy) / (kHeaderH - 1u);
      uint32_t g = 30u - ((30u - 18u) * hy) / (kHeaderH - 1u);
      uint32_t b = 140u - ((140u - 85u) * hy) / (kHeaderH - 1u);
      headerGrad[hy] = PackColor(static_cast<uint8_t>(r), static_cast<uint8_t>(g),
                                 static_cast<uint8_t>(b), effMode);
    }

    uint32_t textLen[kRows];
    uint32_t valLen[kRows];
    uint32_t valX[kRows];
    for (int32_t i = 0; i < count; ++i) {
      textLen[i] = StrLen(snap.rows[i].text, CaveIpc::kMaxTextLen);
      valLen[i] = StrLen(snap.rows[i].value, CaveIpc::kMaxValLen);
      valX[i] = kW - kPadX - valLen[i] * kGlyph;
    }
    uint32_t titleLen = StrLen(snap.title, CaveIpc::kMaxTextLen);
    uint32_t subLen = StrLen(snap.subtitle, CaveIpc::kMaxTextLen);
    uint32_t footerLen = StrLen(snap.footer, 32);
    uint32_t promoLen = StrLen(snap.promoFooter, CaveIpc::kMaxTextLen);

    RenderOverlayToGpuBuf(reinterpret_cast<uint8_t *>(s->gpuOverlayGpuVa),
                          snap, pal, headerGrad, textLen, valLen, valX,
                          titleLen, subLen, footerLen, promoLen);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    s->gpuRenderedSeq = curSeq ? curSeq : 1u;
  }

  EnqueueGpuOverlayDma(s, dcbObjPtr, targetAddr);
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
