#pragma once
#include <stdint.h>

// Shared ABI between the external Vice_Mod_Menu.elf payload and the in-game eboot.bin cave stub.

namespace CaveIpc {

constexpr uint32_t kHeaderMagic = 0x56494345u; // "VICE"
constexpr uint32_t kHeaderVer   = 1u;

constexpr int kMaxRows    = 8;
constexpr int kMaxTextLen = 48;
constexpr int kMaxValLen  = 16;
constexpr int kMaxRpcArgs = 16;
constexpr int kMaxBuffers = 4;

enum ColorMode : uint32_t {
    COLOR_AUTO     = 0,
    COLOR_HDR10    = 1,
    COLOR_SDR_RGBA = 2,
    COLOR_SDR_BGRA = 3,
};

// RAGE scrNativeCallContext layout (x86-64 PS5 GTA VI).
struct alignas(16) NativeCallContext {
    uint64_t* m_return_value; // +0x00: pointer to 64-byte return buffer (never nullptr)
    uint32_t  m_arg_count;    // +0x08: number of 8-byte arg slots
    uint32_t  _pad0;          // +0x0C
    uint64_t* m_args;         // +0x10: pointer to args array (never nullptr)
    int32_t   m_data_count;   // +0x18: 0
    uint32_t  _pad1;          // +0x1C
    uint64_t  m_orig_data[4]; // +0x20: scratch / Vector3* pointers (zeroed)
    uint64_t  m_buffer[8];    // +0x40: 64-byte scratch buffer (zeroed)
};

static_assert(__builtin_offsetof(NativeCallContext, m_return_value) == 0x00, "m_return_value offset");
static_assert(__builtin_offsetof(NativeCallContext, m_arg_count) == 0x08, "m_arg_count offset");
static_assert(__builtin_offsetof(NativeCallContext, m_args) == 0x10, "m_args offset");
static_assert(__builtin_offsetof(NativeCallContext, m_data_count) == 0x18, "m_data_count offset");
static_assert(__builtin_offsetof(NativeCallContext, m_orig_data) == 0x20, "m_orig_data offset");
static_assert(__builtin_offsetof(NativeCallContext, m_buffer) == 0x40, "m_buffer offset");

enum RpcCmd : uint32_t {
    RPC_NONE   = 0,
    RPC_NATIVE = 1, // calls (void (*)(NativeCallContext*))targetAddr
    RPC_ENGINE = 2, // calls (uint64_t (*)(u64,u64,u64,u64,u64))targetAddr
};

struct RpcBlock {
    volatile uint32_t pending;
    volatile uint32_t seq;
    uint64_t targetAddr;
    uint32_t argCount;
    uint32_t _pad;
    uint64_t args[kMaxRpcArgs];
    uint64_t ret[4];
};

struct OverlayRow {
    char    text[kMaxTextLen];
    char    value[kMaxValLen];
    uint8_t disabled;
    uint8_t _pad[3];
};

struct OverlaySnapshot {
    volatile uint32_t menuOpen;
    volatile uint32_t busy;
    char     title[kMaxTextLen];
    char     subtitle[kMaxTextLen];
    char     footer[32];
    char     counter[12];
    char     promoFooter[kMaxTextLen];
    int32_t  count;
    int32_t  selected;
    int32_t  first;
    OverlayRow rows[kMaxRows];
};

// Lives in writable RW memory inside eboot.bin.
struct alignas(16) SharedState {
    volatile uint32_t padButtons;
    volatile uint32_t padBlockMask;
    volatile int32_t  primaryPadHandle;
    volatile uint32_t _padAlign;
    volatile uint64_t tickCount;
    volatile int32_t  videoHandle;
    volatile uint32_t submitFlipSeen;
    uint64_t          lastFlipCount;
    uint64_t          pixelFormat;
    volatile uint32_t colorMode;
    volatile uint32_t detectedHdr;

    uint64_t registeredBuffers[16];
    uint64_t activeBuffers[kMaxBuffers];
    uint8_t  activeWritable[kMaxBuffers];
    volatile uint32_t numActiveBuffers;
    volatile int32_t  lastFlipBuffer;
    volatile uint32_t scrThreadReady; // 1 only if a real RAGE scrThread hook is active
    volatile uint32_t drawLock;       // atomic in-flight guard preventing thread draw races
    volatile int32_t  maxFlipIndex;   // highest swapchain buffer index observed in flip hooks
    volatile int32_t  currentFlipBuffer;
    volatile uint64_t padHookCalls;
    volatile uint64_t submitFlipCalls;
    volatile uint64_t dcbFlipCalls;
    volatile uint64_t lastDcbPtr;
    volatile uint64_t lastDcbFlipArg;
    volatile uint32_t lastDcbFlipMode;
    volatile uint32_t dcbPtrChanges;

    // Direct-engine vehicle streaming scratch area (in eboot.bin RW memory).
    uint16_t spawnReq;
    uint16_t _spawnPad;
    uint32_t spawnModel;
    uint8_t  spawnAux[16];

    // GPU-/DCB-Render-State (PM4 PACKET3_DMA_DATA Overlay-Pfad).
    volatile uint64_t gpuPhysAddr;        // Out-Param fuer sceKernelAllocateDirectMemory
    volatile uint64_t gpuOverlayGpuVa;    // GPU+CPU-gemappter 2.5 MB Pixel-Puffer
    volatile uint64_t gpuLastDcbCursor;   // Letzter gesehener DCB-Cursor (+0x10)
    volatile uint64_t gpuLastDcbEndBound; // Ermittelter End-Bound im DCB-Struct (oder 0)
    volatile uint64_t gpuLastTargetFb;    // Zuletzt genutzte/gepruefte FB-Zieladresse
    volatile uint32_t gpuDmaEnabled;      // 1 = DirectMemory-GPU-Puffer bereit, PM4-DMA aktiv
    volatile uint32_t gpuAllocMethod;     // 1 = DirectMemory, 2 = FlexMem, 3 = Safe-CPU-Fallback
    volatile int32_t  gpuAllocError;      // Fehlercode falls Allokation scheiterte
    volatile uint32_t snapshotSeq;        // Wird bei jedem UI-Update inkrementiert
    volatile uint32_t gpuRenderedSeq;     // Zuletzt in gpuOverlayGpuVa gerenderte Seq
    volatile uint32_t gpuDmaFrames;       // Erfolgreich in DCB geschriebene GPU-Frames
    volatile uint32_t gpuDmaDropped;      // Uebersprungene Frames (Lock / Bounds)
    volatile uint32_t gpuLastDropReason;  // 1=kein DM-Puffer, 2=ungueltiger DCB/Cursor, 3=kein Headroom, 4=kein FB-Target, 5=ungueltige Src-VA, 6=ungueltige Dst-VA, 7=ungueltiger DCB-Ptr
    volatile uint32_t gpuTilesW;          // Aktive Overlay-Kachelbreite (8, 5, 4)
    volatile uint32_t gpuTilesH;          // Aktive Overlay-Kachelhoehe (5, 3, 2, 1)
    volatile uint32_t gpuMaxRows;         // Sichtbare Zeilen fuer aktives Layout (8, 6, 5)
    volatile uint32_t gpuRenderTier;      // 0=1024x640, 1=640x384, 2=512x256, 3=512x128

    RpcBlock        rpc;
    OverlaySnapshot overlay;
};

// Lives at offset 0x00 of the RX cave stub inside eboot.bin (written by injector).
struct CaveHeader {
    uint32_t          magic;                // +0x00
    uint32_t          version;              // +0x04
    volatile uint32_t ready;                // +0x08
    uint32_t          _hdrPad;              // +0x0C
    uint64_t          offPadHook;           // +0x10
    uint64_t          offRegBufHook;        // +0x18
    uint64_t          offSubmitFlipHook;    // +0x20
    uint64_t          offDcbFlipHook;       // +0x28

    uint64_t ebootBase;                     // +0x30
    uint64_t sharedAddr;                    // +0x38
    uint64_t origPadReadState;              // +0x40
    uint64_t origRegisterBuffers2;          // +0x48
    uint64_t origSubmitFlip;                // +0x50
    uint64_t origDcbSetFlip;                // +0x58
};

static_assert(__builtin_offsetof(CaveHeader, magic)                == 0x00, "magic offset");
static_assert(__builtin_offsetof(CaveHeader, version)              == 0x04, "version offset");
static_assert(__builtin_offsetof(CaveHeader, ready)                == 0x08, "ready offset");
static_assert(__builtin_offsetof(CaveHeader, offPadHook)           == 0x10, "offPadHook offset");
static_assert(__builtin_offsetof(CaveHeader, offRegBufHook)        == 0x18, "offRegBufHook offset");
static_assert(__builtin_offsetof(CaveHeader, offSubmitFlipHook)    == 0x20, "offSubmitFlipHook offset");
static_assert(__builtin_offsetof(CaveHeader, offDcbFlipHook)       == 0x28, "offDcbFlipHook offset");
static_assert(__builtin_offsetof(CaveHeader, ebootBase)            == 0x30, "ebootBase offset");
static_assert(__builtin_offsetof(CaveHeader, sharedAddr)           == 0x38, "sharedAddr offset");
static_assert(__builtin_offsetof(CaveHeader, origPadReadState)     == 0x40, "origPadReadState offset");
static_assert(__builtin_offsetof(CaveHeader, origRegisterBuffers2) == 0x48, "origRegisterBuffers2 offset");
static_assert(__builtin_offsetof(CaveHeader, origSubmitFlip)       == 0x50, "origSubmitFlip offset");
static_assert(__builtin_offsetof(CaveHeader, origDcbSetFlip)       == 0x58, "origDcbSetFlip offset");
static_assert(sizeof(CaveHeader)                                   == 0x60, "CaveHeader size");

} // namespace CaveIpc
