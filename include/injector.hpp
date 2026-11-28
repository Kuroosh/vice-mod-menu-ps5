#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include "cave_ipc.hpp"
#include "offsets.hpp"

namespace Injector {

struct Target {
    pid_t    pid;
    uint64_t ebootBase;
    uint64_t sharedAddr;
    uint64_t caveAddr;
    bool     attached;
};

// Terminate any previously running instance of this payload before attaching.
void TerminatePreviousInstances();

// Locate PPSA38500 (eboot.bin), verify version/CheatTable, install cave stub & GOT hooks.
bool AttachAndInstall();

// Return human-readable error string from last AttachAndInstall() failure.
const char* LastError();

// Restore GOT hooks & patches on shutdown.
void Uninstall();

bool IsReady();
const Target& GetTarget();

bool ReadMem(uint64_t addr, void* dst, size_t len);
bool WriteMem(uint64_t addr, const void* src, size_t len);

template <typename T>
inline bool ReadValue(uint64_t addr, T& out) {
    return ReadMem(addr, &out, sizeof(T));
}

template <typename T>
inline bool WriteValue(uint64_t addr, const T& val) {
    return WriteMem(addr, &val, sizeof(T));
}

bool IsPatchApplied(const Offsets::MemoryPatch* patches, size_t count);
bool ApplyPatches(const Offsets::MemoryPatch* patches, size_t count, bool enable);

bool ReadShared(CaveIpc::SharedState& out);
bool SyncVideoBuffers();
void LogVideoDiagnostics(const char* tag);
void LogMsg(const char* fmt, ...);
void Notify(const char* fmt, ...);

// Check if target process is still alive.
bool IsTargetAlive();

} // namespace Injector
