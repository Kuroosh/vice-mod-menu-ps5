#pragma once
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

// Minimal PS5 userland definitions compatible with ps5-payload-sdk (without proprietary headers).

namespace Ps5Types {

enum PadButtons : uint32_t {
    PAD_L3       = 0x00000002u,
    PAD_R3       = 0x00000004u,
    PAD_OPTIONS  = 0x00000008u,
    PAD_UP       = 0x00000010u,
    PAD_RIGHT    = 0x00000020u,
    PAD_DOWN     = 0x00000040u,
    PAD_LEFT     = 0x00000080u,
    PAD_L2       = 0x00000100u,
    PAD_R2       = 0x00000200u,
    PAD_L1       = 0x00000400u,
    PAD_R1       = 0x00000800u,
    PAD_TRIANGLE = 0x00001000u,
    PAD_CIRCLE   = 0x00002000u,
    PAD_CROSS    = 0x00004000u,
    PAD_SQUARE   = 0x00008000u,
    PAD_TOUCHPAD = 0x00100000u,
};

struct AppInfo {
    uint32_t app_id;
    uint64_t unknown1;
    uint32_t app_type;
    char     title_id[10];
    char     unknown2[0x3C];
};

struct NotifyRequest {
    char useless1[45];
    char message[3075];
};

} // namespace Ps5Types

extern "C" {
int sceKernelGetAppInfo(pid_t pid, Ps5Types::AppInfo* info);
int sceKernelSendNotificationRequest(int device, Ps5Types::NotifyRequest* req, size_t size, int blocking);
int sceKernelUsleep(unsigned int microseconds);
}
