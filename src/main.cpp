#include "injector.hpp"
#include "cheats.hpp"
#include "menu_ui.hpp"
#include "cave_ipc.hpp"
#include "ps5_types.hpp"

#include <ps5/klog.h>
#include <stdio.h>
#include <unistd.h>

int main() {
    printf("[ViceModMenu] starting (PPSA38500 01.002.001)\n");
    fflush(stdout);
    klog_puts("Vice Mod Menu: starting (PPSA38500 01.002.001)");

    Injector::TerminatePreviousInstances();

    bool installed = false;
    for (int attempt = 0; attempt < 30; ++attempt) {
        if (Injector::AttachAndInstall()) {
            installed = true;
            break;
        }
        sleep(1);
    }

    if (!installed) {
        const char* err = Injector::LastError();
        printf("[ViceModMenu] Aborted: %s\n", err);
        fflush(stdout);
        klog_printf("Vice Mod Menu: Aborted: %s\n", err);
        Injector::Notify("%s", err);
        return -1;
    }

    Cheats::Init();
    MenuUI::Init();
    Injector::SyncVideoBuffers();
    Injector::LogVideoDiagnostics("startup");
    Injector::Notify("Vice Mod Menu Free active! L3 + R3 | discord.gg/qREf3Kepmb");

    bool loggedFirstOpen = false;
    int postOpenDiagTicks = -1;
    uint64_t loopIter = 0;
    while (Injector::IsTargetAlive()) {
        CaveIpc::SharedState shared{};
        if (Injector::ReadShared(shared)) {
            MenuUI::Tick(shared.padButtons);
            if (!loggedFirstOpen && MenuUI::IsOpen()) {
                loggedFirstOpen = true;
                postOpenDiagTicks = 5;
                Injector::SyncVideoBuffers();
                Injector::LogVideoDiagnostics("first_open");
            } else if (postOpenDiagTicks > 0) {
                --postOpenDiagTicks;
                if (postOpenDiagTicks == 0) {
                    Injector::LogVideoDiagnostics("post_open");
                }
            }
        }

        Cheats::Tick();

        if ((loopIter % 120) == 0) {
            Injector::SyncVideoBuffers();
        }

        ++loopIter;
        sceKernelUsleep(16666); // ~60 Hz menu & cheat loop
    }

    Cheats::Shutdown();
    Injector::Uninstall();
    printf("[ViceModMenu] Target process exited, stopping payload\n");
    fflush(stdout);
    klog_puts("Vice Mod Menu: Target process exited, stopping payload");
    return 0;
}
