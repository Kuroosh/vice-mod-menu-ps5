#include "injector.hpp"
#include "cave_blob.hpp"
#include "invoker.hpp"
#include "ps5_types.hpp"

#include <errno.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/mdbg.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

namespace Injector {

namespace {

constexpr uint64_t kPageSize = 0x4000ULL;
constexpr uint64_t kSharedAllocSize = 0x2000ULL;
static_assert(sizeof(CaveIpc::SharedState) <= kSharedAllocSize,
              "SharedState exceeds 8 KB");
static_assert(kCaveStubSize <= Offsets::CaveMaxBytes,
              "Cave stub exceeds reserved cave region");

Target g_target{};
bool g_ready = false;
char g_lastError[128] = "Fehler: Unbekannt";

uint64_t g_origGotPad = 0;
uint64_t g_origGotRegBuf = 0;
uint64_t g_origGotSubmitFlip = 0;
uint64_t g_origGotDcbFlip = 0;
bool g_hooksInstalled = false;

void Log(const char *fmt, ...) {
  char msg[512];
  va_list args;
  va_start(args, fmt);
  vsnprintf(msg, sizeof(msg), fmt, args);
  va_end(args);

  printf("[ViceModMenu] %s\n", msg);
  fflush(stdout);
  klog_printf("ViceModMenu: %s\n", msg);
}

void SetLastError(const char *err) {
  snprintf(g_lastError, sizeof(g_lastError), "%s", err);
}

class PtraceGuard {
public:
  explicit PtraceGuard(pid_t pid) : pid_(pid), attached_(false) {
    if (pid_ <= 0) {
      return;
    }
    errno = 0;
    if (ptrace(PT_ATTACH, pid_, nullptr, 0) != 0) {
      Log("ptrace(PT_ATTACH, pid=%d) fehlgeschlagen (errno=%d), nutze "
          "mdbg/kernel_proc Fallback",
          pid_, errno);
      return;
    }
    for (int i = 0; i < 40; ++i) {
      int st = 0;
      pid_t r = waitpid(pid_, &st, WNOHANG);
      if (r == pid_) {
        attached_ = true;
        Log("ptrace(PT_ATTACH, pid=%d) ok (status=0x%x)", pid_, st);
        return;
      }
      if (r < 0 && errno != EINTR) {
        break;
      }
      usleep(5000);
    }
    Log("ptrace waitpid Timeout fuer pid=%d, detache und nutze "
        "mdbg/kernel_proc Fallback",
        pid_);
    ptrace(PT_DETACH, pid_, nullptr, 0);
  }

  ~PtraceGuard() {
    if (attached_) {
      ptrace(PT_DETACH, pid_, nullptr, 0);
    }
  }

  bool attached() const { return attached_; }

  PtraceGuard(const PtraceGuard &) = delete;
  PtraceGuard &operator=(const PtraceGuard &) = delete;

private:
  pid_t pid_;
  bool attached_;
};

bool IsAllZero(const uint8_t *buf, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    if (buf[i] != 0) {
      return false;
    }
  }
  return true;
}

bool RawReadMem(pid_t pid, uint64_t addr, void *dst, size_t len) {
  if (pid <= 0 || !addr || !dst || len == 0) {
    return false;
  }
  if (mdbg_copyout(pid, static_cast<intptr_t>(addr), dst, len) == 0) {
    return true;
  }
  return kernel_proc_copyout(pid, static_cast<intptr_t>(addr), dst, len) == 0;
}

bool RawWriteMem(pid_t pid, uint64_t addr, const void *src, size_t len) {
  if (pid <= 0 || !addr || !src || len == 0) {
    return false;
  }
  if (mdbg_copyin(pid, src, static_cast<intptr_t>(addr), len) == 0) {
    return true;
  }
  return kernel_proc_copyin(pid, src, static_cast<intptr_t>(addr), len) == 0;
}

struct VmMapResult {
  uint64_t ebootBase;
  uint64_t ebootEnd;
  uint64_t rwCaveAddr;
};

bool InspectVmMap(pid_t pid, bool dumpEntries, VmMapResult &out) {
  out = {};
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid};
  size_t vmSz = 0;
  if (sysctl(mib, 4, nullptr, &vmSz, nullptr, 0) != 0 || vmSz == 0) {
    Log("KERN_PROC_VMMAP size failed for pid=%d (errno=%d)", pid, errno);
    return false;
  }

  uint8_t *vmBuf = static_cast<uint8_t *>(malloc(vmSz));
  if (!vmBuf) {
    return false;
  }

  uint64_t namedStart = 0, namedEnd = 0;
  uint64_t lowStart = 0, lowEnd = 0;

  if (sysctl(mib, 4, vmBuf, &vmSz, nullptr, 0) == 0) {
    for (size_t off = 0; off < vmSz;) {
      auto *vm = reinterpret_cast<struct kinfo_vmentry *>(vmBuf + off);
      if (vm->kve_structsize <= 0) {
        break;
      }
      off += static_cast<size_t>(vm->kve_structsize);

      const bool isEbootPath = (strstr(vm->kve_path, "eboot") != nullptr);
      const bool isLowExec = ((vm->kve_protection & KVME_PROT_EXEC) != 0) &&
                             (vm->kve_start < 0x100000000ULL);

      if (dumpEntries && (isEbootPath || isLowExec)) {
        Log("  vmmap pid=%d: 0x%llx-0x%llx prot=0x%x path='%s'", pid,
            static_cast<unsigned long long>(vm->kve_start),
            static_cast<unsigned long long>(vm->kve_end), vm->kve_protection,
            vm->kve_path);
      }

      if (isEbootPath) {
        if (namedStart == 0 || vm->kve_start < namedStart)
          namedStart = vm->kve_start;
        if (vm->kve_end > namedEnd)
          namedEnd = vm->kve_end;
      }
      if (isLowExec) {
        if (lowStart == 0 || vm->kve_start < lowStart)
          lowStart = vm->kve_start;
        if (vm->kve_end > lowEnd)
          lowEnd = vm->kve_end;
      }
    }
  }

  free(vmBuf);

  if (namedStart != 0) {
    out.ebootBase = namedStart;
    out.ebootEnd = namedEnd;
  } else if (lowStart != 0) {
    out.ebootBase = lowStart;
    out.ebootEnd = lowEnd;
  }
  return out.ebootBase != 0;
}

bool VerifyGameVersion(pid_t pid, uint64_t base) {
  uint64_t table[16] = {};
  if (!RawReadMem(pid, base + Offsets::CheatTable, table, sizeof(table))) {
    Log("CheatTable-Read fehlgeschlagen bei pid=%d addr=0x%llx", pid,
        static_cast<unsigned long long>(base + Offsets::CheatTable));
    return false;
  }
  const bool match = (table[2] == base + Offsets::CheatHealRepair) &&
                     (table[3] == base + Offsets::CheatWantedUp) &&
                     (table[4] == base + Offsets::CheatWantedDown) &&
                     (table[6] == base + Offsets::CheatWeather);

  Log("CheatTable-Check pid=%d base=0x%llx -> %s (t[2]=0x%llx exp=0x%llx, "
      "t[3]=0x%llx exp=0x%llx)",
      pid, static_cast<unsigned long long>(base), match ? "OK" : "MISMATCH",
      static_cast<unsigned long long>(table[2]),
      static_cast<unsigned long long>(base + Offsets::CheatHealRepair),
      static_cast<unsigned long long>(table[3]),
      static_cast<unsigned long long>(base + Offsets::CheatWantedUp));
  return match;
}

uint64_t FindZeroRwBlock(pid_t pid, uint64_t base, size_t size) {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid};
  size_t vmSz = 0;
  if (sysctl(mib, 4, nullptr, &vmSz, nullptr, 0) != 0 || vmSz == 0) {
    return 0;
  }
  uint8_t *vmBuf = static_cast<uint8_t *>(malloc(vmSz));
  uint8_t *pageBuf = static_cast<uint8_t *>(malloc(size));
  if (!vmBuf || !pageBuf) {
    free(vmBuf);
    free(pageBuf);
    return 0;
  }

  uint64_t foundAddr = 0;
  const uint64_t imgEnd = base + Offsets::ImageSize;

  if (sysctl(mib, 4, vmBuf, &vmSz, nullptr, 0) == 0) {
    for (size_t off = 0; off < vmSz && !foundAddr;) {
      auto *vm = reinterpret_cast<struct kinfo_vmentry *>(vmBuf + off);
      if (vm->kve_structsize <= 0) {
        break;
      }
      off += static_cast<size_t>(vm->kve_structsize);

      if (vm->kve_start < base || vm->kve_end > imgEnd) {
        continue;
      }
      if ((vm->kve_protection & (KVME_PROT_READ | KVME_PROT_WRITE)) !=
          (KVME_PROT_READ | KVME_PROT_WRITE)) {
        continue;
      }
      if (vm->kve_protection & KVME_PROT_EXEC) {
        continue;
      }
      if (vm->kve_end <= vm->kve_start ||
          (vm->kve_end - vm->kve_start) < size) {
        continue;
      }

      uint64_t probe = (vm->kve_end - size) & ~0xFFULL;
      for (int attempts = 0; attempts < 16 && probe >= vm->kve_start;
           ++attempts) {
        if (RawReadMem(pid, probe, pageBuf, size) && IsAllZero(pageBuf, size)) {
          foundAddr = probe;
          break;
        }
        if (probe < size) {
          break;
        }
        probe -= size;
      }
    }
  }

  free(pageBuf);
  free(vmBuf);
  return foundAddr;
}

bool FindGameProcess(bool verboseList, pid_t &outPid, uint64_t &outBase) {
  outPid = -1;
  outBase = 0;

  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t bufSize = 0;
  if (sysctl(mib, 4, nullptr, &bufSize, nullptr, 0) != 0 || bufSize == 0) {
    Log("KERN_PROC_PROC size failed (errno=%d)", errno);
    return false;
  }

  uint8_t *buf = static_cast<uint8_t *>(malloc(bufSize));
  if (!buf) {
    return false;
  }

  if (sysctl(mib, 4, buf, &bufSize, nullptr, 0) != 0) {
    Log("KERN_PROC_PROC query failed (errno=%d)", errno);
    free(buf);
    return false;
  }

  if (verboseList) {
    Log("--- Aktive Prozesse (KERN_PROC_PROC) ---");
  }

  bool sawTitleMatch = false;

  for (size_t off = 0; off < bufSize;) {
    auto *ki = reinterpret_cast<struct kinfo_proc *>(buf + off);
    if (ki->ki_structsize <= 0) {
      break;
    }
    off += static_cast<size_t>(ki->ki_structsize);

    Ps5Types::AppInfo appInfo{};
    int appRc = sceKernelGetAppInfo(ki->ki_pid, &appInfo);
    if (appRc != 0) {
      memset(&appInfo, 0, sizeof(appInfo));
    }

    if (verboseList) {
      Log("  PID=%5d comm='%-16s' title='%-9s' app_id=0x%04x (appInfoRc=%d)",
          ki->ki_pid, ki->ki_comm, appInfo.title_id, appInfo.app_id, appRc);
    }

    const bool titleMatch = (strncmp(appInfo.title_id, "PPSA38500", 9) == 0);
    const bool commMatch = (strstr(ki->ki_comm, "eboot") != nullptr);
    if (titleMatch) {
      sawTitleMatch = true;
    }

    // Skip obvious system daemons unless they matched title or eboot.
    if (!titleMatch && !commMatch && ki->ki_pid < 10) {
      continue;
    }

    if (!titleMatch && !commMatch) {
      // Also check user/game PIDs (app_id != 0) under shadowmountplus where
      // title_id/comm might differ.
      if (appInfo.app_id == 0) {
        continue;
      }
    }

    // Resolve candidate base addresses: kernel_dynlib + KERN_PROC_VMMAP.
    uint64_t candidates[3] = {0, 0, 0};
    int candCount = 0;

    uint32_t handle = 0;
    if (kernel_dynlib_handle(ki->ki_pid, "eboot.bin", &handle) == 0) {
      intptr_t mb = kernel_dynlib_mapbase_addr(ki->ki_pid, handle);
      if (mb > 0) {
        candidates[candCount++] = static_cast<uint64_t>(mb);
        Log("  dynlib eboot.bin pid=%d -> 0x%llx", ki->ki_pid,
            static_cast<unsigned long long>(mb));
      }
    }

    VmMapResult vmRes{};
    if (InspectVmMap(ki->ki_pid, verboseList, vmRes)) {
      if (vmRes.ebootBase != 0) {
        bool dup = false;
        for (int i = 0; i < candCount; ++i) {
          if (candidates[i] == vmRes.ebootBase) {
            dup = true;
          }
        }
        if (!dup && candCount < 3) {
          candidates[candCount++] = vmRes.ebootBase;
        }
        Log("  vmmap eboot pid=%d -> base=0x%llx end=0x%llx span=0x%llx",
            ki->ki_pid, static_cast<unsigned long long>(vmRes.ebootBase),
            static_cast<unsigned long long>(vmRes.ebootEnd),
            static_cast<unsigned long long>(vmRes.ebootEnd - vmRes.ebootBase));
      }
    }

    for (int i = 0; i < candCount; ++i) {
      if (VerifyGameVersion(ki->ki_pid, candidates[i])) {
        outPid = ki->ki_pid;
        outBase = candidates[i];
        free(buf);
        return true;
      }
    }
  }

  free(buf);
  if (sawTitleMatch) {
    SetLastError("Fehler: Falsche Spielversion");
  } else {
    SetLastError("Fehler: PPSA38500 nicht gefunden");
  }
  return false;
}

bool EnsureProtection(pid_t pid, uint64_t addr, size_t len, int prot) {
  uint64_t start = addr & ~(kPageSize - 1);
  uint64_t end = (addr + len + kPageSize - 1) & ~(kPageSize - 1);
  int curProt = kernel_get_vmem_protection(pid, static_cast<intptr_t>(start),
                                           end - start);
  if (curProt >= 0 && (curProt & prot) == prot) {
    return true;
  }
  int rc = kernel_mprotect(pid, static_cast<intptr_t>(start), end - start,
                           prot | (curProt > 0 ? curProt : 0));
  Log("kernel_mprotect(0x%llx, len=0x%llx, prot=0x%x, cur=0x%x) -> %d",
      static_cast<unsigned long long>(start),
      static_cast<unsigned long long>(end - start), prot, curProt, rc);
  return rc == 0;
}

bool IsBufferWritable(pid_t pid, uint64_t bufAddr) {
  if (!bufAddr) {
    return false;
  }
  // kernel_get_vmem_protection traverses vm_map entries unlocked; retry once on
  // transient miss.
  for (int retry = 0; retry < 2; ++retry) {
    int prot = kernel_get_vmem_protection(pid, static_cast<intptr_t>(bufAddr),
                                          Offsets::DisplayBufferSize);
    if (prot >= 0) {
      return (prot & PROT_WRITE) != 0;
    }
  }
  return false;
}

bool PatchGotSlot(pid_t pid, const char *name, uint64_t slotAddr,
                  uint64_t newTarget, uint64_t caveStart, uint64_t caveEnd,
                  uint64_t existingOrig, uint64_t &outOrig) {
  uint64_t cur = 0;
  if (!RawReadMem(pid, slotAddr, &cur, sizeof(cur)) || cur == 0) {
    Log("GOT %s (0x%llx): Read fehlgeschlagen oder 0", name,
        static_cast<unsigned long long>(slotAddr));
    return false;
  }

  if (cur >= caveStart && cur < caveEnd) {
    outOrig = existingOrig;
  } else {
    outOrig = cur;
  }
  if (outOrig == 0) {
    Log("GOT %s (0x%llx): orig=0", name,
        static_cast<unsigned long long>(slotAddr));
    return false;
  }

  EnsureProtection(pid, slotAddr, sizeof(uint64_t), PROT_READ | PROT_WRITE);
  if (!RawWriteMem(pid, slotAddr, &newTarget, sizeof(newTarget))) {
    Log("GOT %s (0x%llx): Write fehlgeschlagen", name,
        static_cast<unsigned long long>(slotAddr));
    return false;
  }

  uint64_t verify = 0;
  RawReadMem(pid, slotAddr, &verify, sizeof(verify));
  Log("GOT %s (0x%llx): orig=0x%llx -> hook=0x%llx (verify=0x%llx)", name,
      static_cast<unsigned long long>(slotAddr),
      static_cast<unsigned long long>(outOrig),
      static_cast<unsigned long long>(newTarget),
      static_cast<unsigned long long>(verify));
  return verify == newTarget;
}

} // namespace

void TerminatePreviousInstances() {
  const pid_t selfPid = getpid();
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t bufSize = 0;
  if (sysctl(mib, 4, nullptr, &bufSize, nullptr, 0) != 0 || bufSize == 0) {
    return;
  }

  uint8_t *buf = static_cast<uint8_t *>(malloc(bufSize));
  if (!buf) {
    return;
  }

  if (sysctl(mib, 4, buf, &bufSize, nullptr, 0) == 0) {
    char selfComm[32] = "payload.elf";
    for (size_t off = 0; off < bufSize;) {
      auto *ki = reinterpret_cast<struct kinfo_proc *>(buf + off);
      if (ki->ki_structsize <= 0) {
        break;
      }
      off += static_cast<size_t>(ki->ki_structsize);
      if (ki->ki_pid == selfPid && ki->ki_comm[0] != '\0') {
        snprintf(selfComm, sizeof(selfComm), "%s", ki->ki_comm);
        break;
      }
    }

    for (size_t off = 0; off < bufSize;) {
      auto *ki = reinterpret_cast<struct kinfo_proc *>(buf + off);
      if (ki->ki_structsize <= 0) {
        break;
      }
      off += static_cast<size_t>(ki->ki_structsize);

      if (ki->ki_pid == selfPid || ki->ki_pid <= 1) {
        continue;
      }
      const bool isPrevPayload =
          (strcmp(ki->ki_comm, selfComm) == 0) ||
          (strstr(ki->ki_comm, "Vice_Mod_Menu") != nullptr) ||
          (strcmp(ki->ki_comm, "payload.elf") == 0);
      if (!isPrevPayload) {
        continue;
      }

      Log("Beende vorherige Instanz PID=%d (%s)...", ki->ki_pid, ki->ki_comm);
      kill(ki->ki_pid, SIGTERM);
      for (int w = 0; w < 20; ++w) {
        usleep(15000);
        errno = 0;
        if (kill(ki->ki_pid, 0) != 0 && errno == ESRCH) {
          break;
        }
      }
      errno = 0;
      if (kill(ki->ki_pid, 0) == 0 || errno != ESRCH) {
        kill(ki->ki_pid, SIGKILL);
        usleep(50000);
      }
    }
  }

  free(buf);
}

bool AttachAndInstall() {
  static int s_attempt = 0;
  const bool verbose = (s_attempt == 0);
  ++s_attempt;

  Log("AttachAndInstall Versuch #%d...", s_attempt);

  g_ready = false;
  pid_t pid = -1;
  uint64_t base = 0;
  if (!FindGameProcess(verbose, pid, base)) {
    Log("FindGameProcess fehlgeschlagen: %s", g_lastError);
    return false;
  }

  Log("Ziel gefunden: PID=%d ebootBase=0x%llx", pid,
      static_cast<unsigned long long>(base));

  const uint64_t caveAddr = base + Offsets::CaveStubRva;
  const uint64_t caveRegionEnd = caveAddr + Offsets::CaveMaxBytes;

  PtraceGuard ptraceGuard(pid);

  uint8_t *existingProbe =
      static_cast<uint8_t *>(malloc(sizeof(CaveIpc::CaveHeader)));
  uint8_t *stubBuf = static_cast<uint8_t *>(calloc(1, Offsets::CaveMaxBytes));
  if (!existingProbe || !stubBuf) {
    free(existingProbe);
    free(stubBuf);
    SetLastError("Fehler: Speicherallokation fehlgeschlagen");
    return false;
  }

  if (!RawReadMem(pid, caveAddr, existingProbe, sizeof(CaveIpc::CaveHeader))) {
    Log("Cave-Read bei 0x%llx fehlgeschlagen",
        static_cast<unsigned long long>(caveAddr));
    free(existingProbe);
    free(stubBuf);
    SetLastError("Fehler: Cave-Read fehlgeschlagen");
    return false;
  }

  CaveIpc::CaveHeader existingHdr{};
  memcpy(&existingHdr, existingProbe, sizeof(existingHdr));
  const bool alreadyInstalled = (existingHdr.magic == CaveIpc::kHeaderMagic &&
                                 existingHdr.version == CaveIpc::kHeaderVer);
  if (!alreadyInstalled) {
    uint8_t *regionProbe = static_cast<uint8_t *>(malloc(kCaveStubSize));
    if (!regionProbe ||
        !RawReadMem(pid, caveAddr, regionProbe, kCaveStubSize) ||
        !IsAllZero(regionProbe, kCaveStubSize)) {
      Log("Cave-Bereich 0x%llx ist nicht leer (erstes Byte=0x%02x)",
          static_cast<unsigned long long>(caveAddr),
          regionProbe ? regionProbe[0] : existingProbe[0]);
      free(regionProbe);
      free(existingProbe);
      free(stubBuf);
      SetLastError("Fehler: Code-Cave belegt");
      return false;
    }
    free(regionProbe);
  }
  free(existingProbe);
  existingProbe = nullptr;

  EnsureProtection(pid, caveAddr, Offsets::CaveMaxBytes,
                   PROT_READ | PROT_WRITE | PROT_EXEC);

  auto isInCave = [&](uint64_t addr) -> bool {
    return addr >= caveAddr && addr < caveRegionEnd;
  };
  auto resolveOrig = [&](const char *name, uint64_t curGot,
                         uint64_t savedOrig) -> uint64_t {
    if (!isInCave(curGot)) {
      return curGot;
    }
    if (!alreadyInstalled || savedOrig == 0 || isInCave(savedOrig)) {
      Log("GOT %s zeigt in Cave (0x%llx), kein gueltiges Original "
          "(saved=0x%llx)",
          name, static_cast<unsigned long long>(curGot),
          static_cast<unsigned long long>(savedOrig));
      return 0;
    }
    return savedOrig;
  };

  uint64_t curGotPad = 0, curGotReg = 0, curGotSubmit = 0, curGotDcb = 0;
  if (!RawReadMem(pid, base + Offsets::GOT_scePadReadState, &curGotPad, 8)) {
    Log("Read GOT_scePadReadState fehlgeschlagen");
    free(stubBuf);
    SetLastError("Fehler: GOT-Read fehlgeschlagen");
    return false;
  }
  RawReadMem(pid, base + Offsets::GOT_sceVideoOutRegisterBuffers2, &curGotReg,
             8);
  RawReadMem(pid, base + Offsets::GOT_sceVideoOutSubmitFlip, &curGotSubmit, 8);
  RawReadMem(pid, base + Offsets::GOT_sceAgcDcbSetFlip, &curGotDcb, 8);

  uint64_t origPad =
      resolveOrig("scePadReadState", curGotPad, existingHdr.origPadReadState);
  uint64_t origReg = resolveOrig("sceVideoOutRegisterBuffers2", curGotReg,
                                 existingHdr.origRegisterBuffers2);
  uint64_t origSubmit = resolveOrig("sceVideoOutSubmitFlip", curGotSubmit,
                                    existingHdr.origSubmitFlip);
  uint64_t origDcb =
      resolveOrig("sceAgcDcbSetFlip", curGotDcb, existingHdr.origDcbSetFlip);
  if (origPad == 0) {
    free(stubBuf);
    SetLastError("Fehler: Ungueltige origPadReadState-Adresse");
    return false;
  }

  // Disarm and restore any previously hooked GOT slots BEFORE overwriting the
  // live cave or SharedState so active game threads cannot jump into old code.
  const bool needUnhook = alreadyInstalled || isInCave(curGotPad) ||
                          isInCave(curGotReg) || isInCave(curGotSubmit) ||
                          isInCave(curGotDcb);
  if (needUnhook) {
    Log("Re-Inject erkannt: stelle GOT-Hooks vor Stub-Update wieder her...");
    uint32_t zeroReady = 0;
    RawWriteMem(pid, caveAddr + offsetof(CaveIpc::CaveHeader, ready),
                &zeroReady, sizeof(zeroReady));
    if (isInCave(curGotPad) && origPad) {
      RawWriteMem(pid, base + Offsets::GOT_scePadReadState, &origPad, 8);
    }
    if (isInCave(curGotReg) && origReg) {
      RawWriteMem(pid, base + Offsets::GOT_sceVideoOutRegisterBuffers2,
                  &origReg, 8);
    }
    if (isInCave(curGotSubmit) && origSubmit) {
      RawWriteMem(pid, base + Offsets::GOT_sceVideoOutSubmitFlip, &origSubmit,
                  8);
    }
    if (isInCave(curGotDcb) && origDcb) {
      RawWriteMem(pid, base + Offsets::GOT_sceAgcDcbSetFlip, &origDcb, 8);
    }
    sceKernelUsleep(50000); // Drain any in-flight calls inside old cave stub.
  }

  uint64_t sharedAddr = (alreadyInstalled && !isInCave(existingHdr.sharedAddr))
                            ? existingHdr.sharedAddr
                            : 0;
  if (!sharedAddr) {
    sharedAddr = FindZeroRwBlock(pid, base, kSharedAllocSize);
  }
  if (!sharedAddr) {
    Log("Kein genullter RW-Bereich (%llu Bytes) in eboot.bin gefunden",
        static_cast<unsigned long long>(kSharedAllocSize));
    free(stubBuf);
    SetLastError("Fehler: Kein RW-Speicher fuer SharedState");
    return false;
  }
  Log("SharedState-Adresse: 0x%llx (reattach=%d)",
      static_cast<unsigned long long>(sharedAddr), alreadyInstalled ? 1 : 0);

  CaveIpc::SharedState sharedInit{};
  if (alreadyInstalled) {
    CaveIpc::SharedState prevShared{};
    if (RawReadMem(pid, sharedAddr, &prevShared, sizeof(prevShared))) {
      memcpy(sharedInit.registeredBuffers, prevShared.registeredBuffers,
             sizeof(sharedInit.registeredBuffers));
      if (prevShared.gpuOverlayGpuVa != 0 &&
          IsBufferWritable(pid, prevShared.gpuOverlayGpuVa)) {
        sharedInit.gpuPhysAddr = prevShared.gpuPhysAddr;
        sharedInit.gpuOverlayGpuVa = prevShared.gpuOverlayGpuVa;
        sharedInit.gpuDmaEnabled = 1;
        sharedInit.gpuAllocMethod = prevShared.gpuAllocMethod;
      }
    }
  }
  sharedInit.primaryPadHandle = -1;
  sharedInit.videoHandle = Offsets::KnownVideoHandle;
  sharedInit.activeBuffers[0] = sharedInit.registeredBuffers[0]
                                    ? sharedInit.registeredBuffers[0]
                                    : Offsets::KnownBuffer0;
  sharedInit.activeBuffers[1] = sharedInit.registeredBuffers[1]
                                    ? sharedInit.registeredBuffers[1]
                                    : Offsets::KnownBuffer1;
  sharedInit.activeWritable[0] =
      IsBufferWritable(pid, sharedInit.activeBuffers[0]) ? 1 : 0;
  sharedInit.activeWritable[1] =
      IsBufferWritable(pid, sharedInit.activeBuffers[1]) ? 1 : 0;
  sharedInit.numActiveBuffers = 2;
  sharedInit.lastFlipBuffer = 0;
  sharedInit.currentFlipBuffer = 0;
  sharedInit.maxFlipIndex = 1;

  Log("Initial Buffer: [0]=0x%llx (w=%u) [1]=0x%llx (w=%u)",
      static_cast<unsigned long long>(sharedInit.activeBuffers[0]),
      sharedInit.activeWritable[0],
      static_cast<unsigned long long>(sharedInit.activeBuffers[1]),
      sharedInit.activeWritable[1]);

  if (!RawWriteMem(pid, sharedAddr, &sharedInit, sizeof(sharedInit))) {
    Log("SharedState-Write fehlgeschlagen bei 0x%llx",
        static_cast<unsigned long long>(sharedAddr));
    free(stubBuf);
    SetLastError("Fehler: Write fehlgeschlagen");
    return false;
  }

  memcpy(stubBuf, kCaveStub, kCaveStubSize);
  CaveIpc::CaveHeader hdr{};
  hdr.magic = CaveIpc::kHeaderMagic;
  hdr.version = CaveIpc::kHeaderVer;
  hdr.ready = 0; // Armed only after all GOT hooks are installed.
  hdr._hdrPad = 0;
  hdr.offPadHook = kCaveOffPadHook;
  hdr.offRegBufHook = kCaveOffRegBufHook;
  hdr.offSubmitFlipHook = kCaveOffSubmitFlipHook;
  hdr.offDcbFlipHook = kCaveOffDcbFlipHook;
  hdr.ebootBase = base;
  hdr.sharedAddr = sharedAddr;
  hdr.origPadReadState = origPad;
  hdr.origRegisterBuffers2 = origReg;
  hdr.origSubmitFlip = origSubmit;
  hdr.origDcbSetFlip = origDcb;
  memcpy(stubBuf, &hdr, sizeof(hdr));

  if (!RawWriteMem(pid, caveAddr, stubBuf, Offsets::CaveMaxBytes)) {
    Log("Cave-Stub Write fehlgeschlagen bei 0x%llx",
        static_cast<unsigned long long>(caveAddr));
    free(stubBuf);
    SetLastError("Fehler: Write fehlgeschlagen");
    return false;
  }
  free(stubBuf);

  // Read-back verify CaveHeader before installing any GOT hook.
  CaveIpc::CaveHeader verifyHdr{};
  if (!RawReadMem(pid, caveAddr, &verifyHdr, sizeof(verifyHdr)) ||
      verifyHdr.magic != CaveIpc::kHeaderMagic ||
      verifyHdr.sharedAddr != sharedAddr ||
      verifyHdr.origPadReadState != origPad ||
      verifyHdr.origPadReadState == 0) {
    Log("CaveHeader-Verify fehlgeschlagen! magic=0x%x shared=0x%llx "
        "origPad=0x%llx",
        verifyHdr.magic, static_cast<unsigned long long>(verifyHdr.sharedAddr),
        static_cast<unsigned long long>(verifyHdr.origPadReadState));
    SetLastError("Fehler: CaveHeader Verify fehlgeschlagen");
    return false;
  }
  Log("Cave-Stub & Header verifiziert: 0x%llx (%zu Bytes, origPad=0x%llx "
      "origReg=0x%llx origFlip=0x%llx origDcb=0x%llx)",
      static_cast<unsigned long long>(caveAddr), kCaveStubSize,
      static_cast<unsigned long long>(verifyHdr.origPadReadState),
      static_cast<unsigned long long>(verifyHdr.origRegisterBuffers2),
      static_cast<unsigned long long>(verifyHdr.origSubmitFlip),
      static_cast<unsigned long long>(verifyHdr.origDcbSetFlip));

  if (!PatchGotSlot(pid, "scePadReadState", base + Offsets::GOT_scePadReadState,
                    caveAddr + kCaveOffPadHook, caveAddr, caveRegionEnd,
                    origPad, g_origGotPad)) {
    SetLastError("Fehler: Write fehlgeschlagen");
    return false;
  }
  if (origReg) {
    PatchGotSlot(pid, "sceVideoOutRegisterBuffers2",
                 base + Offsets::GOT_sceVideoOutRegisterBuffers2,
                 caveAddr + kCaveOffRegBufHook, caveAddr, caveRegionEnd,
                 origReg, g_origGotRegBuf);
  }
  if (origSubmit) {
    PatchGotSlot(pid, "sceVideoOutSubmitFlip",
                 base + Offsets::GOT_sceVideoOutSubmitFlip,
                 caveAddr + kCaveOffSubmitFlipHook, caveAddr, caveRegionEnd,
                 origSubmit, g_origGotSubmitFlip);
  }
  if (origDcb) {
    PatchGotSlot(pid, "sceAgcDcbSetFlip", base + Offsets::GOT_sceAgcDcbSetFlip,
                 caveAddr + kCaveOffDcbFlipHook, caveAddr, caveRegionEnd,
                 origDcb, g_origGotDcbFlip);
  }

  // Arm hdr.ready only after every GOT hook is in place.
  uint32_t readyFlag = 1;
  if (!RawWriteMem(pid, caveAddr + offsetof(CaveIpc::CaveHeader, ready),
                   &readyFlag, sizeof(readyFlag))) {
    Log("Fehler beim Aktivieren von CaveHeader.ready");
    SetLastError("Fehler: Write fehlgeschlagen");
    return false;
  }
  uint32_t readyVerify = 0;
  RawReadMem(pid, caveAddr + offsetof(CaveIpc::CaveHeader, ready), &readyVerify,
             sizeof(readyVerify));
  Log("CaveHeader.ready=%u gesetzt und verifiziert", readyVerify);

  g_target.pid = pid;
  g_target.ebootBase = base;
  g_target.sharedAddr = sharedAddr;
  g_target.caveAddr = caveAddr;
  g_target.attached = true;
  g_hooksInstalled = true;
  g_ready = true;

  Log("Injektion erfolgreich abgeschlossen!");
  return true;
}

const char *LastError() { return g_lastError; }

void Uninstall() {
  if (!g_hooksInstalled || g_target.pid <= 0 || !IsTargetAlive()) {
    g_ready = false;
    g_hooksInstalled = false;
    return;
  }

  PtraceGuard ptraceGuard(g_target.pid);
  if (g_target.sharedAddr) {
    uint32_t zero = 0;
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, padBlockMask),
               zero);
    WriteValue(g_target.sharedAddr + offsetof(CaveIpc::SharedState, overlay) +
                   offsetof(CaveIpc::OverlaySnapshot, menuOpen),
               zero);
  }

  const uint64_t base = g_target.ebootBase;
  if (g_origGotPad)
    WriteValue(base + Offsets::GOT_scePadReadState, g_origGotPad);
  if (g_origGotRegBuf)
    WriteValue(base + Offsets::GOT_sceVideoOutRegisterBuffers2,
               g_origGotRegBuf);
  if (g_origGotSubmitFlip)
    WriteValue(base + Offsets::GOT_sceVideoOutSubmitFlip, g_origGotSubmitFlip);
  if (g_origGotDcbFlip)
    WriteValue(base + Offsets::GOT_sceAgcDcbSetFlip, g_origGotDcbFlip);

  g_hooksInstalled = false;
  g_ready = false;
}

bool IsReady() { return g_ready; }

const Target &GetTarget() { return g_target; }

bool ReadMem(uint64_t addr, void *dst, size_t len) {
  return RawReadMem(g_target.pid, addr, dst, len);
}

bool WriteMem(uint64_t addr, const void *src, size_t len) {
  return RawWriteMem(g_target.pid, addr, src, len);
}

bool IsPatchApplied(const Offsets::MemoryPatch *patches, size_t count) {
  if (!IsReady() || !patches || count == 0) {
    return false;
  }

  uint8_t curBuf[2048];
  for (size_t i = 0; i < count; ++i) {
    const auto &p = patches[i];
    if (!p.size || p.size > sizeof(curBuf)) {
      return false;
    }
    if (!ReadMem(g_target.ebootBase + p.offset, curBuf, p.size)) {
      return false;
    }
    if (memcmp(curBuf, p.onBytes, p.size) != 0) {
      return false;
    }
  }
  return true;
}

bool ApplyPatches(const Offsets::MemoryPatch *patches, size_t count,
                  bool enable) {
  if (!IsReady() || !patches || count == 0) {
    return false;
  }

  uint8_t curBuf[2048];
  // Pass 1: verify every line matches either target or expected before writing
  // anything.
  for (size_t i = 0; i < count; ++i) {
    const auto &p = patches[i];
    if (!p.size || p.size > sizeof(curBuf)) {
      Log("Patch size %zu exceeds %zu bytes at RVA 0x%llx", p.size,
          sizeof(curBuf), static_cast<unsigned long long>(p.offset));
      return false;
    }
    const uint64_t addr = g_target.ebootBase + p.offset;
    const uint8_t *expected = enable ? p.offBytes : p.onBytes;
    const uint8_t *target = enable ? p.onBytes : p.offBytes;

    if (!ReadMem(addr, curBuf, p.size)) {
      return false;
    }
    if (memcmp(curBuf, target, p.size) == 0) {
      continue;
    }
    if (memcmp(curBuf, expected, p.size) != 0) {
      // Code-cave slots (0x08F69000..0x08F6A7FF) with all-zero placeholders may
      // contain leftover cave bytes from earlier patch runs; allow overwriting
      // if every non-cave hook verifies.
      if (enable && p.offset >= 0x08F69000ULL && p.offset < 0x08F6A800ULL &&
          IsAllZero(expected, p.size)) {
        Log("Cave RVA 0x%llx has leftover bytes (%02x %02x %02x %02x) - "
            "overwriting",
            static_cast<unsigned long long>(p.offset), curBuf[0],
            p.size > 1 ? curBuf[1] : 0, p.size > 2 ? curBuf[2] : 0,
            p.size > 3 ? curBuf[3] : 0);
        continue;
      }
      size_t diffOff = 0;
      while (diffOff < p.size && curBuf[diffOff] == expected[diffOff]) {
        ++diffOff;
      }
      Log("Patch mismatch at RVA 0x%llx +0x%zx (cur=%02x %02x %02x %02x, "
          "exp=%02x %02x %02x %02x) - skipped",
          static_cast<unsigned long long>(p.offset), diffOff, curBuf[diffOff],
          diffOff + 1 < p.size ? curBuf[diffOff + 1] : 0,
          diffOff + 2 < p.size ? curBuf[diffOff + 2] : 0,
          diffOff + 3 < p.size ? curBuf[diffOff + 3] : 0, expected[diffOff],
          diffOff + 1 < p.size ? expected[diffOff + 1] : 0,
          diffOff + 2 < p.size ? expected[diffOff + 2] : 0,
          diffOff + 3 < p.size ? expected[diffOff + 3] : 0);
      return false;
    }
  }

  // Pass 2: enable -> caves first, hooks last; disable -> hooks first, caves
  // last.
  for (size_t step = 0; step < count; ++step) {
    size_t i = enable ? step : (count - 1 - step);
    const auto &p = patches[i];
    const uint64_t addr = g_target.ebootBase + p.offset;
    const uint8_t *target = enable ? p.onBytes : p.offBytes;

    if (!ReadMem(addr, curBuf, p.size)) {
      return false;
    }
    if (memcmp(curBuf, target, p.size) == 0) {
      continue;
    }
    if (p.offset >= 0x08F69000ULL && p.offset < 0x08F6C000ULL) {
      EnsureProtection(g_target.pid, addr, p.size,
                       PROT_READ | PROT_WRITE | PROT_EXEC);
    }
    if (!WriteMem(addr, target, p.size)) {
      Log("Patch write failed at RVA 0x%llx",
          static_cast<unsigned long long>(p.offset));
      return false;
    }
    if (!ReadMem(addr, curBuf, p.size) || memcmp(curBuf, target, p.size) != 0) {
      Log("Patch verify failed after write at RVA 0x%llx",
          static_cast<unsigned long long>(p.offset));
      return false;
    }
  }
  return true;
}

bool ReadShared(CaveIpc::SharedState &out) {
  if (!IsReady() || !g_target.sharedAddr) {
    return false;
  }
  return ReadMem(g_target.sharedAddr, &out, sizeof(out));
}

static uint64_t TiledOffsetProbe(uint32_t x, uint32_t y) {
  uint32_t o = ((x & 3u) << 2) | ((y & 7u) << 4) | (((x >> 2) & 1u) << 7) |
               ((((x >> 3) ^ (y >> 3)) & 1u) << 8) |
               ((((x >> 4) ^ (y >> 4)) & 1u) << 9) |
               ((((x >> 6) ^ (y >> 5)) & 1u) << 10) |
               ((((x >> 5) ^ (y >> 6)) & 1u) << 11) | (((y >> 3) & 1u) << 12) |
               (((x >> 4) & 1u) << 13) | (((y >> 6) & 1u) << 14) |
               (((x >> 6) & 1u) << 15);
  uint64_t block = static_cast<uint64_t>(y >> 7) * 30ULL + (x >> 7);
  return (block << 16) | o;
}

static bool InitGpuOverlayBuffer(CaveIpc::SharedState &st) {
  if (st.gpuOverlayGpuVa != 0 && st.gpuDmaEnabled != 0) {
    return true;
  }
  if (st.padHookCalls == 0 || !IsReady() || !g_target.sharedAddr) {
    return false;
  }

  constexpr uint64_t kGpuBufBytes = 0x280000ULL; // 5 * 512 KB = 2.5 MB
  constexpr uint64_t kGpuBufAlign = 0x10000ULL;  // 64 KB (Kachel-Ausrichtung)
  constexpr uint32_t kProtCpuGpuRw = 0x33u;      // CPU_RW (0x03) | GPU_RW (0x30)

  uint32_t klibH = 0;
  if (kernel_dynlib_handle(g_target.pid, "libkernel.sprx", &klibH) != 0 &&
      kernel_dynlib_handle(g_target.pid, "libkernel_sys.sprx", &klibH) != 0) {
    Log("GPU-Puffer: libkernel Handle nicht gefunden");
    WriteValue<int32_t>(g_target.sharedAddr +
                            offsetof(CaveIpc::SharedState, gpuAllocError),
                        -1);
    return false;
  }

  auto sym = [&](const char *name) -> uint64_t {
    intptr_t p = kernel_dynlib_dlsym(g_target.pid, klibH, name);
    return p > 0 ? static_cast<uint64_t>(p) : 0;
  };

  uint64_t fnGetDmemSize = sym("sceKernelGetDirectMemorySize");
  uint64_t fnAllocDmem = sym("sceKernelAllocateDirectMemory");
  uint64_t fnMapDmem = sym("sceKernelMapDirectMemory");
  uint64_t fnMapFlex = sym("sceKernelMapFlexibleMemory");

  uint64_t vaOut = 0;
  uint64_t physOut = 0;
  uint32_t method = 0;
  int32_t lastErr = 0;

  const uint64_t physPtrSlot =
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuPhysAddr);
  const uint64_t vaPtrSlot =
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuOverlayGpuVa);

  if (fnGetDmemSize && fnAllocDmem && fnMapDmem) {
    uint64_t dmemSize = Invoker::CallAbs(fnGetDmemSize);
    if (dmemSize >= kGpuBufBytes) {
      int32_t rcAlloc = static_cast<int32_t>(Invoker::CallAbs(
          fnAllocDmem, 0, dmemSize, kGpuBufBytes, kGpuBufAlign,
          0 /* SCE_KERNEL_WB_ONION */, physPtrSlot));
      if (rcAlloc == 0 && ReadValue(physPtrSlot, physOut)) {
        int32_t rcMap = static_cast<int32_t>(
            Invoker::CallAbs(fnMapDmem, vaPtrSlot, kGpuBufBytes, kProtCpuGpuRw,
                             0, physOut, kGpuBufAlign));
        if (rcMap == 0 && ReadValue(vaPtrSlot, vaOut) && vaOut != 0) {
          method = 1;
        } else {
          lastErr = rcMap ? rcMap : -2;
          Log("GPU-Puffer: sceKernelMapDirectMemory rc=0x%x",
              static_cast<unsigned>(lastErr));
        }
      } else {
        lastErr = rcAlloc ? rcAlloc : -3;
        Log("GPU-Puffer: sceKernelAllocateDirectMemory rc=0x%x (dmem=0x%llx)",
            static_cast<unsigned>(lastErr),
            static_cast<unsigned long long>(dmemSize));
      }
    }
  }

  if (method == 0 && fnMapFlex) {
    uint64_t zero = 0;
    WriteValue(vaPtrSlot, zero);
    int32_t rcFlex = static_cast<int32_t>(
        Invoker::CallAbs(fnMapFlex, vaPtrSlot, kGpuBufBytes, kProtCpuGpuRw, 0));
    if (rcFlex == 0 && ReadValue(vaPtrSlot, vaOut) && vaOut != 0) {
      method = 2;
      lastErr = 0;
    } else {
      lastErr = rcFlex ? rcFlex : -4;
      Log("GPU-Puffer: sceKernelMapFlexibleMemory rc=0x%x",
          static_cast<unsigned>(lastErr));
    }
  }

  if (method != 0 && vaOut != 0) {
    int prot = kernel_get_vmem_protection(
        g_target.pid, static_cast<intptr_t>(vaOut), kGpuBufBytes);
    bool writable = (prot >= 0) && ((prot & PROT_WRITE) != 0);
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, gpuAllocMethod),
               method);
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, gpuAllocError),
               static_cast<int32_t>(0));
    WriteValue<uint32_t>(g_target.sharedAddr +
                             offsetof(CaveIpc::SharedState, gpuDmaEnabled),
                         writable ? 1u : 0u);
    st.gpuOverlayGpuVa = vaOut;
    st.gpuPhysAddr = physOut;
    st.gpuAllocMethod = method;
    st.gpuDmaEnabled = writable ? 1u : 0u;
    Log("GPU-Overlay-Puffer bereit: method=%u va=0x%llx phys=0x%llx "
        "size=0x%llx prot=0x%x writable=%u",
        method, static_cast<unsigned long long>(vaOut),
        static_cast<unsigned long long>(physOut),
        static_cast<unsigned long long>(kGpuBufBytes), prot,
        writable ? 1u : 0u);
    return writable;
  }

  WriteValue(g_target.sharedAddr +
                 offsetof(CaveIpc::SharedState, gpuAllocError),
             lastErr ? lastErr : -5);
  WriteValue<uint32_t>(
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuDmaEnabled), 0u);
  Log("GPU-Overlay-Puffer Allokation fehlgeschlagen (err=0x%x) -> GPU-Draw "
      "deaktiviert",
      static_cast<unsigned>(lastErr));
  return false;
}

bool SyncVideoBuffers() {
  CaveIpc::SharedState st{};
  if (!ReadShared(st)) {
    return false;
  }

  if (st.gpuOverlayGpuVa == 0 && st.gpuAllocError == 0 && st.padHookCalls > 0) {
    InitGpuOverlayBuffer(st);
  }

  bool changed = false;
  uint32_t activeCount = 0;
  for (int i = 0; i < CaveIpc::kMaxBuffers; ++i) {
    uint64_t candidate = st.registeredBuffers[i];
    if (i == 0 && !candidate) {
      candidate = Offsets::KnownBuffer0;
    } else if (i == 1 && !candidate) {
      candidate = Offsets::KnownBuffer1;
    } else if (i == 2 && !candidate && st.maxFlipIndex >= 2) {
      uint64_t extra = Offsets::KnownBuffer1 + Offsets::DisplayBufferSize;
      if (IsBufferWritable(g_target.pid, extra)) {
        candidate = extra;
      }
    }

    uint8_t writable =
        (candidate && IsBufferWritable(g_target.pid, candidate)) ? 1 : 0;
    if (!writable && i >= 2) {
      candidate = 0;
    }

    if (candidate && writable) {
      activeCount = static_cast<uint32_t>(i + 1);
    }
    if (candidate != st.activeBuffers[i] || writable != st.activeWritable[i]) {
      st.activeBuffers[i] = candidate;
      st.activeWritable[i] = writable;
      changed = true;
    }
  }
  if (activeCount < 2 && st.activeBuffers[0] && st.activeBuffers[1]) {
    activeCount = 2;
  }

  if (changed) {
    WriteMem(g_target.sharedAddr +
                 offsetof(CaveIpc::SharedState, activeBuffers),
             st.activeBuffers, sizeof(st.activeBuffers));
    WriteMem(g_target.sharedAddr +
                 offsetof(CaveIpc::SharedState, activeWritable),
             st.activeWritable, sizeof(st.activeWritable));
    Log("SyncVideoBuffers: count=%u maxFlip=%d [0]=0x%llx(w=%u) "
        "[1]=0x%llx(w=%u) [2]=0x%llx(w=%u)",
        activeCount, st.maxFlipIndex,
        static_cast<unsigned long long>(st.activeBuffers[0]),
        st.activeWritable[0],
        static_cast<unsigned long long>(st.activeBuffers[1]),
        st.activeWritable[1],
        static_cast<unsigned long long>(st.activeBuffers[2]),
        st.activeWritable[2]);
  }
  if (activeCount != st.numActiveBuffers) {
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, numActiveBuffers),
               activeCount);
  }

  // Auto-detect HDR10 (A2B10G10R10) vs SDR8 (A8B8G8R8) from live framebuffer
  // alpha bits.
  static bool s_loggedFmt = false;
  if (st.activeBuffers[0] && st.activeWritable[0]) {
    int hdrVotes = 0;
    int sdrVotes = 0;
    for (uint32_t i = 0; i < 8; ++i) {
      uint32_t px = 0;
      uint64_t off = TiledOffsetProbe(64u + i * 256u, 64u);
      if (ReadValue(st.activeBuffers[0] + off, px) && px != 0) {
        uint32_t top2 = (px >> 30) & 3u;
        uint32_t top8 = (px >> 24) & 0xFFu;
        if (top8 == 0xFFu) {
          ++sdrVotes;
        } else if (top2 == 3u) {
          ++hdrVotes;
        }
      }
    }
    if (hdrVotes > 0 || sdrVotes > 0) {
      uint32_t newHdr = (hdrVotes > sdrVotes) ? 1u : 0u;
      if (newHdr != st.detectedHdr || !s_loggedFmt) {
        s_loggedFmt = true;
        WriteValue(g_target.sharedAddr +
                       offsetof(CaveIpc::SharedState, detectedHdr),
                   newHdr);
        Log("Display-Format erkannt: %s (hdrVotes=%d sdrVotes=%d)",
            newHdr ? "HDR10 (10-Bit)" : "SDR (8-Bit)", hdrVotes, sdrVotes);
      }
    }
  }
  return true;
}

void LogVideoDiagnostics(const char *tag) {
  CaveIpc::SharedState st{};
  if (!ReadShared(st)) {
    Log("VideoDiag(%s): ReadShared failed", tag ? tag : "?");
    return;
  }
  Log("VideoDiag(%s): numActive=%u maxFlip=%d currentFlip=%d lastFlip=%d "
      "submitSeen=%u",
      tag ? tag : "?", st.numActiveBuffers, st.maxFlipIndex,
      st.currentFlipBuffer, st.lastFlipBuffer, st.submitFlipSeen);
  Log("VideoDiag(%s): buf[0]=0x%llx(w=%u) buf[1]=0x%llx(w=%u) "
      "buf[2]=0x%llx(w=%u) buf[3]=0x%llx(w=%u)",
      tag ? tag : "?", static_cast<unsigned long long>(st.activeBuffers[0]),
      st.activeWritable[0],
      static_cast<unsigned long long>(st.activeBuffers[1]),
      st.activeWritable[1],
      static_cast<unsigned long long>(st.activeBuffers[2]),
      st.activeWritable[2],
      static_cast<unsigned long long>(st.activeBuffers[3]),
      st.activeWritable[3]);
  Log("VideoDiag(%s): hooks Pad=%llu SubmitFlip=%llu DcbSetFlip=%llu",
      tag ? tag : "?", static_cast<unsigned long long>(st.padHookCalls),
      static_cast<unsigned long long>(st.submitFlipCalls),
      static_cast<unsigned long long>(st.dcbFlipCalls));
  Log("DcbDiag(%s): lastDcb=0x%llx changes=%u flipMode=0x%x flipArg=0x%llx",
      tag ? tag : "?", static_cast<unsigned long long>(st.lastDcbPtr),
      st.dcbPtrChanges, st.lastDcbFlipMode,
      static_cast<unsigned long long>(st.lastDcbFlipArg));
  Log("GpuDma(%s): enabled=%u method=%u err=0x%x va=0x%llx phys=0x%llx "
      "frames=%u dropped=%u dropReason=%u cursor=0x%llx endBound=0x%llx",
      tag ? tag : "?", st.gpuDmaEnabled, st.gpuAllocMethod,
      static_cast<unsigned>(st.gpuAllocError),
      static_cast<unsigned long long>(st.gpuOverlayGpuVa),
      static_cast<unsigned long long>(st.gpuPhysAddr), st.gpuDmaFrames,
      st.gpuDmaDropped, st.gpuLastDropReason,
      static_cast<unsigned long long>(st.gpuLastDcbCursor),
      static_cast<unsigned long long>(st.gpuLastDcbEndBound));
  if (st.lastDcbPtr > 0x10000000ULL) {
    uint64_t dcbWin[40] = {}; // [0..7] = -0x40..-0x08, [8..39] = +0x00..+0xF8
    const bool okBefore =
        ReadMem(st.lastDcbPtr - 0x40ULL, dcbWin, 8 * sizeof(uint64_t));
    const bool okBody =
        ReadMem(st.lastDcbPtr, dcbWin + 8, 32 * sizeof(uint64_t));
    if (okBefore || okBody) {
      for (int row = (okBefore ? 0 : 8); row < (okBody ? 40 : 8); row += 4) {
        if (!dcbWin[row] && !dcbWin[row + 1] && !dcbWin[row + 2] &&
            !dcbWin[row + 3]) {
          continue;
        }
        int offBytes = (row - 8) * 8;
        Log("DcbMem(%s, %+d/0x%02x): 0x%llx 0x%llx 0x%llx 0x%llx",
            tag ? tag : "?", offBytes, static_cast<unsigned>(offBytes & 0xFF),
            static_cast<unsigned long long>(dcbWin[row]),
            static_cast<unsigned long long>(dcbWin[row + 1]),
            static_cast<unsigned long long>(dcbWin[row + 2]),
            static_cast<unsigned long long>(dcbWin[row + 3]));
      }
      int probed = 0;
      for (int i = 0; i < 40 && probed < 6; ++i) {
        uint64_t p = dcbWin[i];
        if (p >= 0x100000000ULL && p < 0x4000000000ULL && (p & 3ULL) == 0 &&
            p != st.lastDcbPtr) {
          uint32_t dw[8] = {};
          if (ReadMem(p, dw, sizeof(dw))) {
            int offBytes = (i - 8) * 8;
            Log("DcbPtr(%+d -> 0x%llx): %08x %08x %08x %08x %08x %08x %08x "
                "%08x",
                offBytes, static_cast<unsigned long long>(p), dw[0], dw[1],
                dw[2], dw[3], dw[4], dw[5], dw[6], dw[7]);
            ++probed;
          }
        }
      }
    }
  }

  static bool s_loggedAgcSyms = false;
  if (!s_loggedAgcSyms && IsReady()) {
    s_loggedAgcSyms = true;
    uint32_t agcH = 0, drvH = 0;
    const int rcAgc =
        kernel_dynlib_handle(g_target.pid, "libSceAgc.sprx", &agcH);
    const int rcDrv =
        kernel_dynlib_handle(g_target.pid, "libSceAgcDriver.sprx", &drvH);
    Log("AgcHandles: libSceAgc=%d(0x%x) libSceAgcDriver=%d(0x%x)", rcAgc, agcH,
        rcDrv, drvH);

    struct SymProbe {
      const char *lib;
      uint32_t h;
      int rc;
      const char *name;
      bool dumpCode;
      uint64_t addr;
    };
    SymProbe probes[] = {
        {"Agc", agcH, rcAgc, "sceAgcDcbSetFlip", true, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbDmaData", true, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbWriteData", true, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbCopyData", true, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbDrawIndexAuto", true, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbSetShRegisterDirect", false, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbSetCxRegisterDirect", false, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbWaitUntilSafeForRendering", false, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbEventWrite", false, 0},
        {"Agc", agcH, rcAgc, "sceAgcDcbResetQueue", false, 0},
        {"Drv", drvH, rcDrv, "sceAgcDriverSubmitDcb", true, 0},
        {"Drv", drvH, rcDrv, "sceAgcDriverSubmitCommandBuffer", true, 0},
        {"Drv", drvH, rcDrv, "sceAgcDriverSubmitMultiDcbs", false, 0},
        {"Drv", drvH, rcDrv, "sceAgcDriverSubmitMultiCommandBuffers", false, 0},
        {"Drv", drvH, rcDrv, "sceAgcDriverAgrSubmitDcb", false, 0},
        {"Drv", drvH, rcDrv, "sceAgcDriverSetFlip", false, 0},
    };
    for (auto &pr : probes) {
      if (pr.rc == 0) {
        intptr_t fn = kernel_dynlib_dlsym(g_target.pid, pr.h, pr.name);
        if (fn > 0) {
          pr.addr = static_cast<uint64_t>(fn);
          Log("AgcSym %s = 0x%llx", pr.name,
              static_cast<unsigned long long>(pr.addr));
          if (pr.dumpCode) {
            uint8_t code[64] = {};
            if (ReadMem(pr.addr, code, sizeof(code))) {
              for (int off = 0; off < 64; off += 16) {
                Log("AgcCode(%s+%02x): %02x %02x %02x %02x %02x %02x %02x %02x "
                    "%02x %02x %02x %02x %02x %02x %02x %02x",
                    pr.name, off, code[off + 0], code[off + 1], code[off + 2],
                    code[off + 3], code[off + 4], code[off + 5], code[off + 6],
                    code[off + 7], code[off + 8], code[off + 9], code[off + 10],
                    code[off + 11], code[off + 12], code[off + 13],
                    code[off + 14], code[off + 15]);
              }
            }
          }
        }
      }
    }
    constexpr uint64_t kGotStart = 0x0A3EA000ULL;
    constexpr size_t kGotCount = 1024;
    uint64_t *gotBuf =
        static_cast<uint64_t *>(malloc(kGotCount * sizeof(uint64_t)));
    if (gotBuf) {
      if (ReadMem(g_target.ebootBase + kGotStart, gotBuf,
                  kGotCount * sizeof(uint64_t))) {
        for (size_t gi = 0; gi < kGotCount; ++gi) {
          uint64_t val = gotBuf[gi];
          if (!val) {
            continue;
          }
          for (const auto &pr : probes) {
            if (pr.addr && val == pr.addr) {
              Log("AgcGOT match: RVA 0x%llx -> %s",
                  static_cast<unsigned long long>(kGotStart + gi * 8ULL),
                  pr.name);
            }
          }
        }
      }
      free(gotBuf);
    }
  }
}

void LogMsg(const char *fmt, ...) {
  char msg[512];
  va_list args;
  va_start(args, fmt);
  vsnprintf(msg, sizeof(msg), fmt, args);
  va_end(args);

  printf("[ViceModMenu] %s\n", msg);
  fflush(stdout);
  klog_printf("ViceModMenu: %s\n", msg);
}

void Notify(const char *fmt, ...) {
  Ps5Types::NotifyRequest req{};
  va_list args;
  va_start(args, fmt);
  vsnprintf(req.message, sizeof(req.message), fmt, args);
  va_end(args);
  int rc = sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
  Log("Notify('%s') -> %d", req.message, rc);
}

bool IsTargetAlive() {
  if (g_target.pid <= 0 || g_target.ebootBase == 0) {
    return false;
  }

  // Primary check: read 4 bytes from ebootBase via mdbg_copyout /
  // kernel_proc_copyout.
  uint32_t probe = 0;
  if (RawReadMem(g_target.pid, g_target.ebootBase, &probe, sizeof(probe))) {
    return true;
  }

  // Fallback 1: kill(pid, 0) (alive if 0 or EPERM, dead only on ESRCH).
  errno = 0;
  if (kill(g_target.pid, 0) == 0 || errno != ESRCH) {
    return true;
  }

  // Fallback 2: check KERN_PROC_PROC list for g_target.pid.
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
  size_t bufSize = 0;
  if (sysctl(mib, 4, nullptr, &bufSize, nullptr, 0) == 0 && bufSize > 0) {
    uint8_t *buf = static_cast<uint8_t *>(malloc(bufSize));
    if (buf) {
      bool found = false;
      if (sysctl(mib, 4, buf, &bufSize, nullptr, 0) == 0) {
        for (size_t off = 0; off < bufSize;) {
          auto *ki = reinterpret_cast<struct kinfo_proc *>(buf + off);
          if (ki->ki_structsize <= 0) {
            break;
          }
          off += static_cast<size_t>(ki->ki_structsize);
          if (ki->ki_pid == g_target.pid) {
            found = true;
            break;
          }
        }
      }
      free(buf);
      if (found) {
        return true;
      }
    }
  }

  Log("IsTargetAlive(pid=%d) -> false (kill errno=%d)", g_target.pid, errno);
  return false;
}

} // namespace Injector
