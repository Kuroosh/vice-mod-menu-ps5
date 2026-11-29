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
constexpr uint64_t kSharedScratchTailBytes = 128ULL;
static_assert(sizeof(CaveIpc::SharedState) + kSharedScratchTailBytes <=
                  kSharedAllocSize,
              "SharedState + scratch exceeds 8 KB");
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

bool HasRwGpuProt(pid_t pid, uint64_t bufAddr, uint64_t len, int *outProt = nullptr) {
  if (!bufAddr || bufAddr < 0x100000000ULL || bufAddr >= 0x1000000000000ULL) {
    if (outProt) *outProt = -1;
    return false;
  }
  // kernel_get_vmem_protection traverses vm_map entries unlocked; retry once on
  // transient miss.
  for (int retry = 0; retry < 2; ++retry) {
    int prot = kernel_get_vmem_protection(pid, static_cast<intptr_t>(bufAddr), len);
    if (prot >= 0) {
      if (outProt) *outProt = prot;
      return (prot & (PROT_READ | PROT_WRITE)) == (PROT_READ | PROT_WRITE) &&
             (prot & PROT_EXEC) == 0;
    }
  }
  if (outProt) *outProt = -1;
  return false;
}

bool HasShaderSignature(pid_t pid, uint64_t bufAddr, uint64_t bufBytes,
                        uint64_t *outMatchOff = nullptr,
                        uint32_t *outMatchWord = nullptr) {
  static constexpr uint64_t kProbeOffsets[] = {
      0x00000000ULL, 0x00010000ULL, 0x00100000ULL, 0x00300000ULL,
      0x004E0000ULL, 0x00520000ULL, 0x00550000ULL, 0x00700000ULL,
      0x00730000ULL, 0x008E0000ULL, 0x008FC000ULL, 0x00910000ULL,
      0x00940000ULL, 0x00AD0000ULL, 0x00CB0000ULL, 0x01000000ULL,
      0x01800000ULL,
  };
  static uint32_t s_win[2048]; // 8 KB window
  constexpr size_t kWinBytes = sizeof(s_win);

  uint32_t hits = 0;
  uint64_t firstOff = 0;
  uint32_t firstWord = 0;
  for (uint64_t off : kProbeOffsets) {
    if (off + kWinBytes > bufBytes) {
      continue;
    }
    if (!RawReadMem(pid, bufAddr + off, s_win, kWinBytes)) {
      continue;
    }
    uint32_t waitHits = 0;
    for (size_t i = 0; i < sizeof(s_win) / sizeof(s_win[0]); ++i) {
      const uint32_t w = s_win[i];
      // AMD RDNA2/GCN SOPP Shader-Marker: S_ENDPGM, S_ENDPGM_SAVED, S_CODE_END.
      if (w == 0xBF810000u || w == 0xBFB00000u || w == 0xBF9F0000u) {
        if (hits == 0) {
          firstOff = off + static_cast<uint64_t>(i) * 4ULL;
          firstWord = w;
        }
        if (++hits >= 2) {
          if (outMatchOff) *outMatchOff = firstOff;
          if (outMatchWord) *outMatchWord = firstWord;
          return true;
        }
      } else if ((w & 0xFFFF0000u) == 0xBF8C0000u || w == 0xBF8A0000u) {
        // S_WAITCNT / S_BARRIER Cluster in aktiven Shader-Binaercodes.
        if (++waitHits >= 12) {
          if (outMatchOff) *outMatchOff = off + static_cast<uint64_t>(i) * 4ULL;
          if (outMatchWord) *outMatchWord = w;
          return true;
        }
      }
    }
  }
  return false;
}

bool HasPointerOrPm4Signature(pid_t pid, uint64_t bufAddr, uint64_t bufBytes,
                              uint32_t *outPtrHits = nullptr,
                              uint32_t *outPm4Hits = nullptr) {
  static constexpr uint64_t kProbeOffsets[] = {
      0x00000000ULL, 0x00010000ULL, 0x00100000ULL,
      0x00550000ULL, 0x00730000ULL, 0x00910000ULL,
  };
  static uint32_t s_win[1024]; // 4 KB window
  constexpr size_t kWinBytes = sizeof(s_win);

  uint32_t ptrHits = 0;
  uint32_t pm4Hits = 0;
  for (uint64_t off : kProbeOffsets) {
    if (off + kWinBytes > bufBytes) {
      continue;
    }
    if (!RawReadMem(pid, bufAddr + off, s_win, kWinBytes)) {
      continue;
    }
    for (size_t i = 0; i < 1024; ++i) {
      const uint32_t w = s_win[i];
      if ((w & 0xFFC00000u) == 0xC0000000u && (w & 0x0000FF00u) != 0u) {
        ++pm4Hits;
      }
      if ((i & 1u) == 0u) {
        const uint64_t q =
            static_cast<uint64_t>(w) |
            (static_cast<uint64_t>(s_win[i + 1u]) << 32);
        if ((q & 0xFFFULL) == 0ULL && q >= 0x200000000ULL &&
            q < 0x4000000000ULL) {
          ++ptrHits;
        }
      }
    }
  }
  if (outPtrHits) *outPtrHits = ptrHits;
  if (outPm4Hits) *outPm4Hits = pm4Hits;
  return (ptrHits >= 12u) || (pm4Hits >= 24u && ptrHits >= 4u);
}

bool IsBufferWritable(pid_t pid, uint64_t bufAddr) {
  int prot = -1;
  if (!HasRwGpuProt(pid, bufAddr, Offsets::DisplayBufferSize, &prot)) {
    return false;
  }
  if ((prot & PROT_EXEC) != 0) {
    return false;
  }
  return !HasShaderSignature(pid, bufAddr, Offsets::DisplayBufferSize) &&
         !HasPointerOrPm4Signature(pid, bufAddr, Offsets::DisplayBufferSize);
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
  sharedInit.gpuTilesW = 8;
  sharedInit.gpuTilesH = 5;
  sharedInit.gpuMaxRows = CaveIpc::kMaxRows;
  sharedInit.gpuRenderTier = 0;

  if (alreadyInstalled) {
    CaveIpc::SharedState prevShared{};
    if (RawReadMem(pid, sharedAddr, &prevShared, sizeof(prevShared))) {
      memcpy(sharedInit.registeredBuffers, prevShared.registeredBuffers,
             sizeof(sharedInit.registeredBuffers));
      if (prevShared.gpuAllocMethod == 1 && prevShared.gpuOverlayGpuVa != 0) {
        int prevProt = -1;
        uint32_t pw = (prevShared.gpuTilesW >= 1u && prevShared.gpuTilesW <= 8u)
                          ? prevShared.gpuTilesW
                          : 8u;
        uint32_t ph = (prevShared.gpuTilesH >= 1u && prevShared.gpuTilesH <= 5u)
                          ? prevShared.gpuTilesH
                          : 5u;
        uint64_t prevBytes = static_cast<uint64_t>(pw) * ph * 0x10000ULL;
        if (HasRwGpuProt(pid, prevShared.gpuOverlayGpuVa, prevBytes, &prevProt) &&
            (prevProt & 0x33) == 0x33) {
          sharedInit.gpuPhysAddr = prevShared.gpuPhysAddr;
          sharedInit.gpuOverlayGpuVa = prevShared.gpuOverlayGpuVa;
          sharedInit.gpuRenderTier =
              (prevShared.gpuRenderTier <= 3u) ? prevShared.gpuRenderTier : 0u;
          sharedInit.gpuTilesW = pw;
          sharedInit.gpuTilesH = ph;
          sharedInit.gpuMaxRows =
              (prevShared.gpuMaxRows >= 1u &&
               prevShared.gpuMaxRows <= CaveIpc::kMaxRows)
                  ? prevShared.gpuMaxRows
                  : CaveIpc::kMaxRows;
          sharedInit.gpuAllocMethod = 1;
          sharedInit.gpuDmaEnabled = 1;
        }
      }
    }
  }
  sharedInit.primaryPadHandle = -1;
  sharedInit.videoHandle = Offsets::KnownVideoHandle;
  // Bei Mid-Game-Inject sind registeredBuffers anfangs 0: keine unverified
  // FW-12.20-Puffer (z.B. FW-13.60-Shader-Heap bei 0x1055c20000) vorab aktivieren.
  uint32_t initCount = 0;
  for (uint32_t i = 0; i < CaveIpc::kMaxBuffers; ++i) {
    uint64_t rb = sharedInit.registeredBuffers[i];
    if (rb && IsBufferWritable(pid, rb)) {
      sharedInit.activeBuffers[i] = rb;
      sharedInit.activeWritable[i] = 1;
      initCount = i + 1;
    } else {
      sharedInit.activeBuffers[i] = 0;
      sharedInit.activeWritable[i] = 0;
    }
  }
  sharedInit.numActiveBuffers = initCount;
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

struct ScratchSlots {
  uint64_t physOut;
  uint64_t availStart;
  uint64_t availSize;
  uint64_t flexFree;
  uint64_t flexCfg;
  uint64_t tmpVa;
  uint64_t tmpPhys;
  uint64_t vqInfo; // 72 bytes (within 128-byte tail)
};

ScratchSlots GetScratchSlots() {
  const uint64_t base =
      g_target.sharedAddr + kSharedAllocSize - kSharedScratchTailBytes;
  return {base + 0x00ULL, base + 0x08ULL, base + 0x10ULL, base + 0x18ULL,
          base + 0x20ULL, base + 0x28ULL, base + 0x30ULL, base + 0x38ULL};
}

struct VirtualQueryInfo {
  uint64_t start;
  uint64_t end;
  int64_t offset;
  int32_t protection;
  int32_t memoryType;
  uint8_t flags;
  char name[32];
  uint8_t _pad[7];
};

bool ResolveLibKernel(uint32_t &outHandle) {
  if (kernel_dynlib_handle(g_target.pid, "libkernel.sprx", &outHandle) == 0) {
    return true;
  }
  return kernel_dynlib_handle(g_target.pid, "libkernel_sys.sprx", &outHandle) ==
         0;
}

uint64_t SymInMod(uint32_t modH, const char *name) {
  intptr_t p = kernel_dynlib_dlsym(g_target.pid, modH, name);
  return p > 0 ? static_cast<uint64_t>(p) : 0;
}

struct BufferStats {
  int nonZero = 0;
  int uniqueCount = 0;
  int hdrVotes = 0;
  int sdrVotes = 0;
  int alphaOk = 0;
  int smoothTiled = 0;
  int pairCount = 0;
  int changedPx = 0;
  uint32_t px0 = 0;
  uint32_t px1 = 0;
};

static bool PixelsAreSmooth(uint32_t a, uint32_t b) {
  auto absDiff = [](int x, int y) { return x > y ? (x - y) : (y - x); };
  const int r8 = absDiff(static_cast<int>(a & 0xFFu),
                         static_cast<int>(b & 0xFFu));
  const int g8 = absDiff(static_cast<int>((a >> 8) & 0xFFu),
                         static_cast<int>((b >> 8) & 0xFFu));
  const int b8 = absDiff(static_cast<int>((a >> 16) & 0xFFu),
                         static_cast<int>((b >> 16) & 0xFFu));
  if (r8 <= 28 && g8 <= 28 && b8 <= 28) {
    return true;
  }
  const int c0 = absDiff(static_cast<int>(a & 0x3FFu),
                         static_cast<int>(b & 0x3FFu));
  const int c1 = absDiff(static_cast<int>((a >> 10) & 0x3FFu),
                         static_cast<int>((b >> 10) & 0x3FFu));
  const int c2 = absDiff(static_cast<int>((a >> 20) & 0x3FFu),
                         static_cast<int>((b >> 20) & 0x3FFu));
  return c0 <= 96 && c1 <= 96 && c2 <= 96;
}

static void InspectBufferContent(uint64_t bufAddr, uint64_t bufSize,
                                 bool checkMotion, BufferStats &st) {
  st = BufferStats{};
  uint32_t uniq[16] = {};
  uint64_t watchOffs[12] = {};
  uint32_t watchVals[12] = {};
  int watchCount = 0;

  auto samplePoint = [&](uint32_t x, uint32_t y, bool checkNeighbor) {
    const uint64_t off = TiledOffsetProbe(x, y);
    if (off + sizeof(uint32_t) > bufSize) {
      return;
    }
    uint32_t px = 0;
    if (!ReadValue(bufAddr + off, px) || px == 0) {
      return;
    }
    if (st.nonZero == 0) st.px0 = px;
    else if (st.nonZero == 1) st.px1 = px;
    ++st.nonZero;

    if (watchCount < 12) {
      watchOffs[watchCount] = off;
      watchVals[watchCount] = px;
      ++watchCount;
    }
    bool seen = false;
    for (int u = 0; u < st.uniqueCount; ++u) {
      if (uniq[u] == px) {
        seen = true;
        break;
      }
    }
    if (!seen && st.uniqueCount < 16) {
      uniq[st.uniqueCount++] = px;
    }

    const uint32_t top2 = (px >> 30) & 3u;
    const uint32_t top8 = (px >> 24) & 0xFFu;
    if (top8 == 0xFFu) {
      ++st.sdrVotes;
      ++st.alphaOk;
    } else if (top2 == 3u) {
      ++st.hdrVotes;
      ++st.alphaOk;
    }

    if (checkNeighbor) {
      const uint64_t offN = TiledOffsetProbe(x + 1u, y);
      uint32_t pxN = 0;
      if (offN + sizeof(uint32_t) <= bufSize &&
          ReadValue(bufAddr + offN, pxN) && pxN != 0) {
        ++st.pairCount;
        if (PixelsAreSmooth(px, pxN)) {
          ++st.smoothTiled;
        }
      }
    }
  };

  for (uint32_t i = 0; i < 8u; ++i) {
    samplePoint(64u + i * 224u, 64u, true);
  }
  for (uint32_t iy = 0; iy < 6u; ++iy) {
    for (uint32_t ix = 0; ix < 6u; ++ix) {
      samplePoint(240u + ix * 560u, 220u + iy * 300u, ((ix + iy) & 1u) == 0u);
    }
  }

  if (checkMotion && watchCount > 0) {
    usleep(35000);
    for (int wi = 0; wi < watchCount; ++wi) {
      uint32_t px2 = 0;
      if (ReadValue(bufAddr + watchOffs[wi], px2) && px2 != watchVals[wi]) {
        ++st.changedPx;
      }
    }
  }
}

static bool IsVerifiedDisplayBuffer(uint64_t addr, uint64_t checkBytes,
                                    const char *tag, bool strictPixelCheck,
                                    bool allowAllZero) {
  if (!addr || (addr & 0xFFFFULL) != 0 || addr < 0x100000000ULL ||
      addr >= 0x1000000000000ULL) {
    return false;
  }
  int prot = -1;
  if (!HasRwGpuProt(g_target.pid, addr, checkBytes, &prot)) {
    return false;
  }
  uint64_t sOff = 0;
  uint32_t sWord = 0;
  if (HasShaderSignature(g_target.pid, addr, checkBytes, &sOff, &sWord)) {
    static uint64_t s_lastRejected[16] = {};
    static size_t s_rejCount = 0;
    bool seen = false;
    for (size_t i = 0; i < s_rejCount; ++i) {
      if (s_lastRejected[i] == addr) {
        seen = true;
        break;
      }
    }
    if (!seen) {
      if (s_rejCount < 16) s_lastRejected[s_rejCount++] = addr;
      Log("Buffer-Check(%s): 0x%llx ABGELEHNT (Shader-Signatur bei +0x%llx "
          "word=0x%08x prot=0x%x)",
          tag ? tag : "?", static_cast<unsigned long long>(addr),
          static_cast<unsigned long long>(sOff), sWord, prot);
    }
    return false;
  }
  uint32_t ptrHits = 0, pm4Hits = 0;
  if (HasPointerOrPm4Signature(g_target.pid, addr, checkBytes, &ptrHits,
                               &pm4Hits)) {
    static uint64_t s_lastPtrRej[16] = {};
    static size_t s_ptrRejCount = 0;
    bool seen = false;
    for (size_t i = 0; i < s_ptrRejCount; ++i) {
      if (s_lastPtrRej[i] == addr) {
        seen = true;
        break;
      }
    }
    if (!seen) {
      if (s_ptrRejCount < 16) s_lastPtrRej[s_ptrRejCount++] = addr;
      Log("Buffer-Check(%s): 0x%llx ABGELEHNT (Pointer/PM4-Signatur ptrs=%u "
          "pm4=%u prot=0x%x)",
          tag ? tag : "?", static_cast<unsigned long long>(addr), ptrHits,
          pm4Hits, prot);
    }
    return false;
  }

  BufferStats bs{};
  InspectBufferContent(addr, checkBytes, strictPixelCheck, bs);
  bool ok = false;
  if (bs.nonZero == 0) {
    ok = allowAllZero;
  } else if (!strictPixelCheck) {
    ok = (bs.uniqueCount >= 2);
  } else {
    const bool goodAlpha = (bs.alphaOk * 100 >= bs.nonZero * 50);
    const bool goodSmooth =
        (bs.pairCount >= 4) && (bs.smoothTiled * 100 >= bs.pairCount * 40);
    const bool goodLive = (bs.changedPx >= 2) && (bs.smoothTiled > 0);
    ok = (bs.nonZero >= 6) && (bs.uniqueCount >= 3) &&
         (goodAlpha || goodSmooth || goodLive);
  }

  static uint64_t s_lastLogged[24] = {};
  static size_t s_logCount = 0;
  bool seen = false;
  for (size_t i = 0; i < s_logCount; ++i) {
    if (s_lastLogged[i] == addr) {
      seen = true;
      break;
    }
  }
  if (!seen) {
    if (s_logCount < 24) s_lastLogged[s_logCount++] = addr;
    Log("Buffer-Check(%s): 0x%llx %s (prot=0x%x nz=%d uniq=%d alpha=%d "
        "smooth=%d/%d chg=%d px=[%08x,%08x])",
        tag ? tag : "?", static_cast<unsigned long long>(addr),
        ok ? "VERIFIZIERT" : "ABGELEHNT (kein Display-Bild)", prot,
        bs.nonZero, bs.uniqueCount, bs.alphaOk, bs.smoothTiled, bs.pairCount,
        bs.changedPx, bs.px0, bs.px1);
  }
  return ok;
}

struct VmGpuCandidate {
  uint64_t start;
  uint64_t end;
  int32_t prot;
  int32_t mtype;
};

static bool DiscoverDisplayBuffers(uint64_t outBufs[CaveIpc::kMaxBuffers],
                                   uint32_t &outCount) {
  outCount = 0;
  for (uint32_t i = 0; i < CaveIpc::kMaxBuffers; ++i) {
    outBufs[i] = 0;
  }
  if (!IsReady() || !g_target.sharedAddr) {
    return false;
  }
  uint32_t klibH = 0;
  if (!ResolveLibKernel(klibH)) {
    return false;
  }
  const uint64_t fnVq = SymInMod(klibH, "sceKernelVirtualQuery");
  if (!fnVq) {
    return false;
  }

  const ScratchSlots sc = GetScratchSlots();
  static bool s_loggedScan = false;

  VmGpuCandidate cands[32] = {};
  size_t numCands = 0;
  size_t vqTotal = 0;
  int32_t firstRc = 0;
  uint64_t scanAddr = 0x1000000000ULL;
  for (int iter = 0; iter < 512 && scanAddr < 0x3000000000ULL; ++iter) {
    VirtualQueryInfo vq{};
    WriteMem(sc.vqInfo, &vq, sizeof(vq));
    int32_t rc = static_cast<int32_t>(
        Invoker::CallAbs(fnVq, scanAddr, 1ULL /*FIND_NEXT*/, sc.vqInfo,
                         sizeof(vq)));
    if (iter == 0) {
      firstRc = rc;
    }
    if (rc < 0 || !ReadMem(sc.vqInfo, &vq, sizeof(vq))) {
      break;
    }
    if (vq.end <= scanAddr) {
      break;
    }
    ++vqTotal;
    const uint64_t sz = vq.end - vq.start;
    const bool isRwNoExec =
        ((vq.protection & (PROT_READ | PROT_WRITE)) ==
         (PROT_READ | PROT_WRITE)) &&
        ((vq.protection & PROT_EXEC) == 0);
    if (isRwNoExec && sz >= 0x7F8000ULL && numCands < 32) {
      cands[numCands++] = {vq.start, vq.end, vq.protection, vq.memoryType};
    }
    if (!s_loggedScan && isRwNoExec && sz >= 0x7F8000ULL && numCands <= 24) {
      vq.name[sizeof(vq.name) - 1] = '\0';
      Log("VmGpuCand[%zu]: [0x%llx..0x%llx) sz=0x%llx prot=0x%x mtype=%d "
          "name='%s'",
          numCands - 1, static_cast<unsigned long long>(vq.start),
          static_cast<unsigned long long>(vq.end),
          static_cast<unsigned long long>(sz), vq.protection, vq.memoryType,
          vq.name);
    }
    scanAddr = vq.end;
  }

  if (vqTotal == 0) {
    for (uint64_t probe = 0x1000000000ULL; probe < 0x2400000000ULL;) {
      VirtualQueryInfo vq{};
      WriteMem(sc.vqInfo, &vq, sizeof(vq));
      int32_t rc = static_cast<int32_t>(
          Invoker::CallAbs(fnVq, probe, 0ULL, sc.vqInfo, sizeof(vq)));
      if (rc == 0 && ReadMem(sc.vqInfo, &vq, sizeof(vq)) && vq.end > probe) {
        ++vqTotal;
        const uint64_t sz = vq.end - vq.start;
        const bool isRwNoExec =
            ((vq.protection & (PROT_READ | PROT_WRITE)) ==
             (PROT_READ | PROT_WRITE)) &&
            ((vq.protection & PROT_EXEC) == 0);
        if (isRwNoExec && sz >= 0x7F8000ULL && numCands < 32) {
          cands[numCands++] = {vq.start, vq.end, vq.protection, vq.memoryType};
          if (!s_loggedScan && numCands <= 24) {
            vq.name[sizeof(vq.name) - 1] = '\0';
            Log("VmGpuCand[%zu]: [0x%llx..0x%llx) sz=0x%llx prot=0x%x mtype=%d "
                "name='%s'",
                numCands - 1, static_cast<unsigned long long>(vq.start),
                static_cast<unsigned long long>(vq.end),
                static_cast<unsigned long long>(sz), vq.protection,
                vq.memoryType, vq.name);
          }
        }
        probe = (vq.end + 0xFFFFFULL) & ~0xFFFFFULL;
      } else {
        probe += 0x1000000ULL;
      }
    }
  }

  if (!s_loggedScan) {
    s_loggedScan = true;
    Log("VideoDiscovery: VQ-Scan vqRegions=%zu gpuCands=%zu firstRc=0x%x",
        vqTotal, numCands, static_cast<unsigned>(firstRc));
  }

  auto addUnique = [&](uint64_t b) {
    if (outCount >= CaveIpc::kMaxBuffers || !b) {
      return;
    }
    for (uint32_t i = 0; i < outCount; ++i) {
      if (outBufs[i] == b) return;
    }
    outBufs[outCount++] = b;
  };

  auto inVmGpu = [&](uint64_t p, bool *outExact4k = nullptr) -> uint64_t {
    if ((p & 0xFFFFULL) != 0 || p < 0x1000000000ULL ||
        p >= 0x3000000000ULL) {
      return 0;
    }
    for (size_t ci = 0; ci < numCands; ++ci) {
      if (p >= cands[ci].start && p + 0x7F8000ULL <= cands[ci].end) {
        if (outExact4k) {
          const uint64_t rsz = cands[ci].end - cands[ci].start;
          *outExact4k = (rsz >= Offsets::DisplayBufferSize &&
                         (rsz % Offsets::DisplayBufferSize) == 0 &&
                         rsz <= 4ULL * Offsets::DisplayBufferSize);
        }
        return cands[ci].end - p;
      }
    }
    return 0;
  };

  auto probeTableWords = [&](const uint64_t *words, size_t wordCount,
                             size_t maxStride, uint64_t scanBaseOff,
                             const char *srcTag, bool strictSpacing) -> bool {
    for (size_t wi = 0; wi + 1 < wordCount && outCount == 0; ++wi) {
      bool ex0 = false;
      const uint64_t p0 = words[wi];
      const uint64_t rem0 = inVmGpu(p0, &ex0);
      if (!rem0) continue;
      const uint64_t chk0 =
          (rem0 >= Offsets::DisplayBufferSize) ? Offsets::DisplayBufferSize
                                               : rem0;
      for (size_t stride = 1; stride <= maxStride; ++stride) {
        if (wi + stride >= wordCount) break;
        bool ex1 = false;
        const uint64_t p1 = words[wi + stride];
        if (p1 == p0) continue;
        const uint64_t rem1 = inVmGpu(p1, &ex1);
        if (!rem1) continue;
        const uint64_t diff = (p1 > p0) ? (p1 - p0) : (p0 - p1);
        if (strictSpacing && diff != Offsets::DisplayBufferSize &&
            !(ex0 && ex1)) {
          continue;
        }
        const uint64_t chk1 =
            (rem1 >= Offsets::DisplayBufferSize) ? Offsets::DisplayBufferSize
                                                 : rem1;
        if (IsVerifiedDisplayBuffer(p0, chk0, srcTag, false, true) &&
            IsVerifiedDisplayBuffer(p1, chk1, srcTag, false, true)) {
          addUnique(p0);
          addUnique(p1);
          for (size_t extra = 2; extra <= 3 && outCount < CaveIpc::kMaxBuffers;
               ++extra) {
            if (wi + extra * stride >= wordCount) break;
            const uint64_t px = words[wi + extra * stride];
            const uint64_t remX = inVmGpu(px);
            if (remX &&
                IsVerifiedDisplayBuffer(
                    px,
                    (remX >= Offsets::DisplayBufferSize)
                        ? Offsets::DisplayBufferSize
                        : remX,
                    srcTag, false, true)) {
              addUnique(px);
            }
          }
          Log("VideoDiscovery(%s): Tabelle bei +0x%llx stride=%zu "
              "[0]=0x%llx [1]=0x%llx",
              srcTag, static_cast<unsigned long long>(scanBaseOff + wi * 8ULL),
              stride * 8ULL, static_cast<unsigned long long>(p0),
              static_cast<unsigned long long>(p1));
          return true;
        }
      }
    }
    return false;
  };

  // Pass 1A: libSceVideoOut.sprx RW-Segmente (+ 1-Hop Heap-Port-Structs).
  uint32_t voH = 0;
  if (kernel_dynlib_handle(g_target.pid, "libSceVideoOut.sprx", &voH) == 0) {
    static bool s_loggedVo = false;
    if (!s_loggedVo) {
      s_loggedVo = true;
      const uint64_t fnGetBufInfo =
          SymInMod(voH, "sceVideoOutGetBufferInformation");
      if (fnGetBufInfo) {
        uint32_t code[8] = {};
        ReadMem(fnGetBufInfo, code, sizeof(code));
        Log("VideoOutSym: sceVideoOutGetBufferInformation=0x%llx code=%08x "
            "%08x %08x %08x %08x %08x %08x %08x",
            static_cast<unsigned long long>(fnGetBufInfo), code[0], code[1],
            code[2], code[3], code[4], code[5], code[6], code[7]);
      }
    }
    const intptr_t voBaseRaw = kernel_dynlib_mapbase_addr(g_target.pid, voH);
    if (voBaseRaw > 0) {
      uint64_t segAddr = static_cast<uint64_t>(voBaseRaw);
      const uint64_t segLimit = segAddr + 0x1000000ULL;
      uint32_t heapDerefCount = 0;
      for (int s = 0; s < 24 && segAddr < segLimit && outCount < 2; ++s) {
        VirtualQueryInfo vq{};
        WriteMem(sc.vqInfo, &vq, sizeof(vq));
        int32_t rc = static_cast<int32_t>(
            Invoker::CallAbs(fnVq, segAddr, 0ULL, sc.vqInfo, sizeof(vq)));
        if (rc != 0 || !ReadMem(sc.vqInfo, &vq, sizeof(vq)) ||
            vq.end <= segAddr) {
          break;
        }
        const uint64_t sz = vq.end - vq.start;
        if ((vq.protection & (PROT_READ | PROT_WRITE)) ==
                (PROT_READ | PROT_WRITE) &&
            (vq.protection & PROT_EXEC) == 0 && sz >= 64 &&
            sz <= 0x200000ULL) {
          const size_t wordCount = static_cast<size_t>(sz / sizeof(uint64_t));
          uint64_t *words =
              static_cast<uint64_t *>(malloc(wordCount * sizeof(uint64_t)));
          if (words && ReadMem(vq.start, words, wordCount * sizeof(uint64_t))) {
            const uint64_t relOff =
                vq.start - static_cast<uint64_t>(voBaseRaw);
            if (!probeTableWords(words, wordCount, 32, relOff, "vo_tbl", false)) {
              uint64_t heapBuf[64] = {};
              for (size_t wi = 0;
                   wi < wordCount && heapDerefCount < 96 && outCount == 0;
                   ++wi) {
                const uint64_t hp = words[wi];
                if (hp < 0x200000000ULL || hp >= 0x3000000000ULL ||
                    (hp & 0xFULL) != 0ULL) {
                  continue;
                }
                ++heapDerefCount;
                if (HasRwGpuProt(g_target.pid, hp, sizeof(heapBuf)) &&
                    ReadMem(hp, heapBuf, sizeof(heapBuf))) {
                  if (probeTableWords(heapBuf, 64, 16, hp, "vo_heap", false)) {
                    break;
                  }
                }
              }
            }
          }
          free(words);
        }
        segAddr = vq.end;
      }
    }
  }

  // Pass 1B: eboot.bin RW-Segmente (.data/.bss) nach Swapchain-Puffer-Paaren
  // durchsuchen.
  if (outCount < 2 && g_target.ebootBase) {
    uint64_t ebAddr = g_target.ebootBase;
    const uint64_t ebLimit = ebAddr + Offsets::ImageSize;
    static uint64_t s_ebChunk[8192 + 64]; // 64 KB + 512 B Overlap
    for (int s = 0; s < 64 && ebAddr < ebLimit && outCount < 2; ++s) {
      VirtualQueryInfo vq{};
      WriteMem(sc.vqInfo, &vq, sizeof(vq));
      int32_t rc = static_cast<int32_t>(
          Invoker::CallAbs(fnVq, ebAddr, 0ULL, sc.vqInfo, sizeof(vq)));
      if (rc != 0 || !ReadMem(sc.vqInfo, &vq, sizeof(vq)) ||
          vq.end <= ebAddr) {
        break;
      }
      const uint64_t sz = vq.end - vq.start;
      if ((vq.protection & (PROT_READ | PROT_WRITE)) ==
              (PROT_READ | PROT_WRITE) &&
          (vq.protection & PROT_EXEC) == 0 && sz >= 256 &&
          sz <= 0x800000ULL) {
        for (uint64_t off = 0; off < sz && outCount < 2; off += 0x10000ULL) {
          uint64_t rdBytes = sz - off;
          if (rdBytes > sizeof(s_ebChunk)) rdBytes = sizeof(s_ebChunk);
          if (rdBytes < 64) break;
          if (ReadMem(vq.start + off, s_ebChunk, rdBytes)) {
            if (probeTableWords(s_ebChunk, rdBytes / sizeof(uint64_t), 16,
                                (vq.start + off) - g_target.ebootBase,
                                "eboot_tbl", true)) {
              break;
            }
          }
        }
      }
      ebAddr = vq.end;
    }
  }

  // Pass 2: Direkte Suche in passenden GPU-VM-Bereichen (bevorzugt GPU_RW +
  // exakte 4K-Vielfache ohne Shader-Signatur und ohne Alpha=0xFF-Zwang).
  if (outCount < 2) {
    for (int pass = 0; pass < 2 && outCount < 2; ++pass) {
      for (size_t ci = 0; ci < numCands && outCount < CaveIpc::kMaxBuffers;
           ++ci) {
        const uint64_t sz = cands[ci].end - cands[ci].start;
        const bool exact4kMult =
            ((cands[ci].prot & 0x30) == 0x30) &&
            (sz >= Offsets::DisplayBufferSize &&
             (sz % Offsets::DisplayBufferSize) == 0 &&
             sz <= 4ULL * Offsets::DisplayBufferSize);
        if (pass == 0 && !exact4kMult) continue;
        if (pass == 1 && exact4kMult) continue;
        const uint64_t step = (sz >= Offsets::DisplayBufferSize)
                                  ? Offsets::DisplayBufferSize
                                  : sz;
        for (uint64_t off = 0;
             off + step <= sz && off < 4ULL * Offsets::DisplayBufferSize &&
             outCount < CaveIpc::kMaxBuffers;
             off += step) {
          const uint64_t addr = cands[ci].start + off;
          if (IsVerifiedDisplayBuffer(addr, step, "vm_scan", true, false)) {
            addUnique(addr);
          }
        }
      }
    }
  }

  return outCount > 0;
}

static bool InitGpuOverlayBuffer(CaveIpc::SharedState &st) {
  if (st.gpuOverlayGpuVa != 0 && st.gpuDmaEnabled == 1u &&
      st.gpuAllocMethod == 1u) {
    return true;
  }
  if (st.padHookCalls == 0 || !IsReady() || !g_target.sharedAddr) {
    return false;
  }

  constexpr uint64_t kGpuBufAlign = 0x10000ULL;     // 64 KB (Kachel-Ausrichtung)
  constexpr uint64_t kPageAlign = 0x4000ULL;        // 16 KB PS5 Kernel-Seite
  constexpr uint64_t kPhysSearchMax = 0x7FFFFFFFFFFFFFFFULL;
  constexpr uint32_t kProtCpuGpuRw = 0x33u;         // CPU_RW (0x03) | GPU_RW (0x30)
  constexpr uint32_t kMapFixed = 0x10u;             // ORBIS_MAP_FIXED

  uint32_t klibH = 0;
  if (!ResolveLibKernel(klibH)) {
    Log("GPU-Puffer: libkernel Handle nicht gefunden");
    WriteValue<int32_t>(g_target.sharedAddr +
                            offsetof(CaveIpc::SharedState, gpuAllocError),
                        -1);
    return false;
  }

  const uint64_t fnGetDmemSize = SymInMod(klibH, "sceKernelGetDirectMemorySize");
  const uint64_t fnAvailDmem =
      SymInMod(klibH, "sceKernelAvailableDirectMemorySize");
  const uint64_t fnAllocDmem = SymInMod(klibH, "sceKernelAllocateDirectMemory");
  const uint64_t fnAllocMainDmem =
      SymInMod(klibH, "sceKernelAllocateMainDirectMemory");
  const uint64_t fnReleaseDmem =
      SymInMod(klibH, "sceKernelReleaseDirectMemory");
  const uint64_t fnMapDmem = SymInMod(klibH, "sceKernelMapDirectMemory");
  const uint64_t fnReserveRange =
      SymInMod(klibH, "sceKernelReserveVirtualRange");
  const uint64_t fnMunmap = SymInMod(klibH, "sceKernelMunmap");
  const uint64_t fnAvailFlex =
      SymInMod(klibH, "sceKernelAvailableFlexibleMemorySize");
  const uint64_t fnCfgFlex =
      SymInMod(klibH, "sceKernelConfiguredFlexibleMemorySize");

  const ScratchSlots sc = GetScratchSlots();
  const uint64_t physPtrSlot =
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuPhysAddr);
  const uint64_t vaPtrSlot =
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuOverlayGpuVa);

  uint64_t dmemSize = fnGetDmemSize ? Invoker::CallAbs(fnGetDmemSize) : 0;

  uint64_t availDmemStart = 0, availDmemSize = 0;
  int32_t rcAvailDmem = -1;
  if (fnAvailDmem && dmemSize > 0) {
    WriteValue<uint64_t>(sc.availStart, 0);
    WriteValue<uint64_t>(sc.availSize, 0);
    rcAvailDmem = static_cast<int32_t>(
        Invoker::CallAbs(fnAvailDmem, 0, dmemSize, kGpuBufAlign, sc.availStart,
                         sc.availSize));
    ReadValue(sc.availStart, availDmemStart);
    ReadValue(sc.availSize, availDmemSize);
  }

  uint64_t availMaxStart = 0, availMaxSize = 0;
  int32_t rcAvailMax = -1;
  if (fnAvailDmem) {
    WriteValue<uint64_t>(sc.availStart, 0);
    WriteValue<uint64_t>(sc.availSize, 0);
    rcAvailMax = static_cast<int32_t>(
        Invoker::CallAbs(fnAvailDmem, 0, kPhysSearchMax, kPageAlign,
                         sc.availStart, sc.availSize));
    ReadValue(sc.availStart, availMaxStart);
    ReadValue(sc.availSize, availMaxSize);
  }

  uint64_t flexFree = 0, flexCfg = 0;
  if (fnAvailFlex) {
    WriteValue<uint64_t>(sc.flexFree, 0);
    if (Invoker::CallAbs(fnAvailFlex, sc.flexFree) == 0) {
      ReadValue(sc.flexFree, flexFree);
    }
  }
  if (fnCfgFlex) {
    WriteValue<uint64_t>(sc.flexCfg, 0);
    if (Invoker::CallAbs(fnCfgFlex, sc.flexCfg) == 0) {
      ReadValue(sc.flexCfg, flexCfg);
    }
  }

  Log("GPU-MemProbe: dmemTotal=0x%llx avail(dmem/64K)=rc=0x%x(phys=0x%llx,sz=0x%llx) "
      "avail(max/16K)=rc=0x%x(phys=0x%llx,sz=0x%llx) flexFree=0x%llx/0x%llx",
      static_cast<unsigned long long>(dmemSize),
      static_cast<unsigned>(rcAvailDmem),
      static_cast<unsigned long long>(availDmemStart),
      static_cast<unsigned long long>(availDmemSize),
      static_cast<unsigned>(rcAvailMax),
      static_cast<unsigned long long>(availMaxStart),
      static_cast<unsigned long long>(availMaxSize),
      static_cast<unsigned long long>(flexFree),
      static_cast<unsigned long long>(flexCfg));

  struct RenderTierSpec {
    uint32_t tier;
    uint32_t tilesW;
    uint32_t tilesH;
    uint32_t maxRows;
    uint64_t bytes;
    const char *name;
  };
  static const RenderTierSpec kTiers[] = {
      {0, 8, 5, 8, 0x280000ULL, "1024x640 (2.5MB)"},
      {1, 5, 3, 8, 0x0F0000ULL, "640x384 (960KB)"},
      {2, 4, 2, 6, 0x080000ULL, "512x256 (512KB)"},
      {3, 4, 1, 5, 0x040000ULL, "512x128 (256KB)"},
  };

  uint64_t vaOut = 0;
  uint64_t physOut = 0;
  uint32_t method = 0;
  int32_t lastErr = 0;
  int32_t winType = -1;
  const char *winTag = "";
  RenderTierSpec winTier = kTiers[0];

  auto verifyAndAccept = [&](uint64_t candidateVa, uint64_t checkBytes,
                             int32_t &outProt) -> bool {
    outProt = -1;
    if (!HasRwGpuProt(g_target.pid, candidateVa, checkBytes, &outProt)) {
      return false;
    }
    return (outProt & 0x33) == 0x33;
  };

  auto trySingleDirect = [&](const char *tag, bool useMainApi,
                             uint64_t searchEnd, uint64_t allocBytes,
                             uint64_t align, int32_t memType) -> bool {
    if ((useMainApi && !fnAllocMainDmem) || (!useMainApi && !fnAllocDmem) ||
        !fnMapDmem) {
      return false;
    }
    WriteValue<uint64_t>(physPtrSlot, 0);
    WriteValue<uint64_t>(vaPtrSlot, 0);

    int32_t rcAlloc = 0;
    if (useMainApi) {
      rcAlloc = static_cast<int32_t>(
          Invoker::CallAbs(fnAllocMainDmem, allocBytes, align,
                           static_cast<uint64_t>(memType), physPtrSlot));
    } else {
      rcAlloc = static_cast<int32_t>(
          Invoker::CallAbs(fnAllocDmem, 0, searchEnd, allocBytes, align,
                           static_cast<uint64_t>(memType), physPtrSlot));
    }

    uint64_t pOut = 0;
    if (rcAlloc != 0 || !ReadValue(physPtrSlot, pOut)) {
      lastErr = rcAlloc ? rcAlloc : -3;
      Log("GPU-DM[%s]: len=0x%llx align=0x%llx type=%d end=0x%llx -> alloc rc=0x%x",
          tag, static_cast<unsigned long long>(allocBytes),
          static_cast<unsigned long long>(align), memType,
          static_cast<unsigned long long>(useMainApi ? 0ULL : searchEnd),
          static_cast<unsigned>(lastErr));
      return false;
    }

    int32_t rcMap = static_cast<int32_t>(Invoker::CallAbs(
        fnMapDmem, vaPtrSlot, allocBytes, kProtCpuGpuRw, 0, pOut, align));
    uint64_t vOut = 0;
    if (rcMap != 0 || !ReadValue(vaPtrSlot, vOut) || vOut == 0) {
      lastErr = rcMap ? rcMap : -2;
      Log("GPU-DM[%s]: phys=0x%llx -> map rc=0x%x", tag,
          static_cast<unsigned long long>(pOut), static_cast<unsigned>(lastErr));
      if (fnReleaseDmem) {
        Invoker::CallAbs(fnReleaseDmem, pOut, allocBytes);
      }
      WriteValue<uint64_t>(physPtrSlot, 0);
      WriteValue<uint64_t>(vaPtrSlot, 0);
      return false;
    }

    int prot = -1;
    if (!verifyAndAccept(vOut, allocBytes, prot)) {
      lastErr = -6;
      Log("GPU-DM[%s]: va=0x%llx ungueltige prot=0x%x (erwartet 0x33)", tag,
          static_cast<unsigned long long>(vOut), prot);
      if (fnMunmap) {
        Invoker::CallAbs(fnMunmap, vOut, allocBytes);
      }
      if (fnReleaseDmem) {
        Invoker::CallAbs(fnReleaseDmem, pOut, allocBytes);
      }
      WriteValue<uint64_t>(physPtrSlot, 0);
      WriteValue<uint64_t>(vaPtrSlot, 0);
      return false;
    }

    vaOut = vOut;
    physOut = pOut;
    winType = memType;
    winTag = tag;
    method = 1;
    lastErr = 0;
    return true;
  };

  auto tryChunkedDirect = [&](uint64_t totalBytes, int32_t &outFailedTotalMax)
      -> bool {
    outFailedTotalMax = 0;
    if (!fnAllocDmem || !fnMapDmem || !fnReserveRange || !fnReleaseDmem ||
        !fnMunmap || availMaxSize < 0x10000ULL) {
      return false;
    }
    constexpr uint64_t kChunkSizes[] = {0x80000ULL, 0x40000ULL, 0x10000ULL};
    constexpr int32_t kMemTypes[] = {3, 12, 0};

    for (uint64_t chunkSz : kChunkSizes) {
      if (chunkSz > availMaxSize || chunkSz > totalBytes) {
        continue;
      }
      const uint32_t numChunks = static_cast<uint32_t>(totalBytes / chunkSz);
      if (numChunks <= 1u || numChunks > 40u ||
          static_cast<uint64_t>(numChunks) * chunkSz != totalBytes) {
        continue;
      }
      for (int32_t mtype : kMemTypes) {
        WriteValue<uint64_t>(sc.tmpVa, 0);
        int32_t rcRes = static_cast<int32_t>(Invoker::CallAbs(
            fnReserveRange, sc.tmpVa, totalBytes, 0, kGpuBufAlign));
        uint64_t baseVa = 0;
        if (rcRes != 0 || !ReadValue(sc.tmpVa, baseVa) || baseVa == 0) {
          Log("GPU-DM[chunk_0x%llx_t%d]: ReserveVirtualRange rc=0x%x",
              static_cast<unsigned long long>(chunkSz), mtype,
              static_cast<unsigned>(rcRes));
          break;
        }

        uint64_t physChunks[40] = {};
        uint32_t allocDone = 0;
        bool failed = false;
        int32_t failRc = 0;
        for (uint32_t ci = 0; ci < numChunks; ++ci) {
          WriteValue<uint64_t>(sc.tmpPhys, 0);
          int32_t rcA = static_cast<int32_t>(Invoker::CallAbs(
              fnAllocDmem, 0, kPhysSearchMax, chunkSz, kPageAlign,
              static_cast<uint64_t>(mtype), sc.tmpPhys));
          uint64_t cPhys = 0;
          if (rcA != 0 || !ReadValue(sc.tmpPhys, cPhys)) {
            failRc = rcA ? rcA : -3;
            failed = true;
            break;
          }
          physChunks[allocDone++] = cPhys;

          uint64_t targetVa = baseVa + static_cast<uint64_t>(ci) * chunkSz;
          WriteValue<uint64_t>(sc.tmpVa, targetVa);
          int32_t rcM = static_cast<int32_t>(
              Invoker::CallAbs(fnMapDmem, sc.tmpVa, chunkSz, kProtCpuGpuRw,
                               kMapFixed, cPhys, kPageAlign));
          uint64_t gotVa = 0;
          if (rcM != 0 || !ReadValue(sc.tmpVa, gotVa) || gotVa != targetVa) {
            failRc = rcM ? rcM : -2;
            failed = true;
            break;
          }
        }

        int prot = -1;
        if (!failed && verifyAndAccept(baseVa, totalBytes, prot)) {
          vaOut = baseVa;
          physOut = physChunks[0];
          winType = mtype;
          winTag = "chunked_stitched";
          method = 1;
          lastErr = 0;
          Log("GPU-DM[chunked] OK: chunks=%ux0x%llx type=%d va=0x%llx "
              "phys0=0x%llx prot=0x%x",
              numChunks, static_cast<unsigned long long>(chunkSz), mtype,
              static_cast<unsigned long long>(vaOut),
              static_cast<unsigned long long>(physOut), prot);
          return true;
        }

        lastErr = failRc ? failRc : -6;
        Log("GPU-DM[chunk_0x%llx_t%d]: Abbruch bei Chunk %u/%u (total=0x%llx) rc=0x%x",
            static_cast<unsigned long long>(chunkSz), mtype, allocDone,
            numChunks, static_cast<unsigned long long>(totalBytes),
            static_cast<unsigned>(lastErr));
        Invoker::CallAbs(fnMunmap, baseVa, totalBytes);
        for (uint32_t ci = 0; ci < allocDone; ++ci) {
          Invoker::CallAbs(fnReleaseDmem, physChunks[ci], chunkSz);
        }
        if (chunkSz == 0x10000ULL && failRc == static_cast<int32_t>(0x80020023u)) {
          outFailedTotalMax = static_cast<int32_t>(allocDone * chunkSz);
          return false;
        }
      }
    }
    return false;
  };

  uint64_t knownMaxFreeDmem = kPhysSearchMax;
  for (const auto &t : kTiers) {
    if (t.bytes > knownMaxFreeDmem) {
      Log("GPU-DM: ueberspringe Tier %u (%s) wegen bekanntem Free-Limit 0x%llx",
          t.tier, t.name, static_cast<unsigned long long>(knownMaxFreeDmem));
      continue;
    }

    const bool canFitContig =
        (rcAvailMax != 0) || (availMaxSize >= t.bytes);
    if (canFitContig) {
      struct DmParam {
        const char *tag;
        bool useMain;
        uint64_t searchEnd;
        uint64_t len;
        uint64_t align;
        int32_t memType;
      };
      const DmParam params[] = {
          {"garlic_dmem_64k", false, dmemSize, t.bytes, kGpuBufAlign, 3},
          {"garlic_max_64k", false, kPhysSearchMax, t.bytes, kGpuBufAlign, 3},
          {"garlic_max_16k", false, kPhysSearchMax, t.bytes, kPageAlign, 3},
          {"main_garlic_64k", true, 0ULL, t.bytes, kGpuBufAlign, 3},
          {"type12_max_16k", false, kPhysSearchMax, t.bytes, kPageAlign, 12},
          {"onion_max_16k", false, kPhysSearchMax, t.bytes, kPageAlign, 0},
          {"main_type12_16k", true, 0ULL, t.bytes, kPageAlign, 12},
          {"main_onion_16k", true, 0ULL, t.bytes, kPageAlign, 0},
      };
      for (const auto &p : params) {
        if (!p.useMain && p.searchEnd < p.len) {
          continue;
        }
        if (trySingleDirect(p.tag, p.useMain, p.searchEnd, p.len, p.align,
                            p.memType)) {
          winTier = t;
          break;
        }
      }
      if (method == 1) {
        break;
      }
      // Falls Tier 1 (0xF0000 = 960 KB) nicht als krumme Groesse allokiert
      // werden konnte, teste 1.0 MB Zweierpotenz (0x100000) fuer Tier 1.
      if (t.tier == 1 && availMaxSize >= 0x100000ULL &&
          (trySingleDirect("garlic_1m_64k", false, kPhysSearchMax, 0x100000ULL,
                           kGpuBufAlign, 3) ||
           trySingleDirect("type12_1m_16k", false, kPhysSearchMax, 0x100000ULL,
                           kPageAlign, 12))) {
        winTier = t;
        break;
      }
    } else if (t.tier == 0) {
      // Ein einzelner Log-Eintrag fuer den Vollpuffer 0x280000 bei 0x80020023
      if (trySingleDirect("garlic_max_64k", false, kPhysSearchMax, t.bytes,
                          kGpuBufAlign, 3)) {
        winTier = t;
        break;
      }
    }

    int32_t observedMaxFree = 0;
    if (tryChunkedDirect(t.bytes, observedMaxFree)) {
      winTier = t;
      break;
    }
    if (observedMaxFree > 0 &&
        static_cast<uint64_t>(observedMaxFree) < knownMaxFreeDmem) {
      knownMaxFreeDmem = static_cast<uint64_t>(observedMaxFree);
    }
  }

  if (method == 1 && vaOut != 0) {
    int prot = -1;
    bool ok = verifyAndAccept(vaOut, winTier.bytes, prot);
    // Reihenfolge entscheidend: Geometrie + VA vor gpuDmaEnabled=1 schreiben!
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuRenderTier),
        winTier.tier);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuTilesW),
        winTier.tilesW);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuTilesH),
        winTier.tilesH);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuMaxRows),
        winTier.maxRows);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuRenderedSeq),
        0u);
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, gpuAllocMethod),
               method);
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, gpuAllocError),
               static_cast<int32_t>(0));
    WriteValue(physPtrSlot, physOut);
    WriteValue(vaPtrSlot, vaOut);
    WriteValue<uint32_t>(g_target.sharedAddr +
                             offsetof(CaveIpc::SharedState, gpuDmaEnabled),
                         ok ? 1u : 0u);
    st.gpuRenderTier = winTier.tier;
    st.gpuTilesW = winTier.tilesW;
    st.gpuTilesH = winTier.tilesH;
    st.gpuMaxRows = winTier.maxRows;
    st.gpuOverlayGpuVa = vaOut;
    st.gpuPhysAddr = physOut;
    st.gpuAllocMethod = method;
    st.gpuDmaEnabled = ok ? 1u : 0u;
    Log("GPU-Overlay-Puffer bereit: Pfad=DirectMemory-GPU-DCB [%s] "
        "tier=%u(%s) tiles=%ux%u maxRows=%u method=%u type=%d va=0x%llx "
        "phys=0x%llx size=0x%llx prot=0x%x gpuDmaOk=%u",
        winTag, winTier.tier, winTier.name, winTier.tilesW, winTier.tilesH,
        winTier.maxRows, method, winType,
        static_cast<unsigned long long>(vaOut),
        static_cast<unsigned long long>(physOut),
        static_cast<unsigned long long>(winTier.bytes), prot, ok ? 1u : 0u);
    return ok;
  }

  // Fallback-Pfad falls DirectMemory komplett erschoepft ist:
  // Bounds-geprueftes kompaktes CPU-Overlay (512x256, Tier 2) auf verifizierte
  // Framebuffer-Ziele ohne DCB-Writes und ohne VA=0-Zugriffe.
  bool hasValidFb = false;
  for (uint32_t i = 0; i < CaveIpc::kMaxBuffers; ++i) {
    if (st.activeBuffers[i] && st.activeWritable[i] &&
        IsBufferWritable(g_target.pid, st.activeBuffers[i])) {
      hasValidFb = true;
      break;
    }
  }
  const int32_t finalErr = lastErr ? lastErr : -5;
  WriteValue<uint64_t>(physPtrSlot, 0);
  WriteValue<uint64_t>(vaPtrSlot, 0);
  WriteValue<uint32_t>(
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuDmaEnabled), 0u);
  WriteValue<int32_t>(
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuAllocError),
      finalErr);

  if (hasValidFb) {
    const RenderTierSpec &fbTier = kTiers[2]; // 512x256 (4x2), maxRows=6
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuRenderTier),
        fbTier.tier);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuTilesW),
        fbTier.tilesW);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuTilesH),
        fbTier.tilesH);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuMaxRows),
        fbTier.maxRows);
    WriteValue<uint32_t>(
        g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuAllocMethod),
        3u);
    st.gpuRenderTier = fbTier.tier;
    st.gpuTilesW = fbTier.tilesW;
    st.gpuTilesH = fbTier.tilesH;
    st.gpuMaxRows = fbTier.maxRows;
    st.gpuAllocMethod = 3u;
    st.gpuDmaEnabled = 0u;
    st.gpuAllocError = finalErr;
    Log("GPU-Overlay-Fallback aktiv: Pfad=Safe-CPU-Fallback (method=3) "
        "tier=%u(%s) maxRows=%u, Grund=DirectMemory voll belegt "
        "(lastRc=0x%x availMax=0x%llx) -- keine DCB-Writes, VA=0-geschuetzt",
        fbTier.tier, fbTier.name, fbTier.maxRows,
        static_cast<unsigned>(finalErr),
        static_cast<unsigned long long>(availMaxSize));
    return true;
  }

  WriteValue<uint32_t>(
      g_target.sharedAddr + offsetof(CaveIpc::SharedState, gpuAllocMethod), 0u);
  Log("GPU-Overlay-Puffer Allokation fehlgeschlagen (lastRc=0x%x, "
      "availMax=0x%llx, kein validierter FB) -> Overlay deaktiviert",
      static_cast<unsigned>(finalErr),
      static_cast<unsigned long long>(availMaxSize));
  return false;
}

bool SyncVideoBuffers() {
  CaveIpc::SharedState st{};
  if (!ReadShared(st)) {
    return false;
  }

  uint64_t newBufs[CaveIpc::kMaxBuffers] = {};
  uint8_t newWritable[CaveIpc::kMaxBuffers] = {};

  if (st.registeredBuffers[0] != 0) {
    for (int i = 0; i < CaveIpc::kMaxBuffers; ++i) {
      uint64_t c = st.registeredBuffers[i];
      if (c && IsBufferWritable(g_target.pid, c)) {
        newBufs[i] = c;
        newWritable[i] = 1;
      }
    }
  } else if (st.activeBuffers[0] && st.activeWritable[0] &&
             st.activeBuffers[1] && st.activeWritable[1] &&
             IsBufferWritable(g_target.pid, st.activeBuffers[0]) &&
             IsBufferWritable(g_target.pid, st.activeBuffers[1])) {
    for (int i = 0; i < CaveIpc::kMaxBuffers; ++i) {
      uint64_t c = st.activeBuffers[i];
      if (c && IsBufferWritable(g_target.pid, c)) {
        newBufs[i] = c;
        newWritable[i] = 1;
      }
    }
  } else if (IsVerifiedDisplayBuffer(Offsets::KnownBuffer0,
                                     Offsets::DisplayBufferSize, "known0",
                                     true, false) &&
             IsVerifiedDisplayBuffer(Offsets::KnownBuffer1,
                                     Offsets::DisplayBufferSize, "known1",
                                     true, false)) {
    newBufs[0] = Offsets::KnownBuffer0;
    newWritable[0] = 1;
    newBufs[1] = Offsets::KnownBuffer1;
    newWritable[1] = 1;
    if (st.maxFlipIndex >= 2) {
      uint64_t extra = Offsets::KnownBuffer1 + Offsets::DisplayBufferSize;
      if (IsVerifiedDisplayBuffer(extra, Offsets::DisplayBufferSize, "known2",
                                  true, false)) {
        newBufs[2] = extra;
        newWritable[2] = 1;
      }
    }
  } else if (st.padHookCalls > 0) {
    uint64_t discBufs[CaveIpc::kMaxBuffers] = {};
    uint32_t discCount = 0;
    if (DiscoverDisplayBuffers(discBufs, discCount) && discCount > 0) {
      for (uint32_t i = 0; i < discCount && i < CaveIpc::kMaxBuffers; ++i) {
        newBufs[i] = discBufs[i];
        newWritable[i] = 1;
      }
    }
  }

  bool changed = false;
  uint32_t activeCount = 0;
  for (int i = 0; i < CaveIpc::kMaxBuffers; ++i) {
    if (newBufs[i] && newWritable[i]) {
      activeCount = static_cast<uint32_t>(i + 1);
    }
    if (newBufs[i] != st.activeBuffers[i] ||
        newWritable[i] != st.activeWritable[i]) {
      st.activeBuffers[i] = newBufs[i];
      st.activeWritable[i] = newWritable[i];
      changed = true;
    }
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
    st.numActiveBuffers = activeCount;
    WriteValue(g_target.sharedAddr +
                   offsetof(CaveIpc::SharedState, numActiveBuffers),
               activeCount);
  }

  if (st.gpuOverlayGpuVa == 0 && st.gpuAllocError == 0 && st.padHookCalls > 0) {
    InitGpuOverlayBuffer(st);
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
  const char *pathName =
      (st.gpuAllocMethod == 1u && st.gpuDmaEnabled == 1u)
          ? "DirectMemory-GPU-DCB"
          : (st.gpuAllocMethod == 3u ? "Safe-CPU-Fallback" : "Inaktiv");
  Log("GpuDma(%s): pfad=%s tier=%u tiles=%ux%u maxRows=%u enabled=%u "
      "method=%u err=0x%x va=0x%llx phys=0x%llx targetFb=0x%llx seq=%u/%u "
      "frames=%u dropped=%u dropReason=%u cursor=0x%llx endBound=0x%llx",
      tag ? tag : "?", pathName, st.gpuRenderTier, st.gpuTilesW, st.gpuTilesH,
      st.gpuMaxRows, st.gpuDmaEnabled, st.gpuAllocMethod,
      static_cast<unsigned>(st.gpuAllocError),
      static_cast<unsigned long long>(st.gpuOverlayGpuVa),
      static_cast<unsigned long long>(st.gpuPhysAddr),
      static_cast<unsigned long long>(st.gpuLastTargetFb), st.gpuRenderedSeq,
      st.snapshotSeq, st.gpuDmaFrames, st.gpuDmaDropped, st.gpuLastDropReason,
      static_cast<unsigned long long>(st.gpuLastDcbCursor),
      static_cast<unsigned long long>(st.gpuLastDcbEndBound));

  if (st.gpuLastDropReason != 0) {
    static const char *const kDropDesc[] = {
        "OK",
        "GPU-DMA deaktiviert / kein method=1 Puffer",
        "ungueltiger DCB-Cursor (+0x10) oder startPtr",
        "zu wenig DCB-Ring-Headroom vor SetFlip",
        "kein gueltiger/beschreibbarer Swapchain-Framebuffer",
        "GPU-Quell-VA ungueltig (kein DirectMemory / nicht aligned)",
        "Framebuffer-Ziel-VA ungueltig (0 / <4GB / nicht aligned)",
        "DCB-Objekt-Pointer ungueltig",
    };
    const uint32_t r = st.gpuLastDropReason;
    const char *desc = (r < sizeof(kDropDesc) / sizeof(kDropDesc[0]))
                           ? kDropDesc[r]
                           : "unbekannt";
    Log("GpuDma(%s): DROP%u - %s", tag ? tag : "?", r, desc);
  }

  const bool isFirstOpen = tag && strcmp(tag, "first_open") == 0;
  const bool isPostOpen = tag && strcmp(tag, "post_open") == 0;
  if (isFirstOpen && st.padHookCalls > 0 && IsReady()) {
    uint32_t klibH = 0;
    if (ResolveLibKernel(klibH)) {
      const uint64_t fnVq = SymInMod(klibH, "sceKernelVirtualQuery");
      if (fnVq) {
        const ScratchSlots sc = GetScratchSlots();
        for (int bi = 0; bi < 2; ++bi) {
          uint64_t b = st.activeBuffers[bi];
          if (!b) continue;
          VirtualQueryInfo vq{};
          WriteMem(sc.vqInfo, &vq, sizeof(vq));
          int32_t rcVq = static_cast<int32_t>(
              Invoker::CallAbs(fnVq, b, 0, sc.vqInfo, sizeof(vq)));
          ReadMem(sc.vqInfo, &vq, sizeof(vq));
          vq.name[sizeof(vq.name) - 1] = '\0';
          Log("BufVQ(%s, %d): addr=0x%llx rc=0x%x [0x%llx..0x%llx) "
              "prot=0x%x mtype=%d flags=0x%x name='%s'",
              tag, bi, static_cast<unsigned long long>(b),
              static_cast<unsigned>(rcVq),
              static_cast<unsigned long long>(vq.start),
              static_cast<unsigned long long>(vq.end), vq.protection,
              vq.memoryType, static_cast<unsigned>(vq.flags), vq.name);
        }
      }
    }
  }
  if (!isPostOpen && st.lastDcbPtr > 0x10000000ULL) {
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
