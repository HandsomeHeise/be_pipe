#include "driver/hooks/hooks.h"
#include "driver/driver.h"
#include "hde/hde64.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" NTSTATUS MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress,
                                        PEPROCESS TargetProcess, PVOID TargetAddress,
                                        SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode,
                                        PSIZE_T ReturnSize);
extern "C" NTSTATUS ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                  POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId);

// ---------------------------------------------------------------------------
// Observation pass 2 (crash-safe): find the "Test-Signing" string inside the
// BEService.exe process and log RIP-relative xrefs to it. No patching yet.
// - NO KeStackAttachProcess (crash suspect #1)
// - reads via MmCopyVirtualMemory directly against the target EPROCESS
// - region walk via ZwQueryVirtualMemory on an opened process handle
// ---------------------------------------------------------------------------

static PEPROCESS g_be_process = nullptr;
static volatile LONG g_unloading = 0;
static volatile LONG g_scan_done = 0;

typedef struct _BE_SYSTEM_PROCESS_INFORMATION {
  ULONG NextEntryOffset;
  ULONG NumberOfThreads;
  LARGE_INTEGER WorkingSetPrivateSize;
  ULONG HardFaultCount;
  ULONG NumberOfThreadsHighWatermark;
  ULONGLONG CycleTime;
  LARGE_INTEGER CreateTime;
  LARGE_INTEGER UserTime;
  LARGE_INTEGER KernelTime;
  UNICODE_STRING ImageName;
  LONG BasePriority;
  HANDLE UniqueProcessId;
} BE_SYSTEM_PROCESS_INFORMATION;

#define SCAN_CHUNK 0x8000
#define MAX_SCAN_BYTES (512ULL * 1024 * 1024)

static NTSTATUS read_target(PEPROCESS target, PVOID addr, PVOID out, SIZE_T len) {
  SIZE_T done = 0;
  return MmCopyVirtualMemory(target, addr, PsGetCurrentProcess(), out, len, UserMode, &done);
}

static PEPROCESS find_beservice_eprocess(HANDLE* out_pid) {
  *out_pid = nullptr;
  ULONG size = 0;
  g_driver.ZwQuerySystemInformation(57, nullptr, 0, &size);
  if (size == 0)
    return nullptr;
  PVOID buf = ExAllocatePoolWithTag(NonPagedPool, size, (ULONG)'BEBE');
  if (!buf)
    return nullptr;
  PEPROCESS found = nullptr;
  if (NT_SUCCESS(g_driver.ZwQuerySystemInformation(57, buf, size, &size))) {
    ULONG64 off = 0;
    while (true) {
      BE_SYSTEM_PROCESS_INFORMATION* spi = (BE_SYSTEM_PROCESS_INFORMATION*)((PUCHAR)buf + off);
      if (spi->ImageName.Buffer && spi->ImageName.Length >= 18 &&
          wcsstr(spi->ImageName.Buffer, L"BEService")) {
        if (NT_SUCCESS(PsLookupProcessByProcessId(spi->UniqueProcessId, &found))) {
          *out_pid = spi->UniqueProcessId;
          break;
        }
      }
      if (spi->NextEntryOffset == 0)
        break;
      off += spi->NextEntryOffset;
    }
  }
  ExFreePoolWithTag(buf, (ULONG)'BEBE');
  return found;
}

static bool scan_beservice() {
  HANDLE pid = nullptr;
  PEPROCESS target = find_beservice_eprocess(&pid);
  if (!target) {
    return false;
  }

  // Open a query handle to the target for ZwQueryVirtualMemory.
  HANDLE proc_handle = nullptr;
  OBJECT_ATTRIBUTES oa;
  CLIENT_ID cid;
  InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
  cid.UniqueProcess = pid;
  cid.UniqueThread = nullptr;
  if (!NT_SUCCESS(ZwOpenProcess(&proc_handle, 0x0400 /*PROCESS_QUERY_INFORMATION*/, &oa, &cid)))
    proc_handle = nullptr;

  LOG("[be_pipe] BEService found (pid=%p), scanning (no attach)\n", pid);

  __try {
    // 1) find the string "Test-Signing"
    const CHAR needle[] = "Test-Signing";
    const ULONG needle_len = sizeof(needle) - 1;
    ULONG64 string_va = 0;

    ULONG64 base = 0x10000;
    ULONG64 scanned = 0;
    UCHAR chunk[SCAN_CHUNK];

    while (base < 0x00007FFFFFFF0000ULL && scanned < MAX_SCAN_BYTES && !string_va && !g_unloading) {
      MEMORY_BASIC_INFORMATION mbi;
      SIZE_T returned = 0;
      HANDLE qh = proc_handle ? proc_handle : ZwCurrentProcess();
      if (!NT_SUCCESS(g_driver.ZwQueryVirtualMemory(qh, (PVOID)base,
                                                    MemoryBasicInformation, &mbi, sizeof(mbi), &returned)))
        break;
      if (mbi.RegionSize == 0)
        break;

      bool readable = (mbi.State == MEM_COMMIT) &&
          (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                          PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
      if (readable) {
        ULONG64 len = mbi.RegionSize;
        if (scanned + len > MAX_SCAN_BYTES)
          len = MAX_SCAN_BYTES - scanned;
        for (ULONG64 off = 0; off < len && !string_va && !g_unloading; off += SCAN_CHUNK) {
          ULONG step = (ULONG)((len - off) < SCAN_CHUNK ? (len - off) : SCAN_CHUNK);
          if (NT_SUCCESS(read_target(target, (PVOID)(base + off), chunk, step))) {
            for (ULONG i = 0; i + needle_len <= step; i++) {
              if (RtlCompareMemory(chunk + i, needle, needle_len) == needle_len) {
                string_va = base + off + i;
                break;
              }
            }
          }
        }
        scanned += len;
      }
      base += mbi.RegionSize;
    }

    if (!string_va) {
      LOG("[be_pipe] string NOT found (unpacked later?)\n");
      if (proc_handle) ZwClose(proc_handle);
      ObDereferenceObject(target);
      return false;
    }
    LOG("[be_pipe] string found at VA 0x%llX\n", string_va);

    // 2) find RIP-relative xrefs to the string
    ULONG hits = 0;
    base = 0x10000;
    scanned = 0;
    while (base < 0x00007FFFFFFF0000ULL && scanned < MAX_SCAN_BYTES && hits < 16 && !g_unloading) {
      MEMORY_BASIC_INFORMATION mbi;
      SIZE_T returned = 0;
      HANDLE qh = proc_handle ? proc_handle : ZwCurrentProcess();
      if (!NT_SUCCESS(g_driver.ZwQueryVirtualMemory(qh, (PVOID)base,
                                                    MemoryBasicInformation, &mbi, sizeof(mbi), &returned)))
        break;
      if (mbi.RegionSize == 0)
        break;

      bool executable = (mbi.State == MEM_COMMIT) &&
          (mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
      if (executable) {
        ULONG64 len = mbi.RegionSize;
        if (scanned + len > MAX_SCAN_BYTES)
          len = MAX_SCAN_BYTES - scanned;
        for (ULONG64 off = 0; off < len && hits < 16 && !g_unloading; off += SCAN_CHUNK) {
          ULONG step = (ULONG)((len - off) < SCAN_CHUNK ? (len - off) : SCAN_CHUNK);
          if (!NT_SUCCESS(read_target(target, (PVOID)(base + off), chunk, step)))
            continue;
          for (ULONG i = 0; i + 8 <= step; i++) {
            hde64s hs;
            if (hde64_disasm(chunk + i, &hs) == 0)
              continue;
            if (hs.flags & F_ERROR)
              continue;
            if ((hs.opcode == 0x8D || hs.opcode == 0x8B) && (hs.modrm_mod == 0) && (hs.modrm_rm == 5)) {
              if (hs.flags & F_DISP32) {
                ULONG64 insn_va = base + off + i;
                ULONG64 tgt = insn_va + hs.len + (LONG64)(LONG32)hs.disp.disp32;
                if (tgt == string_va) {
                  LOG("[be_pipe] xref at 0x%llX: %s r64,[rip+disp32] (len %u)\n",
                      insn_va, (hs.opcode == 0x8D) ? "lea" : "mov", hs.len);
                  UCHAR ctx[24] = {0};
                  read_target(target, (PVOID)(insn_va - 4), ctx, sizeof(ctx));
                  char line[96] = {0};
                  for (ULONG j = 0; j < sizeof(ctx); j++)
                    RtlStringCchPrintfA(line + j * 2, 3, "%02X", ctx[j]);
                  LOG("[be_pipe]   ctx: %s\n", line);
                  hits++;
                }
              }
            }
          }
        }
        scanned += len;
      }
      base += mbi.RegionSize;
    }
    LOG("[be_pipe] total xrefs: %u\n", hits);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    LOG("[be_pipe] exception during scan (caught)\n");
  }

  if (proc_handle) ZwClose(proc_handle);
  ObDereferenceObject(target);
  return true;
}

static void worker_thread(PVOID context) {
  UNREFERENCED_PARAMETER(context);
  LARGE_INTEGER delay;
  delay.QuadPart = -5 * 10000000LL;

  for (int attempt = 0; attempt < 30 && !g_unloading; attempt++) {
    KeDelayExecutionThread(KernelMode, FALSE, &delay);
    if (g_unloading)
      break;
    if (scan_beservice()) {
      g_scan_done = 1;
      break;
    }
  }
  LOG("[be_pipe] scanner worker exiting\n");
  PsTerminateSystemThread(STATUS_SUCCESS);
}

namespace hooks {

bool be_patch_init() {
  LOG("[be_pipe] scanner PERMANENTLY DISABLED - hooks-only stable build\n");
  return false;
}

void be_patch_cleanup() {
  InterlockedExchange(&g_unloading, 1);
  // no registered callbacks, no held references to release; worker exits on flag
}

} // namespace hooks
