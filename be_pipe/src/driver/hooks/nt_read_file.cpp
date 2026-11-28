#include "hooks.h"
#include "driver/driver.h"
#include "driver/anticheat/battleye.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" PCSTR PsGetProcessImageFileName(PEPROCESS Process);

// Hooked NtReadFile: when BEService (or the launcher) reads the BattleEye
// pipe, grab the key (first 4 bytes), let the real read happen, hexdump the
// start of the message, then sanitize the report buffer before it is seen.
NTSTATUS hooks::nt_read_file(HANDLE file_handle, HANDLE event, PIO_APC_ROUTINE apc_routine, PVOID apc_context, PIO_STATUS_BLOCK io_status_block, PVOID buffer, ULONG length, PLARGE_INTEGER byte_offset, PULONG key) {
  int battleye_key = 0;
  bool is_be_pipe = g_driver.m_be_pipe(&file_handle);

  if (is_be_pipe && buffer) {
    if (length > 0x04) {
      battleye_key = *(int*)buffer;
      const char* img = PsGetProcessImageFileName(PsGetCurrentProcess());
      LOG("[be_pipe] BE pipe read by %s: size=0x%X key=0x%X\n",
          img ? img : "?", length, battleye_key);
    }
  }

  NTSTATUS status = g_driver.NtReadFile(file_handle, event, apc_routine, apc_context, io_status_block, buffer, length, byte_offset, key);

  if (!NT_SUCCESS(status))
    return status;

  if (is_be_pipe && buffer && io_status_block && io_status_block->Information > 0) {
    uint8_t* p = (uint8_t*)buffer;
    ULONG n = (ULONG)io_status_block->Information;
    LOG("[be_pipe]   data (%u bytes):", n);
    for (ULONG i = 0; i < n && i < 48; i += 8) {
      ULONG chunk = (n - i) < 8 ? (n - i) : 8;
      char line[64] = {0};
      for (ULONG j = 0; j < chunk; j++)
        RtlStringCchPrintfA(line + j * 2, 3, "%02X", p[i + j]);
      LOG(" %s", line);
    }

    // --- report nulling experiment -------------------------------------
    // BEService reads BEDaisy's encrypted reports (43/135/475 bytes here).
    // Launcher->BEService commands are 1/5/223 bytes; BEService->launcher
    // replies are on OTHER handles. Null only BEService's reads > 32 bytes,
    // outside the first 30 seconds (init window with the 223-byte echo).
    const char* img = PsGetProcessImageFileName(PsGetCurrentProcess());
    if (img && _strnicmp(img, "BEService", 9) == 0 && n > 32) {
      LARGE_INTEGER now;
      KeQuerySystemTime(&now);
      LONGLONG age = now.QuadPart - g_driver.m_be_pipe_created.QuadPart;
      if (age > 30 * 10000000LL) {
        LOG("[be_pipe] NULLING BEService read of %u bytes (age %lld s)\n",
            n, age / 10000000LL);
        RtlZeroMemory(p, n);
      }
    }

    // Sanitize the "Windows Test-Signing Mode not supported" status message
    // before the launcher sees it: replace the text with zeros.
    for (ULONG i = 0; i + 12 < n; i++) {
      if (p[i] == 'T' && p[i+1] == 'e' && p[i+2] == 's' && p[i+3] == 't' &&
          p[i+4] == '-' && p[i+5] == 'S' && p[i+6] == 'i' && p[i+7] == 'g') {
        LOG("[be_pipe]   SANITIZING Test-Signing message at +%u\n", i);
        RtlZeroMemory(p + i, n - i);
        break;
      }
    }
  }

  if (battleye_key > 0) {
    uint8_t* buffer_bytes = (uint8_t*)buffer;
    battleye::handle_packet(buffer_bytes, (uint32_t)length, battleye_key);
  }

  return status;
}
