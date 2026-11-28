#include "hooks.h"
#include "driver/driver.h"

// Observation hook for NtQuerySystemInformation: log every class queried by
// BattleEye processes, plus decode the code-integrity options for class 64.
NTSTATUS hooks::nt_query_system_information(ULONG cls, PVOID info, ULONG length, PULONG return_length) {
  NTSTATUS status = g_driver.NtQuerySystemInformation(cls, info, length, return_length);

  if (hooks::is_be_process()) {
    LOG("[be_pipe] NtQuerySystemInformation class=%u -> 0x%X (pid=%u)\n",
        cls, status, (ULONG)PsGetCurrentProcessId());

    if (NT_SUCCESS(status) && info && length) {
      switch (cls) {
        case 64: case 178: case 179: case 180: case 181: case 182: case 183:
        case 184: case 185: case 186: case 187: case 188: case 192: case 197: {
          PUCHAR p = (PUCHAR)info;
          ULONG n = (ULONG)(return_length && *return_length ? *return_length : length);
          LOG("[be_pipe]   info (%u bytes):", n);
          for (ULONG i = 0; i < n && i < 64; i += 8) {
            ULONG chunk = (n - i) < 8 ? (n - i) : 8;
            char line[64] = {0};
            for (ULONG j = 0; j < chunk; j++)
              RtlStringCchPrintfA(line + j * 2, 3, "%02X", p[i + j]);
            LOG(" %s", line);
          }
          break;
        }
        default: break;
      }
    }
  }

  if (cls == 64 && NT_SUCCESS(status) && info && length >= 8) {
    // CODEINTEGRITY_INFORMATION: Length, CodeIntegrityOptions(ULONG), ...
    ULONG options = *(ULONG*)((PUCHAR)info + 4);
    LOG("[be_pipe]   CodeIntegrityOptions=0x%X\n", options);
  }

  return status;
}
