#include "hooks.h"
#include "driver/driver.h"

// Hooked NtQueryBootOptions: BattleEye reads boot options (BCD) to detect
// test-signing mode. Log the call and zero the testsigning BCD element
// (0x16000049) in the returned blob for every caller, so BE sees it as off
// while the real boot configuration (and our test-signed driver) stays intact.
NTSTATUS hooks::nt_query_boot_options(PVOID options, PULONG options_length) {
  NTSTATUS status = g_driver.NtQueryBootOptions(options, options_length);

  if (options_length)
    LOG("[be_pipe] NtQueryBootOptions len=%u -> 0x%X (pid=%u)\n",
        *options_length, status, (ULONG)PsGetCurrentProcessId());

  if (NT_SUCCESS(status) && options && options_length && *options_length >= 12) {
    PUCHAR p = (PUCHAR)options;
    ULONG n = *options_length;

    // hexdump the first 64 bytes for layout analysis
    LOG("[be_pipe]   blob:");
    for (ULONG i = 0; i < n && i < 64; i += 8) {
      ULONG chunk = (n - i) < 8 ? (n - i) : 8;
      char line[64] = {0};
      for (ULONG j = 0; j < chunk; j++)
        RtlStringCchPrintfA(line + j * 2, 3, "%02X", p[i + j]);
      LOG(" %s", line);
    }

    // scan for BCD element type 0x16000049 (testsigning, BcdInteger)
    for (ULONG i = 0; i + 12 <= n; i++) {
      if (*(PULONG)(p + i) == 0x16000049) {
        LOG("[be_pipe]   found testsigning element at +0x%X\n", i);
        // BCD element record: type(4), size(4), data(size). Integer data = 4 bytes.
        ULONG data_size = *(PULONG)(p + i + 4);
        if (data_size >= 4 && i + 8 + 4 <= n) {
          LOG("[be_pipe]   patching testsigning data (%u bytes) to 0\n", data_size);
          RtlZeroMemory(p + i + 8, data_size < 8 ? data_size : 8);
        }
      }
    }
  }

  return status;
}
