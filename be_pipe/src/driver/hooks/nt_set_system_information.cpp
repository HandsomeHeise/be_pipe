#include "hooks.h"
#include "driver/driver.h"

// Hooked NtSetSystemInformation: log SystemLoadAndCallImage (class 38) and
// other interesting classes from BattleEye processes.
NTSTATUS hooks::nt_set_system_information(ULONG cls, PVOID info, ULONG length) {
  if (hooks::is_be_process() || cls == 38) {
    LOG("[be_pipe] NtSetSystemInformation class=%u len=%u (pid=%u)\n",
        cls, length, (ULONG)PsGetCurrentProcessId());
  }

  NTSTATUS status = g_driver.NtSetSystemInformation(cls, info, length);

  LOG("[be_pipe]   -> 0x%X\n", status);
  return status;
}
