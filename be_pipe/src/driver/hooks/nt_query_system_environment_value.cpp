#include "hooks.h"
#include "driver/driver.h"

// Observation hook for the legacy ANSI NtQuerySystemEnvironmentValue.
NTSTATUS hooks::nt_query_system_environment_value(PCHAR name, PCHAR value, ULONG value_length, PULONG attributes) {
  NTSTATUS status = g_driver.NtQuerySystemEnvironmentValue(name, value, value_length, attributes);

  if (name)
    LOG("[be_pipe] NtQuerySystemEnvironmentValue(ANSI) '%s' -> 0x%X (pid=%u)\n",
        name, status, (ULONG)PsGetCurrentProcessId());

  return status;
}
