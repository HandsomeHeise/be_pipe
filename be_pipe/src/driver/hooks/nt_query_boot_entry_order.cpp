#include "hooks.h"
#include "driver/driver.h"

// Observation hook for NtQueryBootEntryOrder.
NTSTATUS hooks::nt_query_boot_entry_order(PULONG ids, PULONG count) {
  NTSTATUS status = g_driver.NtQueryBootEntryOrder(ids, count);

  if (count)
    LOG("[be_pipe] NtQueryBootEntryOrder count=%u -> 0x%X (pid=%u)\n",
        *count, status, (ULONG)PsGetCurrentProcessId());

  return status;
}
