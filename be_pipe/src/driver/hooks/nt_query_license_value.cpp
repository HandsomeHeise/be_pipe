#include "hooks.h"
#include "driver/driver.h"

// Observation hook for NtQueryLicenseValue (BEService may read boot-mode
// license values for its test-signing check).
NTSTATUS hooks::nt_query_license_value(PUNICODE_STRING name, PULONG type, PVOID data, ULONG data_size, PULONG result_data_size) {
  NTSTATUS status = g_driver.NtQueryLicenseValue(name, type, data, data_size, result_data_size);

  if (name && name->Buffer)
    LOG("[be_pipe] NtQueryLicenseValue %wZ -> 0x%X (pid=%u)\n",
        name, status, (ULONG)PsGetCurrentProcessId());

  return status;
}
