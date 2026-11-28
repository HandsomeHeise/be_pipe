#include "hooks.h"
#include "driver/driver.h"

// Observation hook for NtQueryValueKey: log registry value reads made by
// BattleEye processes (with resolved key path) to find the test-signing check.
NTSTATUS hooks::nt_query_value_key(HANDLE key_handle, PUNICODE_STRING value_name, KEY_VALUE_INFORMATION_CLASS cls, PVOID info, ULONG length, PULONG result_length) {
  bool log_it = hooks::is_be_process();
  if (log_it && value_name && value_name->Buffer)
    LOG("[be_pipe] NtQueryValueKey value=%wZ cls=%u\n", value_name, (ULONG)cls);

  NTSTATUS status = g_driver.NtQueryValueKey(key_handle, value_name, cls, info, length, result_length);

  if (log_it && value_name && value_name->Buffer) {
    LOG("[be_pipe]   -> 0x%X\n", status);
  }

  return status;
}
