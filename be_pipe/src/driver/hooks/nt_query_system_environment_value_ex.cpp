#include "hooks.h"
#include "driver/driver.h"

// Hooked NtQuerySystemEnvironmentValueEx: hide test-signing mode from
// BattleEye (BEService refuses to initialize with "Windows Test-Signing Mode
// not supported"). Whenever a caller queries "TestSigning", force the answer
// to "0" (UTF-16) after the real call.
NTSTATUS hooks::nt_query_system_environment_value_ex(PUNICODE_STRING name, LPGUID guid, PVOID value, PULONG value_length, PULONG attributes) {
  NTSTATUS status = g_driver.NtQuerySystemEnvironmentValueEx(name, guid, value, value_length, attributes);

  if (name && name->Buffer) {
    LOG("[be_pipe] NtQuerySystemEnvironmentValueEx %wZ -> 0x%X (pid=%u)\n",
        name, status, (ULONG)PsGetCurrentProcessId());

    if (wcsstr(name->Buffer, L"TestSigning") && NT_SUCCESS(status) && value && value_length && *value_length >= (ULONG)sizeof(WCHAR)) {
      PWCHAR v = (PWCHAR)value;
      LOG("[be_pipe] TestSigning query from pid=%u returned '%ls' (len=%u) -> forcing '0'\n",
          (ULONG)PsGetCurrentProcessId(), v, *value_length);
      v[0] = L'0';
      v[1] = 0;
    }
  }

  return status;
}
