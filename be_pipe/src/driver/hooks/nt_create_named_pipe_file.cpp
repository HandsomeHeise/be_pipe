#include "hooks.h"
#include "driver/driver.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" PCSTR PsGetProcessImageFileName(PEPROCESS Process);

// Hooked NtCreateNamedPipeFile: BEService creates the BattlEye pipe as the
// server; track the returned handle so its (report) reads can be filtered.
NTSTATUS hooks::nt_create_named_pipe_file(PHANDLE file_handle, ULONG desired_access, POBJECT_ATTRIBUTES attrs, PIO_STATUS_BLOCK iosb, ULONG share_access, ULONG create_disposition, ULONG create_options, ULONG pipe_type, ULONG read_mode, ULONG completion_mode, ULONG max_instances, ULONG inbound_quota, ULONG outbound_quota, PLARGE_INTEGER default_timeout) {
  NTSTATUS status = g_driver.NtCreateNamedPipeFile(file_handle, desired_access, attrs, iosb, share_access, create_disposition, create_options, pipe_type, read_mode, completion_mode, max_instances, inbound_quota, outbound_quota, default_timeout);

  if (NT_SUCCESS(status) && file_handle && attrs && attrs->ObjectName && attrs->ObjectName->Buffer) {
    PWCHAR name = attrs->ObjectName->Buffer;
    if (wcsstr(name, L"BattlEye") || wcsstr(name, L"battleye")) {
      const char* img = PsGetProcessImageFileName(PsGetCurrentProcess());
      LOG("[be_pipe] BE pipe server created by %s: %wZ (handle=0x%p)\n",
          img ? img : "?", attrs->ObjectName, *file_handle);

      BOOLEAN found = FALSE;
      for (ULONG i = 0; i < g_driver.m_be_count; i++) {
        if (g_driver.m_battleye[i] == *file_handle) {
          found = TRUE;
          break;
        }
      }
      if (!found && g_driver.m_be_count < 8) {
        if (g_driver.m_be_pipe_created.QuadPart == 0)
          KeQuerySystemTime(&g_driver.m_be_pipe_created);
        g_driver.m_battleye[g_driver.m_be_count] = *file_handle;
        g_driver.m_be_owner_pid[g_driver.m_be_count] = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        g_driver.m_be_count++;
      }
    }
  }

  return status;
}
