#include "hooks.h"
#include "driver/driver.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" PCSTR PsGetProcessImageFileName(PEPROCESS Process);

BOOLEAN driver::m_be_pipe(PHANDLE FileHandle) {
  ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
  for (ULONG i = 0; i < m_be_count; i++) {
    if (m_battleye[i] == *FileHandle && m_be_owner_pid[i] == pid)
      return TRUE;
  }
  return FALSE;
}

// Hooked NtCreateFile: track every BattleEye named-pipe handle (BEService
// AND the launcher both open it), so pipe reads/writes are matched regardless
// of who opened last.
NTSTATUS hooks::nt_create_file(PHANDLE file_handle, ACCESS_MASK desired_access, POBJECT_ATTRIBUTES object_attributes, PIO_STATUS_BLOCK io_status_block, PLARGE_INTEGER allocation_size, ULONG file_attributes, ULONG share_access, ULONG create_disposition, ULONG create_options, PVOID ea_buffer, ULONG ea_length) {
  NTSTATUS status = g_driver.NtCreateFile(file_handle, desired_access, object_attributes, io_status_block, allocation_size, file_attributes, share_access, create_disposition, create_options, ea_buffer, ea_length);
  if (!NT_SUCCESS(status))
    return status;

  if (object_attributes && object_attributes->ObjectName && object_attributes->ObjectName->Buffer) {
    PWCHAR name = object_attributes->ObjectName->Buffer;
    // Only the named pipe matters; ignore BattlEye file paths.
    if (wcsstr(name, L"pipe\\BattlEye") || wcsstr(name, L"NamedPipe\\BattlEye")) {
      const char* img = PsGetProcessImageFileName(PsGetCurrentProcess());
      LOG("[be_pipe] BE pipe handle opened by %s: %wZ (handle=0x%p)\n",
          img ? img : "?", object_attributes->ObjectName, *file_handle);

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
    } else if (hooks::is_be_process()) {
      LOG("[be_pipe] NtCreateFile(BE proc) %wZ -> 0x%X\n", object_attributes->ObjectName, status);
    }
  }

  return status;
}
