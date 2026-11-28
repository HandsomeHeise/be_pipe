#include "hooks.h"
#include "driver/driver.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" PCSTR PsGetProcessImageFileName(PEPROCESS Process);

// Hooked NtWriteFile: log writes to the tracked BattleEye pipe handles
// (BEService replies to the launcher; useful for the success protocol).
NTSTATUS hooks::nt_write_file(HANDLE file_handle, HANDLE event, PIO_APC_ROUTINE apc_routine, PVOID apc_context, PIO_STATUS_BLOCK io_status_block, PVOID buffer, ULONG length, PLARGE_INTEGER byte_offset, PULONG key) {
  bool is_be_pipe = g_driver.m_be_pipe(&file_handle);

  NTSTATUS status = g_driver.NtWriteFile(file_handle, event, apc_routine, apc_context, io_status_block, buffer, length, byte_offset, key);

  if (is_be_pipe && buffer && length > 0 && length <= 0x800 && NT_SUCCESS(status)) {
    const char* img = PsGetProcessImageFileName(PsGetCurrentProcess());
    LOG("[be_pipe] BE pipe write by %s: size=0x%X", img ? img : "?", length);
    PUCHAR p = (PUCHAR)buffer;
    ULONG n = length < 64 ? length : 64;
    char line[160] = {0};
    for (ULONG i = 0; i < n; i++)
      RtlStringCchPrintfA(line + i * 2, 3, "%02X", p[i]);
    LOG(" data: %s\n", line);
  }

  return status;
}
