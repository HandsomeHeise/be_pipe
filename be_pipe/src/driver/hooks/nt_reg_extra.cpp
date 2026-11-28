#include "hooks.h"
#include "driver/driver.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" PCSTR PsGetProcessImageFileName(PEPROCESS Process);

// True when the current process is BattleEye-related (BEService*, GTA5*).
bool hooks::is_be_process() {
  PEPROCESS proc = PsGetCurrentProcess();
  if (!proc) return false;
  const char* img = PsGetProcessImageFileName(proc);
  if (!img) return false;
  return (_strnicmp(img, "BEService", 9) == 0) || (_strnicmp(img, "GTA5", 4) == 0);
}

static void log_key_path(HANDLE key_handle) {
  ULONG len = 0;
  NTSTATUS s = g_driver.ZwQueryObject(key_handle, (OBJECT_INFORMATION_CLASS)1, nullptr, 0, &len);
  if (len == 0 || len > 0x1000) return;
  PVOID buf = ALLOCATE(len);
  if (!buf) return;
  s = g_driver.ZwQueryObject(key_handle, (OBJECT_INFORMATION_CLASS)1, buf, len, &len);
  if (NT_SUCCESS(s)) {
    PUNICODE_STRING name = (PUNICODE_STRING)buf;
    if (name->Buffer && name->Length)
      LOG("[be_pipe]   key=%wZ\n", name);
  }
  ExFreePoolWithTag(buf, (ULONG)'BEBE');
}

// Hooked NtLoadDriver: log every driver load attempt (path) system-wide.
NTSTATUS hooks::nt_load_driver(PUNICODE_STRING name) {
  if (name && name->Buffer)
    LOG("[be_pipe] NtLoadDriver %wZ (pid=%u)\n", name, (ULONG)PsGetCurrentProcessId());

  NTSTATUS status = g_driver.NtLoadDriver(name);

  LOG("[be_pipe]   -> 0x%X\n", status);
  return status;
}

// Hooked NtOpenKey: log key opens from BE processes.
NTSTATUS hooks::nt_open_key(PHANDLE key_handle, ACCESS_MASK access, POBJECT_ATTRIBUTES attrs) {
  NTSTATUS status = g_driver.NtOpenKey(key_handle, access, attrs);

  if (hooks::is_be_process() && attrs && attrs->ObjectName && attrs->ObjectName->Buffer) {
    LOG("[be_pipe] NtOpenKey %wZ -> 0x%X\n", attrs->ObjectName, status);
  }

  return status;
}

// Hooked NtQueryKey: log from BE processes.
NTSTATUS hooks::nt_query_key(HANDLE key_handle, KEY_INFORMATION_CLASS cls, PVOID info, ULONG length, PULONG result_length) {
  NTSTATUS status = g_driver.NtQueryKey(key_handle, cls, info, length, result_length);

  if (hooks::is_be_process()) {
    LOG("[be_pipe] NtQueryKey cls=%u -> 0x%X\n", (ULONG)cls, status);
    log_key_path(key_handle);
  }

  return status;
}

// Hooked NtEnumerateValueKey: log from BE processes.
NTSTATUS hooks::nt_enumerate_value_key(HANDLE key_handle, ULONG index, KEY_VALUE_INFORMATION_CLASS cls, PVOID info, ULONG length, PULONG result_length) {
  NTSTATUS status = g_driver.NtEnumerateValueKey(key_handle, index, cls, info, length, result_length);

  if (hooks::is_be_process()) {
    LOG("[be_pipe] NtEnumerateValueKey index=%u cls=%u -> 0x%X\n", index, (ULONG)cls, status);
    log_key_path(key_handle);
  }

  return status;
}
