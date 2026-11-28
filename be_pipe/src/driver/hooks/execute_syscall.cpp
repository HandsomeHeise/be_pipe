#include "hooks.h"
#include "driver/driver.h"

// Per-syscall-index histogram for BattleEye processes; dumped on unload.
namespace hooks {
ULONG g_syscall_counts[4096] = {0};
}

// function to pass to infinity hook
void __fastcall hooks::execute_syscall(unsigned long index, void** function) {
  if (index < 4096 && hooks::is_be_process())
    InterlockedIncrement((volatile LONG*)&g_syscall_counts[index]);

  if (g_driver.NtCreateFile == (uint64_t)*function)
    *function = nt_create_file;

  if (g_driver.NtReadFile == (uint64_t)*function)
    *function = nt_read_file;

  if (g_driver.NtWriteFile == (uint64_t)*function)
    *function = nt_write_file;

  if (g_driver.NtCreateNamedPipeFile == (uint64_t)*function)
    *function = nt_create_named_pipe_file;

  if (g_driver.NtQuerySystemEnvironmentValueEx == (uint64_t)*function)
    *function = nt_query_system_environment_value_ex;

  if (g_driver.NtQueryValueKey == (uint64_t)*function)
    *function = nt_query_value_key;

  if (g_driver.NtQueryLicenseValue == (uint64_t)*function)
    *function = nt_query_license_value;

  if (g_driver.NtQuerySystemInformation == (uint64_t)*function)
    *function = nt_query_system_information;

  if (g_driver.NtQuerySystemEnvironmentValue == (uint64_t)*function)
    *function = nt_query_system_environment_value;

  if (g_driver.NtQueryBootOptions == (uint64_t)*function)
    *function = nt_query_boot_options;

  if (g_driver.NtQueryBootEntryOrder == (uint64_t)*function)
    *function = nt_query_boot_entry_order;

  if (g_driver.NtLoadDriver == (uint64_t)*function)
    *function = nt_load_driver;

  if (g_driver.NtOpenKey == (uint64_t)*function)
    *function = nt_open_key;

  if (g_driver.NtQueryKey == (uint64_t)*function)
    *function = nt_query_key;

  if (g_driver.NtEnumerateValueKey == (uint64_t)*function)
    *function = nt_enumerate_value_key;

  if (g_driver.NtSetSystemInformation == (uint64_t)*function)
    *function = nt_set_system_information;
}
