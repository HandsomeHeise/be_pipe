#pragma once
#include "pch.h"
#include "util/util.h"

enum eDriverEntryStatus : NTSTATUS {
  DriverEntrySuccess = 1,
  DriverEntryFailedResolvingFunctions,
  DriverEntryInvalidKernelBase,
  DriverEntryFailedKiSystemServiceTable,
  DriverEntryFailedSyscallTable,
};

template<typename R, typename T>
struct exported_function {
  T(*m_function);

  exported_function& operator=(uint64_t address) {
    m_function = (decltype(m_function))address;
    return *this;
  }

  bool operator==(uint64_t address) {
    return (uint64_t)m_function == address;
  }

  template<typename... Args>
  R operator()(Args... args) const {
    return m_function(static_cast<Args>(args)...);
  };
};

struct driver {
  pair<uint64_t, uint32_t> m_syscall_table_range {0, 0};
  HANDLE m_battleye[8] {};
  ULONG m_be_owner_pid[8] {};
  ULONG m_be_count {};
  LARGE_INTEGER m_be_pipe_created {};
  BOOLEAN m_be_pipe(PHANDLE FileHandle);

  // kernel
  exported_function<NTSTATUS, NTSTATUS(int, PVOID, ULONG, PULONG)> ZwQuerySystemInformation;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, PROCESSINFOCLASS, PROCESS_BASIC_INFORMATION*, ULONG, PULONG)> ZwQueryInformationProcess;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG)> ZwQueryObject;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, PVOID, MEMORY_INFORMATION_CLASS, PVOID, SIZE_T, PSIZE_T)> ZwQueryVirtualMemory;
  exported_function<NTSTATUS, NTSTATUS(PCREATE_PROCESS_NOTIFY_ROUTINE_EX, BOOLEAN)> PsSetCreateProcessNotifyRoutineEx_imp;

  // syscall table
  exported_function<NTSTATUS, NTSTATUS(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG)> NtCreateFile;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG)> NtReadFile;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG)> NtWriteFile;
  exported_function<NTSTATUS, NTSTATUS(PHANDLE, ULONG, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER)> NtCreateNamedPipeFile;
  exported_function<NTSTATUS, NTSTATUS(PDRIVER_OBJECT, ULONG, PUNICODE_STRING, DEVICE_TYPE, ULONG, BOOLEAN, PDEVICE_OBJECT*)> IoCreateDevice;
  exported_function<NTSTATUS, NTSTATUS(PUNICODE_STRING, PUNICODE_STRING)> IoCreateSymbolicLink;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, PEPROCESS*)> PsLookupProcessByProcessId;
  exported_function<NTSTATUS, NTSTATUS(PUNICODE_STRING, LPGUID, PVOID, PULONG, PULONG)> NtQuerySystemEnvironmentValueEx;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, PUNICODE_STRING, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG, PULONG)> NtQueryValueKey;
  exported_function<NTSTATUS, NTSTATUS(PUNICODE_STRING, PULONG, PVOID, ULONG, PULONG)> NtQueryLicenseValue;
  exported_function<NTSTATUS, NTSTATUS(ULONG, PVOID, ULONG, PULONG)> NtQuerySystemInformation;
  exported_function<NTSTATUS, NTSTATUS(PCHAR, PCHAR, ULONG, PULONG)> NtQuerySystemEnvironmentValue;
  exported_function<NTSTATUS, NTSTATUS(PVOID, PULONG)> NtQueryBootOptions;
  exported_function<NTSTATUS, NTSTATUS(PULONG, PULONG)> NtQueryBootEntryOrder;
  exported_function<NTSTATUS, NTSTATUS(PUNICODE_STRING)> NtLoadDriver;
  exported_function<NTSTATUS, NTSTATUS(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)> NtOpenKey;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG)> NtQueryKey;
  exported_function<NTSTATUS, NTSTATUS(HANDLE, ULONG, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG, PULONG)> NtEnumerateValueKey;
  exported_function<NTSTATUS, NTSTATUS(ULONG, PVOID, ULONG)> NtSetSystemInformation;

  bool get_current_process_name(HANDLE proc, PUNICODE_STRING* name);
};

inline driver g_driver {};

#define RESOLVE(var) \
  g_driver.var = util::resolve(L#var); \
  if (g_driver.var == 0) \
    return DriverEntryFailedResolvingFunctions;

#define RESOLVE_SYSCALL(var) \
  g_driver.var = util::resolve_syscall(g_driver.m_syscall_table_range, #var); \
  if (g_driver.var == 0) \
    return DriverEntryFailedResolvingFunctions;
