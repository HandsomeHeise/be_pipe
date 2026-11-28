#pragma once
#include "pch.h"

namespace hooks {
  void __fastcall execute_syscall(unsigned long index, void** function);
  extern ULONG g_syscall_counts[4096];
  bool be_patch_init();
  void be_patch_cleanup();
  bool be_ioctl_init();

  NTSTATUS nt_create_file(PHANDLE file_handle, ACCESS_MASK desired_access, POBJECT_ATTRIBUTES object_attributes, PIO_STATUS_BLOCK io_status_block, PLARGE_INTEGER allocation_size, ULONG file_attributes, ULONG share_access, ULONG create_disposition, ULONG create_options, PVOID ea_buffer, ULONG ea_length);
  NTSTATUS nt_read_file(HANDLE file_handle, HANDLE event, PIO_APC_ROUTINE apc_routine, PVOID apc_context, PIO_STATUS_BLOCK io_status_block, PVOID buffer, ULONG length, PLARGE_INTEGER byte_offset, PULONG key);
  NTSTATUS nt_write_file(HANDLE file_handle, HANDLE event, PIO_APC_ROUTINE apc_routine, PVOID apc_context, PIO_STATUS_BLOCK io_status_block, PVOID buffer, ULONG length, PLARGE_INTEGER byte_offset, PULONG key);
  NTSTATUS nt_create_named_pipe_file(PHANDLE file_handle, ULONG desired_access, POBJECT_ATTRIBUTES attrs, PIO_STATUS_BLOCK iosb, ULONG share_access, ULONG create_disposition, ULONG create_options, ULONG pipe_type, ULONG read_mode, ULONG completion_mode, ULONG max_instances, ULONG inbound_quota, ULONG outbound_quota, PLARGE_INTEGER default_timeout);
  NTSTATUS nt_query_system_environment_value_ex(PUNICODE_STRING name, LPGUID guid, PVOID value, PULONG value_length, PULONG attributes);
  NTSTATUS nt_query_value_key(HANDLE key_handle, PUNICODE_STRING value_name, KEY_VALUE_INFORMATION_CLASS cls, PVOID info, ULONG length, PULONG result_length);
  NTSTATUS nt_query_license_value(PUNICODE_STRING name, PULONG type, PVOID data, ULONG data_size, PULONG result_data_size);
  NTSTATUS nt_query_system_information(ULONG cls, PVOID info, ULONG length, PULONG return_length);
  NTSTATUS nt_query_system_environment_value(PCHAR name, PCHAR value, ULONG value_length, PULONG attributes);
  NTSTATUS nt_query_boot_options(PVOID options, PULONG options_length);
  NTSTATUS nt_query_boot_entry_order(PULONG ids, PULONG count);
  bool is_be_process();
  NTSTATUS nt_load_driver(PUNICODE_STRING name);
  NTSTATUS nt_open_key(PHANDLE key_handle, ACCESS_MASK access, POBJECT_ATTRIBUTES attrs);
  NTSTATUS nt_query_key(HANDLE key_handle, KEY_INFORMATION_CLASS cls, PVOID info, ULONG length, PULONG result_length);
  NTSTATUS nt_enumerate_value_key(HANDLE key_handle, ULONG index, KEY_VALUE_INFORMATION_CLASS cls, PVOID info, ULONG length, PULONG result_length);
  NTSTATUS nt_set_system_information(ULONG cls, PVOID info, ULONG length);
};
