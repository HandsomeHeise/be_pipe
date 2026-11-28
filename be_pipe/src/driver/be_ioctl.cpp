#include "driver/hooks/hooks.h"
#include "driver/driver.h"

// Not declared in WDK headers; exported by ntoskrnl.
extern "C" NTSTATUS MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress,
                                        PEPROCESS TargetProcess, PVOID TargetAddress,
                                        SIZE_T BufferSize, KPROCESSOR_MODE PreviousMode,
                                        PSIZE_T ReturnSize);

// ---------------------------------------------------------------------------
// External-cheat access layer: device \Device\be_pipe (symlink \??\be_pipe)
// exposing read/write of arbitrary process memory + main-module base query.
// Everything is METHOD_BUFFERED (kernel buffers -> no PreviousMode probing
// issues in the mapped-driver context).
// ---------------------------------------------------------------------------

#define BE_DEVICE_NAME L"\\Device\\be_pipe"
#define BE_LINK_NAME   L"\\??\\be_pipe"

#define IOCTL_BE_READ     CTL_CODE(0x8000, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BE_WRITE    CTL_CODE(0x8000, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BE_MAINBASE CTL_CODE(0x8000, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 1)
typedef struct _BE_REQ {
  ULONG   pid;
  ULONG64 addr;
  ULONG   size;
} BE_REQ;

typedef struct _BE_BASE_OUT {
  ULONG64 base;
  ULONG64 size;
} BE_BASE_OUT;
#pragma pack(pop)

static PDEVICE_OBJECT g_be_device = nullptr;
static PDRIVER_OBJECT g_fake_driver = nullptr;

static NTSTATUS find_main_module_base(PEPROCESS target, PULONG64 out_base, PULONG64 out_size) {
  // Walk the target's VADs via ZwQueryVirtualMemory on an opened handle.
  HANDLE proc_handle = nullptr;
  OBJECT_ATTRIBUTES oa;
  CLIENT_ID cid;
  InitializeObjectAttributes(&oa, nullptr, 0, nullptr, nullptr);
  cid.UniqueProcess = PsGetCurrentProcessId() == (HANDLE)(ULONG_PTR)PsGetProcessId(target)
                          ? (HANDLE)0 : PsGetProcessId(target);
  cid.UniqueThread = nullptr;

  // Try to open a handle to the target (for ZwQueryVirtualMemory).
  extern NTSTATUS ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId);
  if (!NT_SUCCESS(ZwOpenProcess(&proc_handle, 0x0400, &oa, &cid)))
    proc_handle = nullptr;

  NTSTATUS st = STATUS_NOT_FOUND;
  ULONG64 base = 0x10000;
  MEMORY_BASIC_INFORMATION mbi;
  SIZE_T ret = 0;
  HANDLE qh = proc_handle ? proc_handle : ZwCurrentProcess();

  for (ULONG steps = 0; steps < 4096; steps++) {
    st = g_driver.ZwQueryVirtualMemory(qh, (PVOID)base, MemoryBasicInformation, &mbi, sizeof(mbi), &ret);
    if (!NT_SUCCESS(st) || mbi.RegionSize == 0)
      break;
    if (mbi.Type == SEC_IMAGE && mbi.State == MEM_COMMIT) {
      *out_base = (ULONG64)(ULONG_PTR)mbi.AllocationBase;
      *out_size = mbi.RegionSize;
      st = STATUS_SUCCESS;
      break;
    }
    base += mbi.RegionSize;
  }

  if (proc_handle)
    ZwClose(proc_handle);
  return st;
}

static NTSTATUS be_dispatch(PDEVICE_OBJECT device, PIRP irp) {
  UNREFERENCED_PARAMETER(device);
  PIO_STACK_LOCATION irpsp = IoGetCurrentIrpStackLocation(irp);
  NTSTATUS st = STATUS_NOT_SUPPORTED;
  ULONG info = 0;

  if (irpsp->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
    ULONG code = irpsp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inlen = irpsp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outlen = irpsp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;

    if (buf && inlen >= sizeof(BE_REQ)) {
      BE_REQ* req = (BE_REQ*)buf;
      PEPROCESS target = nullptr;

      if (NT_SUCCESS(g_driver.PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &target))) {
        switch (code) {
          case IOCTL_BE_READ: {
            if (outlen >= req->size && req->size > 0 && req->size <= 0x100000) {
              SIZE_T done = 0;
              __try {
                st = MmCopyVirtualMemory(target, (PVOID)req->addr, PsGetCurrentProcess(),
                                         buf, req->size, KernelMode, &done);
              } __except (EXCEPTION_EXECUTE_HANDLER) {
                st = STATUS_ACCESS_VIOLATION;
              }
              info = NT_SUCCESS(st) ? (ULONG)done : 0;
            } else {
              st = STATUS_BUFFER_TOO_SMALL;
            }
            break;
          }
          case IOCTL_BE_WRITE: {
            if (inlen >= sizeof(BE_REQ) + req->size && req->size > 0 && req->size <= 0x100000) {
              SIZE_T done = 0;
              __try {
                st = MmCopyVirtualMemory(PsGetCurrentProcess(), (PUCHAR)buf + sizeof(BE_REQ),
                                         target, (PVOID)req->addr, req->size, KernelMode, &done);
              } __except (EXCEPTION_EXECUTE_HANDLER) {
                st = STATUS_ACCESS_VIOLATION;
              }
              info = NT_SUCCESS(st) ? (ULONG)done : 0;
            } else {
              st = STATUS_BUFFER_TOO_SMALL;
            }
            break;
          }
          case IOCTL_BE_MAINBASE: {
            if (outlen >= sizeof(BE_BASE_OUT)) {
              BE_BASE_OUT* out = (BE_BASE_OUT*)buf;
              st = find_main_module_base(target, &out->base, &out->size);
              info = NT_SUCCESS(st) ? sizeof(BE_BASE_OUT) : 0;
            } else {
              st = STATUS_BUFFER_TOO_SMALL;
            }
            break;
          }
          default:
            st = STATUS_NOT_SUPPORTED;
            break;
        }
        ObDereferenceObject(target);
      } else {
        st = STATUS_NOT_FOUND;
      }
    } else {
      st = STATUS_INVALID_PARAMETER;
    }
  } else if (irpsp->MajorFunction == IRP_MJ_CREATE || irpsp->MajorFunction == IRP_MJ_CLOSE) {
    st = STATUS_SUCCESS;
  }

  irp->IoStatus.Status = st;
  irp->IoStatus.Information = info;
  IoCompleteRequest(irp, IO_NO_INCREMENT);
  return st;
}

namespace hooks {

bool be_ioctl_init() {
  g_driver.IoCreateDevice = util::resolve(L"IoCreateDevice");
  g_driver.IoCreateSymbolicLink = util::resolve(L"IoCreateSymbolicLink");
  g_driver.PsLookupProcessByProcessId = util::resolve(L"PsLookupProcessByProcessId");
  if (!g_driver.IoCreateDevice.m_function || !g_driver.IoCreateSymbolicLink.m_function || !g_driver.PsLookupProcessByProcessId.m_function) {
    LOG("[be_pipe] be_ioctl_init: resolve failed\n");
    return false;
  }

  // kdmapper passes DriverObject=NULL; fabricate a minimal one for IoCreateDevice.
  g_fake_driver = (PDRIVER_OBJECT)ExAllocatePoolWithTag(NonPagedPool, sizeof(DRIVER_OBJECT), (ULONG)'BEDV');
  if (!g_fake_driver) {
    LOG("[be_pipe] be_ioctl_init: alloc failed\n");
    return false;
  }
  RtlZeroMemory(g_fake_driver, sizeof(DRIVER_OBJECT));
  g_fake_driver->Type = IO_TYPE_DRIVER;
  g_fake_driver->Size = sizeof(DRIVER_OBJECT);
  for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
    g_fake_driver->MajorFunction[i] = be_dispatch;

  static WCHAR devName[] = BE_DEVICE_NAME;
  static WCHAR linkName[] = BE_LINK_NAME;
  UNICODE_STRING devU, linkU;
  devU.Length = sizeof(devName) - sizeof(WCHAR);
  devU.MaximumLength = sizeof(devName);
  devU.Buffer = devName;
  linkU.Length = sizeof(linkName) - sizeof(WCHAR);
  linkU.MaximumLength = sizeof(linkName);
  linkU.Buffer = linkName;

  NTSTATUS st = g_driver.IoCreateDevice(g_fake_driver, 0, &devU, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &g_be_device);
  if (!NT_SUCCESS(st)) {
    LOG("[be_pipe] IoCreateDevice -> 0x%X\n", st);
    return false;
  }
  st = g_driver.IoCreateSymbolicLink(&linkU, &devU);
  if (!NT_SUCCESS(st)) {
    LOG("[be_pipe] IoCreateSymbolicLink -> 0x%X\n", st);
    return false;
  }

  LOG("[be_pipe] IOCTL device \\??\\be_pipe ready (READ/WRITE/MAINBASE)\n");
  return true;
}

} // namespace hooks
