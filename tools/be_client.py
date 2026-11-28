#!/usr/bin/env python3
"""External-cheat test client for be_pipe (read/write game memory via IOCTL)."""
import ctypes
import struct
import sys
from ctypes import wintypes

# IOCTL codes must match be_ioctl.cpp (METHOD_BUFFERED, 0x800 range)
CTL_CODE = lambda t, f, m, a: (t << 16) | (a << 14) | (f << 2) | m
IOCTL_BE_READ = CTL_CODE(0x8000, 0x800, 0, 0)      # METHOD_BUFFERED=0, FILE_ANY_ACCESS=0
IOCTL_BE_WRITE = CTL_CODE(0x8000, 0x801, 0, 0)
IOCTL_BE_MAINBASE = CTL_CODE(0x8000, 0x802, 0, 0)

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                 ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                     ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                     ctypes.c_void_p]
kernel32.DeviceIoControl.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

class BE_REQ(ctypes.Structure):
    _fields_ = [("pid", ctypes.c_uint32), ("addr", ctypes.c_uint64), ("size", ctypes.c_uint32)]

class BE_BASE_OUT(ctypes.Structure):
    _fields_ = [("base", ctypes.c_uint64), ("size", ctypes.c_uint64)]


class BeClient:
    def __init__(self):
        self.h = kernel32.CreateFileW(r"\\.\be_pipe", GENERIC_READ | GENERIC_WRITE, 0,
                                      None, OPEN_EXISTING, 0, None)
        if self.h == INVALID_HANDLE_VALUE or self.h == 0:
            raise OSError(f"CreateFile failed, GetLastError={ctypes.get_last_error()}")

    def close(self):
        kernel32.CloseHandle(self.h)

    def _ioctl(self, code, inbuf, outlen):
        out = ctypes.create_string_buffer(outlen or 1)
        ret = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(self.h, code, inbuf, len(inbuf), out, outlen or 1,
                                      ctypes.byref(ret), None)
        if not ok:
            raise OSError(f"DeviceIoControl failed, GetLastError={ctypes.get_last_error()}")
        return out.raw[:ret.value]

    def read(self, pid, addr, size):
        req = BE_REQ(pid, addr, size)
        data = self._ioctl(IOCTL_BE_READ, bytes(req), size)
        return data

    def write(self, pid, addr, data):
        req = BE_REQ(pid, addr, len(data))
        self._ioctl(IOCTL_BE_WRITE, bytes(req) + data, 0)

    def main_base(self, pid):
        req = BE_REQ(pid, 0, 0)
        raw = self._ioctl(IOCTL_BE_MAINBASE, bytes(req), ctypes.sizeof(BE_BASE_OUT))
        out = BE_BASE_OUT.from_buffer_copy(raw)
        return out.base, out.size


def main():
    if len(sys.argv) < 2:
        print("usage: be_client.py <pid> [read <addr> <size>] [mainbase] [write <addr> <hexbytes>]")
        sys.exit(1)

    pid = int(sys.argv[1], 0)
    c = BeClient()

    if len(sys.argv) >= 3 and sys.argv[2] == "mainbase":
        base, size = c.main_base(pid)
        print(f"main module base: 0x{base:X}, first region 0x{size:X}")
        head = c.read(pid, base, 0x40)
        print("first bytes:", head[:16].hex(), "ascii:", "".join(chr(b) if 32 <= b < 127 else "." for b in head[:16]))

    elif len(sys.argv) >= 5 and sys.argv[2] == "read":
        addr = int(sys.argv[3], 0)
        size = int(sys.argv[4], 0)
        data = c.read(pid, addr, size)
        print(f"read 0x{size:X} @ 0x{addr:X}:")
        print(data.hex())

    elif len(sys.argv) >= 5 and sys.argv[2] == "write":
        addr = int(sys.argv[3], 0)
        data = bytes.fromhex(sys.argv[4])
        c.write(pid, addr, data)
        print(f"wrote {len(data)} bytes @ 0x{addr:X}")

    else:
        base, size = c.main_base(pid)
        print(f"pid {pid}: main module base 0x{base:X} (demo only)")

    c.close()


if __name__ == "__main__":
    main()
