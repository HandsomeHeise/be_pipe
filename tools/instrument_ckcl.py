#!/usr/bin/env python3
"""Byte-safe instrumentation of KHook::Initialize ETW failures."""
import sys

path = sys.argv[1]
d = open(path, "rb").read()

repls = [
    (b"if (!NT_SUCCESS(EventTraceControl(EtwpUpdateTrace)))",
     b"NTSTATUS sUpd1 = EventTraceControl(EtwpUpdateTrace); if (!NT_SUCCESS(sUpd1))"),
    (b"if (!NT_SUCCESS(EventTraceControl(EtwpStartTrace)))",
     b"NTSTATUS sStart = EventTraceControl(EtwpStartTrace); if (!NT_SUCCESS(sStart))"),
    (b'"[%s] start ckcl fail \\n", __FUNCTION__',
     b'"[%s] start ckcl fail status=0x%X \\n", __FUNCTION__, sStart'),
    (b"if (!NT_SUCCESS(EventTraceControl(EtwpUpdateTrace)))",
     b"NTSTATUS sUpd2 = EventTraceControl(EtwpUpdateTrace); if (!NT_SUCCESS(sUpd2))"),
    (b'"[%s] syscall ckcl fail \\n", __FUNCTION__',
     b'"[%s] syscall ckcl fail status=0x%X \\n", __FUNCTION__, sUpd2'),
]

for old, new in repls:
    n = d.count(old)
    print(repr(old[:40]), "occurrences:", n)
    if n == 0:
        print("  -> NOT FOUND, abort")
        sys.exit(1)
    d = d.replace(old, new, 1)

open(path, "wb").write(d)
print("patched ok")
