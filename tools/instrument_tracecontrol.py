#!/usr/bin/env python3
"""Byte-safe: log the resolved NtTraceControl pointer + status."""
import sys

path = sys.argv[1]
d = open(path, "rb").read()

old = b"                NTSTATUS ntStatus = NtTraceControl(nType, pProperty, PAGE_SIZE, pProperty, PAGE_SIZE, &nLength);"
new = (b"                DbgPrintEx(0, 0, \"[%s] NtTraceControl ptr=0x%p type=%d\\n\", __FUNCTION__, NtTraceControl, nType);\r\n"
       b"                NTSTATUS ntStatus = NtTraceControl(nType, pProperty, PAGE_SIZE, pProperty, PAGE_SIZE, &nLength);\r\n"
       b"                DbgPrintEx(0, 0, \"[%s] NtTraceControl -> 0x%X\\n\", __FUNCTION__, ntStatus);")

n = d.count(old)
print("occurrences:", n)
if n != 1:
    sys.exit(1)
open(path, "wb").write(d.replace(old, new, 1))
print("patched")
