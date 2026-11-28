#!/usr/bin/env python3
"""Byte-safe: temporarily set PreviousMode=KernelMode around NtTraceControl."""
import sys

path = r"C:\Users\Shadow\be_bypass\third_party\InfinityHookPro\InfinityHookPro\hook.cpp"
d = open(path, "rb").read()

old = b"                NTSTATUS ntStatus = pNtTraceControl(nType, pProperty, PAGE_SIZE, pProperty, PAGE_SIZE, &nLength);"
new = (b"                PKTHREAD pThTc = KeGetCurrentThread(); UCHAR oldPmTc = *(PUCHAR)((PUCHAR)pThTc + 0x232); *(PUCHAR)((PUCHAR)pThTc + 0x232) = 0;\r\n"
       b"                NTSTATUS ntStatus = pNtTraceControl(nType, pProperty, PAGE_SIZE, pProperty, PAGE_SIZE, &nLength);\r\n"
       b"                *(PUCHAR)((PUCHAR)pThTc + 0x232) = oldPmTc;")

n = d.count(old)
print("occurrences:", n)
if n != 1:
    sys.exit(1)
open(path, "wb").write(d.replace(old, new, 1))
print("patched")
