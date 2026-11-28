#!/usr/bin/env python3
"""Fix KQpc helper: return LARGE_INTEGER (callers assign it directly)."""
import sys

path = r"C:\Users\Shadow\be_bypass\third_party\InfinityHookPro\InfinityHookPro\hook.cpp"
d = open(path, "rb").read()

old = (b"        static LONGLONG NTAPI KQpc(LARGE_INTEGER* li)\r\n"
       b"        {\r\n"
       b"            static LONGLONG (NTAPI* pK)(LARGE_INTEGER*) = 0;\r\n"
       b"            if (!pK) { static WCHAR nameK[] = L\"KeQueryPerformanceCounter\"; UNICODE_STRING strK; strK.Length = sizeof(nameK) - sizeof(WCHAR); strK.MaximumLength = sizeof(nameK); strK.Buffer = nameK; pK = (LONGLONG(NTAPI*)(LARGE_INTEGER*))MmGetSystemRoutineAddress(&strK); }\r\n"
       b"            return pK(li);\r\n"
       b"        }")

new = (b"        static LARGE_INTEGER NTAPI KQpc(LARGE_INTEGER* li)\r\n"
       b"        {\r\n"
       b"            static LONGLONG (NTAPI* pK)(LARGE_INTEGER*) = 0;\r\n"
       b"            if (!pK) { static WCHAR nameK[] = L\"KeQueryPerformanceCounter\"; UNICODE_STRING strK; strK.Length = sizeof(nameK) - sizeof(WCHAR); strK.MaximumLength = sizeof(nameK); strK.Buffer = nameK; pK = (LONGLONG(NTAPI*)(LARGE_INTEGER*))MmGetSystemRoutineAddress(&strK); }\r\n"
       b"            LARGE_INTEGER r; r.QuadPart = pK(li); return r;\r\n"
       b"        }")

n = d.count(old)
print("occurrences:", n)
if n != 1:
    sys.exit(1)
open(path, "wb").write(d.replace(old, new, 1))
print("patched")
