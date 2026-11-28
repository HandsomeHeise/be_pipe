#!/usr/bin/env python3
"""Byte-safe: runtime-resolve NtTraceControl / KeQueryPerformanceCounter /
ZwQuerySystemInformation instead of relying on kdmapper import patching."""
import sys

HOOK = r"C:\Users\Shadow\be_bypass\third_party\InfinityHookPro\InfinityHookPro\hook.cpp"
UTIL = r"C:\Users\Shadow\be_bypass\third_party\InfinityHookPro\InfinityHookPro\utils.hpp"

def patch(path, pairs):
    d = open(path, "rb").read()
    for old, new in pairs:
        n = d.count(old)
        print(f"{path.split(chr(92))[-1]}: {old[:48]!r} -> {n} occurrence(s)")
        if n == 0:
            print("  NOT FOUND, aborting")
            sys.exit(1)
        d = d.replace(old, new)
    open(path, "wb").write(d)
    print(f"{path.split(chr(92))[-1]}: patched")

# ---------------- hook.cpp ----------------
ns_open = b"namespace KHook\r\n{\r\n        InfinityCallbackPtr m_InfinityCallback = nullptr;"
ns_new = (ns_open +
          b"\r\n        // kdmapper-safe runtime resolution of KeQueryPerformanceCounter\r\n"
          b"        static LONGLONG NTAPI KQpc(LARGE_INTEGER* li)\r\n"
          b"        {\r\n"
          b"            static LONGLONG (NTAPI* pK)(LARGE_INTEGER*) = 0;\r\n"
          b"            if (!pK) { static WCHAR nameK[] = L\"KeQueryPerformanceCounter\"; UNICODE_STRING strK; strK.Length = sizeof(nameK) - sizeof(WCHAR); strK.MaximumLength = sizeof(nameK); strK.Buffer = nameK; pK = (LONGLONG(NTAPI*)(LARGE_INTEGER*))MmGetSystemRoutineAddress(&strK); }\r\n"
          b"            return pK(li);\r\n"
          b"        }\r\n")

old_tc = (b"                DbgPrintEx(0, 0, \"[%s] NtTraceControl ptr=0x%p type=%d\\n\", __FUNCTION__, NtTraceControl, nType);\r\n"
          b"                NTSTATUS ntStatus = NtTraceControl(nType, pProperty, PAGE_SIZE, pProperty, PAGE_SIZE, &nLength);\r\n"
          b"                DbgPrintEx(0, 0, \"[%s] NtTraceControl -> 0x%X\\n\", __FUNCTION__, ntStatus);")
new_tc = (b"                static NTSTATUS (*pNtTraceControl)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG) = 0;\r\n"
          b"                if (!pNtTraceControl) { static WCHAR nameTc[] = L\"NtTraceControl\"; UNICODE_STRING strTc; strTc.Length = sizeof(nameTc) - sizeof(WCHAR); strTc.MaximumLength = sizeof(nameTc); strTc.Buffer = nameTc; pNtTraceControl = (NTSTATUS(*)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG))MmGetSystemRoutineAddress(&strTc); }\r\n"
          b"                DbgPrintEx(0, 0, \"[%s] NtTraceControl ptr=0x%p type=%d\\n\", __FUNCTION__, pNtTraceControl, nType);\r\n"
          b"                NTSTATUS ntStatus = pNtTraceControl(nType, pProperty, PAGE_SIZE, pProperty, PAGE_SIZE, &nLength);\r\n"
          b"                DbgPrintEx(0, 0, \"[%s] NtTraceControl -> 0x%X\\n\", __FUNCTION__, ntStatus);")

patch(HOOK, [
    (ns_open, ns_new),
    (old_tc, new_tc),
    (b"KeQueryPerformanceCounter(NULL)", b"KQpc(NULL)"),
])

# ---------------- utils.hpp ----------------
d = open(UTIL, "rb").read()
# detect indentation: tabs or spaces
if d.count(b"\t\tunsigned long nLength = 0;") > 0:
    ind = b"\t\t"
    ind2 = b"\t"
elif d.count(b"        unsigned long nLength = 0;") > 0:
    ind = b"        "
    ind2 = b"    "
else:
    print("utils.hpp: could not detect indentation")
    sys.exit(1)

old_qsi = (ind + b"unsigned long nLength = 0;\r\n"
           + ind + b"ZwQuerySystemInformation(SystemModuleInformation, &nLength, 0, &nLength);\r\n"
           + ind + b"if (!nLength) return nResult;")
new_qsi = (ind + b"static NTSTATUS (*pZwQSI)(unsigned long, PVOID, ULONG, PULONG) = 0;\r\n"
           + ind + b"if (!pZwQSI) { static WCHAR nameQSI[] = L\"ZwQuerySystemInformation\"; UNICODE_STRING strQSI; strQSI.Length = sizeof(nameQSI) - sizeof(WCHAR); strQSI.MaximumLength = sizeof(nameQSI); strQSI.Buffer = nameQSI; pZwQSI = (NTSTATUS(*)(unsigned long, PVOID, ULONG, PULONG))MmGetSystemRoutineAddress(&strQSI); }\r\n"
           + ind + b"unsigned long nLength = 0;\r\n"
           + ind + b"pZwQSI(SystemModuleInformation, &nLength, 0, &nLength);\r\n"
           + ind + b"if (!nLength) return nResult;")

old_qsi2 = (ind + b"NTSTATUS nStatus = ZwQuerySystemInformation(SystemModuleInformation, pSystemModules, nLength, 0);")
new_qsi2 = (ind + b"NTSTATUS nStatus = pZwQSI(SystemModuleInformation, pSystemModules, nLength, 0);")

patch(UTIL, [
    (old_qsi, new_qsi),
    (old_qsi2, new_qsi2),
])
