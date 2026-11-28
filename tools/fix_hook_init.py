#!/usr/bin/env python3
"""Byte-safe patch: re-assert m_DetectThreadStatus=true at Initialize entry."""
import sys

path = sys.argv[1]
d = open(path, "rb").read()
old = b"                if (!m_DetectThreadStatus) return false;"
new = (b"                m_DetectThreadStatus = true; // kdmapper fix: CRT init skipped\r\n"
       b"                if (!m_DetectThreadStatus) return false;")
count = d.count(old)
print("occurrences:", count)
if count != 1:
    sys.exit(1)
open(path, "wb").write(d.replace(old, new, 1))
print("patched")
