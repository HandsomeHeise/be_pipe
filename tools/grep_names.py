#!/usr/bin/env python3
"""Grep raw bytes for pipe/device-name-ish UTF-16 and ASCII strings."""
import re
import sys

for path in sys.argv[1:]:
    d = open(path, "rb").read()
    print("===", path, "===")
    seen = set()
    # UTF-16LE strings
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", d):
        s = m.group(0).decode("utf-16-le")
        low = s.lower()
        if any(k in low for k in ("pipe", "battleye", "battl", "\\??\\", "\\device", "named")):
            if s not in seen:
                seen.add(s)
                print("  u16:", repr(s))
    # ASCII strings
    for m in re.finditer(rb"[\x20-\x7e]{6,}", d):
        s = m.group(0).decode("ascii")
        low = s.lower()
        if any(k in low for k in ("pipe", "\\??\\battl", "named")):
            if s not in seen:
                seen.add(s)
                print("  asc:", repr(s))
