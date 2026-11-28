#!/usr/bin/env python3
import re
import sys

for path in sys.argv[1:]:
    d = open(path, "rb").read()
    print("===", path, "===")
    for pat in [b"TestSigning", b"Test-Signing", b"testsigning", b"not supported", b"Not supported"]:
        for m in re.finditer(re.escape(pat), d):
            print("  ", pat.decode(), "at", hex(m.start()))
    # UTF-16
    for pat in ["TestSigning", "Test-Signing", "testsigning", "not supported"]:
        p16 = pat.encode("utf-16-le")
        for m in re.finditer(re.escape(p16), d):
            print("  u16:", pat, "at", hex(m.start()))
