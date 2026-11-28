#!/usr/bin/env python3
import json
import sys

d = json.load(open(sys.argv[1], encoding="utf-16"))
x = d[0]
print("=== ntoskrnl imports ===")
for imp in x["imports"]:
    if imp["dll"].lower().startswith("ntos"):
        names = [f["name"] for f in imp["functions"] if f["name"]]
        print(len(names), "functions:")
        for n in names:
            print("  ", n)
print("=== fltmgr imports ===")
for imp in x["imports"]:
    if "FLTMGR" in imp["dll"].upper():
        names = [f["name"] for f in imp["functions"] if f["name"]]
        for n in names:
            print("  ", n)
