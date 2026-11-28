#!/usr/bin/env python3
import json
import sys

path = sys.argv[1]
d = json.load(open(path, encoding="utf-16"))
x = d[0]
keys = ["\\device", "\\\\.\\", "ioctl", "flt", "filter", "daisy", "service",
        "battl", "callback", "registry", "\\registry", "\\dosdevices", "\\?\\"]
out = sorted(set(s["s"] for s in x["string_hits"]
                 if any(k in s["s"].lower() for k in keys)))
print("\n".join(out))
print("---")
print("all hits count:", len(x["string_hits"]))
