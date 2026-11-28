#!/usr/bin/env python3
import struct
import sys

path = sys.argv[1]
d = open(path, "rb").read()
e = struct.unpack_from("<I", d, 0x3C)[0]
coff = e + 4
nsec = struct.unpack_from("<H", d, coff + 2)[0]
so = struct.unpack_from("<H", d, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from("<H", d, opt)[0]
dirs = opt + (112 if magic == 0x20B else 96)
exp_rva, exp_size = struct.unpack_from("<II", d, dirs)
sb = opt + so
sections = []
for i in range(nsec):
    name, vs, va, sr, pr = struct.unpack_from("<8sIIII", d, sb + i * 40)
    sections.append((name, vs, va, sr, pr))

def r2o(rva):
    for (name, vs, va, sr, pr) in sections:
        if sr and va <= rva < va + max(vs, sr):
            return pr + rva - va
    return None

o = r2o(exp_rva)
c, tds, maj, min_, namer, base, nf, nn, af, an, ao = struct.unpack_from("<IIHHIIIIIII", d, o)
names = []
for i in range(nn):
    nr = struct.unpack_from("<I", d, r2o(an) + i * 4)[0]
    no = r2o(nr)
    names.append(d[no:].split(b"\x00", 1)[0].decode("ascii", "replace"))

print("total exports:", len(names))
print("TraceControl matches:", [x for x in names if "TraceControl" in x])
