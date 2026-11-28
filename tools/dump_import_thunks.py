#!/usr/bin/env python3
"""Dump import thunk layout for a given function name."""
import struct
import sys

path, target = sys.argv[1], sys.argv[2].encode()
d = open(path, "rb").read()
e = struct.unpack_from("<I", d, 0x3C)[0]
coff = e + 4
nsec = struct.unpack_from("<H", d, coff + 2)[0]
so = struct.unpack_from("<H", d, coff + 16)[0]
opt = coff + 20
magic = struct.unpack_from("<H", d, opt)[0]
dirs = opt + (112 if magic == 0x20B else 96)
imp_rva, imp_size = struct.unpack_from("<II", d, dirs + 8)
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

print("import dir RVA", hex(imp_rva))
o = r2o(imp_rva)
i = 0
while True:
    desc = o + i * 20
    oft, tds, fwd, name_rva, ft = struct.unpack_from("<IIIII", d, desc)
    if oft == 0 and ft == 0 and name_rva == 0:
        break
    dll = d[r2o(name_rva):].split(b"\x00", 1)[0].decode()
    print("DLL:", dll, "OFT", hex(oft), "FT(IAT)", hex(ft))
    j = 0
    while True:
        t_oft = oft + j * 8
        t_ft = ft + j * 8
        val_oft = struct.unpack_from("<Q", d, r2o(t_oft))[0] if r2o(t_oft) else 0
        val_ft = struct.unpack_from("<Q", d, r2o(t_ft))[0] if r2o(t_ft) else 0
        if val_oft == 0:
            break
        if val_oft & 0x8000000000000000:
            nm = f"ordinal {val_oft & 0xFFFF}"
        else:
            hno = r2o(val_oft & 0xFFFFFFFF)
            nm = d[hno + 2:].split(b"\x00", 1)[0].decode("ascii", "replace")
        if nm == target.decode():
            print(f"  MATCH {nm}: hint/name RVA {hex(val_oft & 0xFFFFFFFF)}, IAT slot RVA {hex(t_ft)}, IAT file content {hex(val_ft)}")
            print(f"  name string at RVA {hex(val_oft & 0xFFFFFFFF)}")
        j += 1
    i += 1
