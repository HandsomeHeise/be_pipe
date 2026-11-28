#!/usr/bin/env python3
"""Disassemble around a file offset in a PE, with correct section mapping."""
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

def main():
    path = sys.argv[1]
    foff = int(sys.argv[2], 16)
    length = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x300
    data = open(path, "rb").read()
    e = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    so = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32plus = magic == 0x20B
    image_base = struct.unpack_from("<Q" if pe32plus else "<I", data, opt + 24)[0]
    sb = opt + so
    va = None
    for i in range(nsec):
        s = sb + i * 40
        name = data[s:s + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vs, v, sr, pr = struct.unpack_from("<IIII", data, s + 8)
        if pr <= foff < pr + sr:
            va = image_base + v + (foff - pr)
            break
    if va is None:
        print("not in any section"); return
    md = Cs(CS_ARCH_X86, CS_MODE_64 if pe32plus else CS_MODE_32)
    code = data[foff:foff + length]
    for insn in md.disasm(code, va):
        print(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")

if __name__ == "__main__":
    main()
