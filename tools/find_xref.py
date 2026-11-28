#!/usr/bin/env python3
"""Find RIP-relative xrefs to a given string inside a PE via displacement scan."""
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

def main():
    path = sys.argv[1]
    target = sys.argv[2].encode("utf-8")
    data = open(path, "rb").read()
    e = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    so = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    sb = opt + so
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    sections = []
    for i in range(nsec):
        s = sb + i * 40
        name = data[s:s + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vs, va, sr, pr = struct.unpack_from("<IIII", data, s + 8)
        sections.append((name, va, vs, pr, sr))
    def rva2off(rva):
        for (name, va, vs, pr, sr) in sections:
            span = max(vs, sr)
            if va <= rva < va + span and sr:
                return pr + (rva - va)
        return None
    # locate string
    off = data.find(target)
    if off == -1:
        print("string not found"); return
    # map file offset to RVA
    str_rva = None
    for (name, va, vs, pr, sr) in sections:
        if pr <= off < pr + sr:
            str_rva = va + (off - pr)
            break
    print(f"string file off 0x{off:x} in section, RVA 0x{str_rva:x}, VA 0x{image_base + str_rva:x}")
    # scan all executable sections for lea/mov rip-relative disp32 == str_rva - (insn_end_rva)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    hits = []
    for (name, va, vs, pr, sr) in sections:
        if not sr:
            continue
        raw = data[pr:pr + sr]
        for i in range(0, len(raw) - 7):
            b0 = raw[i]
            if b0 in (0x48, 0x4C) and i + 7 <= len(raw):
                b1 = raw[i + 1]
                if b1 in (0x8D, 0x8B, 0x3B, 0x89, 0x39, 0xC7):
                    modrm = raw[i + 2]
                    if (modrm & 0xC7) == 0x05:  # [rip+disp32]
                        disp = struct.unpack_from("<i", raw, i + 3)[0]
                        insn_va = image_base + va + i
                        target_va = insn_va + 7 + disp
                        if target_va == image_base + str_rva:
                            hits.append(insn_va)
    print("xref hits (VA):")
    for h in hits:
        print(f"  0x{h:x}")
        code = data[rva2off(h - image_base):rva2off(h - image_base) + 16]
        for insn in md.disasm(code, h):
            print(f"    {insn.mnemonic} {insn.op_str}")
            break

if __name__ == "__main__":
    main()
