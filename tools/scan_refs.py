#!/usr/bin/env python3
"""Scan all RIP-relative instructions in a PE's executable sections for references
into a window around a target string VA."""
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

def main():
    path, target_va, win = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 0)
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
        chars = struct.unpack_from("<I", data, s + 36)[0]
        sections.append((name, va, vs, pr, sr, chars))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    md.skipdata = True
    print(f"scanning for refs into [0x{target_va - win:x}, 0x{target_va + win:x}]")
    total = 0
    for (name, va, vs, pr, sr, chars) in sections:
        if not (chars & 0x20000000) or not sr:  # MEM_EXECUTE
            continue
        raw = data[pr:pr + sr]
        base = image_base + va
        for insn in md.disasm(raw, base):
            total += 1
            if insn.mnemonic.startswith("j") or insn.mnemonic == "call":
                op = insn.op_str
                if "[" in op and "rip" in op:
                    # parse target: e.g. "qword ptr [rip + 0x1234]"
                    import re
                    m = re.search(r"\[rip \+ ([-0-9a-fA-Fx]+)\]", op)
                    if m:
                        d = int(m.group(1), 16)
                        t = insn.address + insn.size + d
                        if target_va - win <= t <= target_va + win:
                            print(f"0x{insn.address:x}: {insn.mnemonic} {op} -> 0x{t:x}")
            elif insn.mnemonic in ("lea", "mov", "cmp", "add", "sub", "push", "test"):
                op = insn.op_str
                import re
                m = re.search(r"\[rip \+ ([-0-9a-fA-Fx]+)\]", op)
                if m:
                    d = int(m.group(1), 16)
                    t = insn.address + insn.size + d
                    if target_va - win <= t <= target_va + win:
                        print(f"0x{insn.address:x}: {insn.mnemonic} {op} -> 0x{t:x}")
    print("instructions scanned:", total)

if __name__ == "__main__":
    main()
