#!/usr/bin/env python3
"""Dependency-free PE reconnaissance for native Windows binaries.

Dumps headers, sections, exports, imports, ASCII/UTF-16LE strings, and
BattleEye-relevant string hits. No third-party packages.
"""
import sys
import os
import json
import struct

KEYWORDS = [
    "battle", "battl", "be", "cheat", "tamper", "guard", "driver", "daisy",
    "ioctl", "device", "callback", "obregister", "psset", "ntoskrnl", "hal",
    "report", "scan", "integrity", "hypervisor", "vmx", "svm", "ept", "slat",
    "winhttp", "winsock", "send", "http", "https", "url", "master", "gameid",
    "paradise", "protect", "handle", "strip", "filter", "minifilter", "piddb",
    "unloaded", "signed", "testsigning", "certificate", "service", "patchguard",
    "kernel", "ring0", "sys", ".sys", "ioctl", "deviceiocontrol", "version",
    "screenshot", "hwid", "hardware", "signature", "hash", "crc", "checksum",
]

def u8(d, o): return d[o]
def u16(d, o): return struct.unpack_from("<H", d, o)[0]
def u32(d, o): return struct.unpack_from("<I", d, o)[0]
def u64(d, o): return struct.unpack_from("<Q", d, o)[0]

def parse_pe(path):
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        raise ValueError("not MZ")
    e_lfanew = u32(data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("not PE")
    coff = e_lfanew + 4
    machine = u16(data, coff + 0)
    num_sections = u16(data, coff + 2)
    time_date_stamp = u32(data, coff + 4)
    size_opt = u16(data, coff + 16)
    characteristics = u16(data, coff + 18)
    opt = coff + 20
    magic = u16(data, opt + 0)
    pe32plus = (magic == 0x20B)
    addr_entry = u32(data, opt + 16)
    if pe32plus:
        image_base = u64(data, opt + 24)
        num_dirs_off = opt + 108
        dir_base = opt + 112
    else:
        image_base = u32(data, opt + 28)
        num_dirs_off = opt + 92
        dir_base = opt + 96
    num_dirs = u32(data, num_dirs_off)
    dirs = []
    for i in range(min(num_dirs, 16)):
        rva = u32(data, dir_base + i * 8)
        size = u32(data, dir_base + i * 8 + 4)
        dirs.append({"rva": rva, "size": size})
    sec_base = opt + size_opt
    sections = []
    for i in range(num_sections):
        s = sec_base + i * 40
        name = data[s:s + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        sections.append({
            "name": name,
            "virtual_size": u32(data, s + 8),
            "virtual_address": u32(data, s + 12),
            "size_raw": u32(data, s + 16),
            "ptr_raw": u32(data, s + 20),
            "characteristics": u32(data, s + 36),
        })

    def rva2off(rva):
        if rva == 0:
            return None
        for s in sections:
            start = s["virtual_address"]
            span = max(s["virtual_size"], s["size_raw"])
            if start <= rva < start + span:
                off = s["ptr_raw"] + (rva - start)
                if 0 <= off < len(data):
                    return off
        # header region
        if rva < len(data):
            return rva
        return None

    def read_cstr_at_off(off, maxlen=4096):
        if off is None or off >= len(data):
            return ""
        end = data.find(b"\x00", off, off + maxlen)
        if end == -1:
            end = min(off + maxlen, len(data))
        return data[off:end].decode("ascii", "replace")

    def read_cstr_rva(rva):
        return read_cstr_at_off(rva2off(rva))

    # ---- exports ----
    exports = {"name": None, "base": None, "functions": [], "dll": None}
    if len(dirs) > 0 and dirs[0]["rva"]:
        eoff = rva2off(dirs[0]["rva"])
        if eoff is not None:
            (e_chars, e_tds, e_maj, e_min, e_name_rva, e_base,
             num_funcs, num_names, addr_funcs, addr_names, addr_ordinals) = \
                struct.unpack_from("<IIHHIIIIIII", data, eoff)
            exports["dll"] = read_cstr_rva(e_name_rva)
            exports["name"] = exports["dll"]
            exports["base"] = e_base
            funcs_off = rva2off(addr_funcs)
            names_off = rva2off(addr_names)
            ords_off = rva2off(addr_ordinals)
            name_map = {}
            if names_off is not None and ords_off is not None:
                for i in range(num_names):
                    nrva = u32(data, names_off + i * 4)
                    ordinal = u16(data, ords_off + i * 2)
                    name_map[ordinal] = read_cstr_rva(nrva)
            fbase = dirs[0]["rva"]
            fend = fbase + dirs[0]["size"]
            for i in range(num_funcs):
                func_rva = u32(data, funcs_off + i * 4) if funcs_off is not None else 0
                name = name_map.get(i)
                forwarded = None
                if func_rva and fbase <= func_rva < fend:
                    forwarded = read_cstr_rva(func_rva)
                if func_rva or name is not None:
                    exports["functions"].append({
                        "ordinal": e_base + i,
                        "name": name,
                        "rva": func_rva,
                        "forwarded": forwarded,
                    })

    # ---- imports ----
    imports = []
    if len(dirs) > 1 and dirs[1]["rva"]:
        ioff = rva2off(dirs[1]["rva"])
        thunk_size = 8 if pe32plus else 4
        ord_flag = 0x8000000000000000 if pe32plus else 0x80000000
        if ioff is not None:
            idx = 0
            while True:
                desc = ioff + idx * 20
                orig_first, tds, fwd, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc)
                if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                    break
                dll = read_cstr_rva(name_rva)
                thunk_rva = orig_first or first_thunk
                thunk_off = rva2off(thunk_rva)
                funcs = []
                if thunk_off is not None:
                    j = 0
                    while True:
                        t = thunk_off + j * thunk_size
                        val = u64(data, t) if pe32plus else u32(data, t)
                        if val == 0:
                            break
                        if val & ord_flag:
                            funcs.append({"ordinal": val & 0xFFFF, "name": None})
                        else:
                            hint_rva = val & 0x7FFFFFFFFFFFFFFF if pe32plus else val & 0x7FFFFFFF
                            noff = rva2off(hint_rva)
                            funcs.append({"ordinal": None, "name": read_cstr_at_off(noff + 2 if noff is not None else None)})
                        j += 1
                imports.append({"dll": dll, "functions": funcs})
                idx += 1
                if idx > 10000:
                    break

    # ---- strings ----
    strings = []
    # ASCII
    n = len(data)
    i = 0
    while i < n:
        if 32 <= data[i] < 127:
            j = i
            while j < n and 32 <= data[j] < 127:
                j += 1
            if j - i >= 4:
                strings.append({"enc": "ascii", "off": i, "s": data[i:j].decode("ascii", "replace")})
            i = j
        else:
            i += 1
    # UTF-16LE
    i = 0
    while i + 1 < n:
        if 32 <= data[i] < 127 and data[i + 1] == 0:
            j = i
            buf = bytearray()
            while j + 1 < n and 32 <= data[j] < 127 and data[j + 1] == 0:
                buf.append(data[j])
                j += 2
            if len(buf) >= 4:
                strings.append({"enc": "utf16", "off": i, "s": buf.decode("ascii", "replace")})
            i = j
        else:
            i += 1

    def is_hit(s):
        low = s.lower()
        for k in KEYWORDS:
            if k in low:
                return True
        return False

    string_hits = [s for s in strings if is_hit(s["s"])]

    return {
        "path": os.path.abspath(path),
        "size": len(data),
        "machine": hex(machine),
        "pe32plus": pe32plus,
        "image_base": image_base,
        "address_of_entry_point": addr_entry,
        "characteristics": hex(characteristics),
        "time_date_stamp": time_date_stamp,
        "num_sections": num_sections,
        "sections": sections,
        "data_directories": dirs,
        "exports": exports,
        "imports": imports,
        "string_count": len(strings),
        "string_hits": string_hits,
    }

def main():
    out = []
    for p in sys.argv[1:]:
        try:
            out.append(parse_pe(p))
        except Exception as e:
            out.append({"path": p, "error": str(e)})
    json.dump(out, sys.stdout, indent=2)

if __name__ == "__main__":
    main()
