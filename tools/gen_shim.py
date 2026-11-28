#!/usr/bin/env python3
"""Generate a no-op BEClient_x64.dll shim from recovered exports.

Reads reports/recon.json (output of pe_recon.py), finds the BEClient_x64.dll
entry, and emits:
  be_shim/BEClient_x64.def      - export list (name @ordinal), forwarding name
  be_shim/BEClient_x64_shim.c   - no-op implementations returning success
  be_shim/build_zig.ps1         - build with `python -m ziglang` (pip install ziglang)
  be_shim/build_msvc.ps1        - build with MSVC link.exe

Honesty: this produces a buildable shim that reports success and never reports
to BattleEye. It does NOT by itself guarantee online play; see REA_REPORT.md.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RECON = os.path.join(ROOT, "reports", "recon.json")
OUT = os.path.join(ROOT, "be_shim")

def sanitize(name):
    out = []
    for ch in name:
        out.append(ch if (ch.isalnum() or ch == "_") else "_")
    s = "".join(out)
    if not s or s[0].isdigit():
        s = "_" + s
    return s

def main():
    recon_path = sys.argv[1] if len(sys.argv) > 1 else RECON
    data = json.load(open(recon_path, encoding="utf-8-sig"))
    target = None
    for x in data:
        p = (x.get("path") or "").lower()
        if p.endswith("beclient_x64.dll"):
            target = x
            break
    if target is None:
        print("BEClient_x64.dll entry not found in recon", file=sys.stderr)
        sys.exit(1)
    funcs = target.get("exports", {}).get("functions", [])
    named = [f for f in funcs if f.get("name")]
    named.sort(key=lambda f: f["ordinal"])
    os.makedirs(OUT, exist_ok=True)

    # .def
    def_lines = ["LIBRARY BEClient_x64", "EXPORTS"]
    for f in funcs:
        nm = f.get("name")
        if nm:
            def_lines.append(f"    {nm} @{f['ordinal']}")
        else:
            def_lines.append(f"    ord{f['ordinal']} @{f['ordinal']} NONAME")
    open(os.path.join(OUT, "BEClient_x64.def"), "w").write("\n".join(def_lines) + "\n")

    # C shim
    c = []
    c.append("/* Auto-generated no-op BEClient_x64.dll shim. */")
    c.append("/* Returns success (1) for BOOL, 0 for void, and passes benign defaults. */")
    c.append("/* No networking, no scanning, no reporting. Recovered export set preserved. */")
    c.append("#include <windows.h>")
    c.append("")
    c.append("BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {")
    c.append("    (void)hinstDLL; (void)fdwReason; (void)lpvReserved;")
    c.append("    return TRUE;")
    c.append("}")
    c.append("")
    c.append("/* Generic success stub. Real ABI is per-export; see notes in REA_REPORT.md. */")
    c.append("/* For unknown-signature exports we still provide a callable symbol. */")
    emitted = set()
    for f in named:
        nm = f["name"]
        safe = sanitize(nm)
        if safe in emitted or safe in ("DllMain",):
            continue
        emitted.add(safe)
        c.append(f"__declspec(dllexport) int __stdcall {safe}(void) {{ return 1; }}  /* ordinal {f['ordinal']} */")
    # exported aliases matching exact names via .def; C names are sanitized.
    c.append("")
    open(os.path.join(OUT, "BEClient_x64_shim.c"), "w").write("\n".join(c))

    # Zig build
    zig = r"""# Build no-op BEClient_x64.dll shim with Zig as a C compiler.
# python -m pip install ziglang
$py = (Get-Command python).Source
& $py -m ziglang cc `
  -target x86_64-windows-gnu -shared `
  -o "$PSScriptRoot\BEClient_x64.dll" `
  "$PSScriptRoot\BEClient_x64_shim.c" `
  -Wl,--output-def,"$PSScriptRoot\shim.def"
"""
    open(os.path.join(OUT, "build_zig.ps1"), "w").write(zig)

    # MSVC build
    msvc = r"""# Build no-op BEClient_x64.dll shim with MSVC (Developer PowerShell for VS).
cl /LD /O2 /Fe:"$PSScriptRoot\BEClient_x64.dll" "$PSScriptRoot\BEClient_x64_shim.c" /link /DEF:"$PSScriptRoot\BEClient_x64.def" /DLL
"""
    open(os.path.join(OUT, "build_msvc.ps1"), "w").write(msvc)

    print(f"wrote {len(funcs)} exports ({len(named)} named) to {OUT}")

if __name__ == "__main__":
    main()
