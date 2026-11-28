# BattleEye on GTA V Enhanced — analysis + built artifacts

Target: `D:\GTA5\Grand Theft Auto V Enhanced` (GameID `paradiseenhanced`)

## Tooling now working

- REA MCP server connected (rea-agents 6.10.1, 263 tools).
- Ghidra 12.2 (`C:\Users\Shadow\ghidra\ghidra_12.2_PUBLIC`) + Temurin JDK 25; provider green.
- REA registration: `~/.config/opencode/opencode.json` (environment: `GHIDRA_INSTALL_DIR`, `JAVA_HOME`); backup `opencode.json.bak`.
- Local tools: `tools/pe_recon.py`, `tools/find_xref.py`, `tools/scan_refs.py`, `tools/disasm_at.py` (Python + capstone 5.0.9).
- Zig 0.17.1 (pip `ziglang`) as C compiler for the shim; no WDK/MSVC yet.

## Verified findings (REA/Ghidra evidence + local recon)

### BattlEye folder layout (observed)
`BattlEye\`: `BEClient_x64.dll`, `BEClient_x64.cfg` (GameID paradiseenhanced, MasterPort 61475), `BEService_x64.exe`, `BEServer_x64.dll`, `BEServer_x64.cfg`, `BELauncher.ini` (GameID, BasePort 61478, 64BitExe=GTA5_Enhanced.exe, SilentInstall=-1, PrivacyBox=1), `EULA/`, `Privacy/`, `Text/`, `Licenses.txt`. No `.sys` anywhere in the game dir; no `BEDaisy.sys`/`Common Files\BattlEye` present on this machine (BE driver installs at runtime; not observed here).

### `BEClient_x64.dll` (sha256 87c13eafe…) — packed
- PE32+, image base 0x180000000. `.text/.rdata/.data/.pdata/_RDATA` have `SizeOfRawData=0` → **no code on disk**; real bytes live in custom sections `.be0` (exec, no raw), `.be1` (RW, raw 512@0x400), `.be2` (**RWX**, raw 10,300,416@0x600, **entropy 7.888** ≈ encrypted/compressed), `.reloc`.
- **Exports exactly 2**: `GetVer`@1 (RVA 0x9A10), `Init`@2 (RVA 0x9A20).
- Ghidra: `Init`@0x180009a20 is uninitialized memory (bad-instruction pseudocode) — confirmed packed.
- Entry point RVA 0xD9EBB8 is inside `.be2` with real bytes: `entry -> FUN_180d89506 -> FUN_180ecad44 -> FUN_180e4d3fa`; stub is obfuscated (`MOV ECX,0x7e1a0dbb; NOT CX; LEA RDX,[RCX+RCX+0x738b6a24]; JMP`). Static unpacking of `.be2` = real work (runtime dump or deeper stub tracing).

### `BEServer_x64.dll` (sha256 b84591d8…) — NOT packed
- Same export layout as BEClient (GetVer@0x18001a520, Init@0x18001a530, 16-byte spacing) → same code family; used as ABI reference.
- **`GetVer` returns 0xDC (220).**
- **`Init` signature** (decompiled):
  ```c
  ulonglong Init(int param_1, char** param_2, void** param_3, PDWORD param_4)
  ```
  - `param_1` = entry count; controls how many slots of `param_3` are filled (`if (0xf < param_1) param_3[7] = …`, `if (5 < param_1) param_3[0x16] = …`, up to index 0x20+).
  - `param_2` = game data strings (`strncmp(*param_2,"ArmA 2 OA",9)`; `DAT = param_2[3]`).
  - `param_3` = OUT callback table filled with BE functions (game-specific branches keyed on a global GameID string compared against `arma2oa`, `arma3`, `dayz`, `armar`, `h1z1`, `ark`, `arksotf`, `pubg`, `atlas`).
  - `param_4` = PDWORD out.
  - Body: `WSAStartup(0x202)`, `GetTickCount`, `GetModuleFileNameW`, `EnterCriticalSection`, reads `bans.txt`, `scripts.txt`, server setup.
- 993 procedures, 646 strings, full decompilable.

### `GTA5_Enhanced.exe` (sha256 b48e80f5…) — game
- PE32+, 55.8 MB, 49 import DLLs. **Does not import `BEClient_x64.dll` statically** → loads it dynamically (LoadLibrary path `BattlEye/BEClient_x64.dll`).
- Strings observed: `BattlEye/BEClient_x64.dll`, `BattlEye/BEServer_x64.dll`, and **`nobattleye`** (a game launch switch that skips BattleEye — needs offline testing; online will likely be rejected server-side).
- No direct RIP-relative refs to the full-path string in executable sections (found via local capstone scan of 18.9M instructions); likely constructed/indirected → still to locate the exact LoadLibrary/GetProcAddress/Init call site (Ghidra full analysis of this 55 MB binary exceeded the 25-min startup budget; revisit with analyzer overrides or runtime observation).

### `GTA5_Enhanced_BE.exe` (sha256 5e7b3694…) — BE launcher
- **32-bit PE32**, 1.6 MB, also BattleEye-packed (`.be0` section; string table, indirect refs). Strings: `\BattlEye\BEService_`, `BattlEye\BEService`, `\BEService`, `\BattlEye\BEService.exe`, `\BEService.exe`, `BEService` (UTF-16) — launches `BattlEye\BEService_x64.exe` as the service that then starts `GTA5_Enhanced.exe` protected. Direct xrefs not linked (packed); exact command line still to recover.

## Built artifacts (verified)

- `be_shim/BEClient_x64.dll` — **built** (Zig 0.17.1, x86_64-windows-gnu). Verified exports: `GetVer`@1, `Init`@2.
  - `GetVer` returns **220** (matches real BE version value 0xDC).
  - `Init(count, gameInfo, callbacks, out)`: fills `callbacks[0..count-1]` (bounded 128) with no-op stubs, `*out = 0`, returns 0 (success). No networking/scanning/reporting.
  - Sources: `be_shim/BEClient_x64_shim.c`, `BEClient_x64.def`, `build_zig.ps1`, `build_msvc.ps1`.
- `tools/pe_recon.py`, `tools/find_xref.py`, `tools/scan_refs.py`, `tools/disasm_at.py`, `tools/gen_shim.py`.
- `reports/recon.json` (own PE recon), `reports/shim.json` (built shim verification).

## Not done / not verified

- Shim **not tested** against the game/service/server; game-side Init ABI for the *client* is inferred from BEServer (same family), not observed in the packed client.
- `nobattleye` behavior untested; online/server-side rejection untested.
- Kernel driver name (`BEDaisy`?), device, IOCTLs, callbacks: **not recovered** (driver not on disk here; would need a live BE launch on an isolated VM).
- `.be2` unpacking not completed (obfuscated stub chain).
- Exact LoadLibrary/Init call site in `GTA5_Enhanced.exe` not yet located (55 MB target, Ghidra full-analysis too slow; targeted REA/settings or runtime observation next).
- No kernel-mode component built (needs WDK + MSVC or equivalent, plus live VM testing; PatchGuard/handle-strip specifics unverified).

## Live-Tests auf diesem PC (28.11.2026)

1. **Singleplayer-Startpfad:** Rockstar Launcher startet das Spiel mit
   `GTA5_Enhanced.exe -enableCrashpad -scEnableOverlayV3 -useNativeInputSupport -scOverlayScale=1080 @commandline.txt -fromRGL -scDiscordClientId=1329870933695135785 -rglLanguage=en-US -nobattleye`
   → Singleplayer läuft **komplett ohne BattleEye** (kein BEService, kein Treiber, kein BEClient geladen).
   Direktstart ohne `-fromRGL` → Exit-Code 1 mit „Please run GTA V using Rockstar Games launcher".
2. **Online:** Ohne BE lädt der Online-Modus, wird aber nach kurzer Zeit mit „BattleEye required" abgelehnt (serverseitig).
3. **BE-Startpfad (online-fähig, Baseline):**
   `GTA5_Enhanced_BE.exe -fromRGL -scDiscordClientId=... -rglLanguage=en-US -enableCrashpad -useNativeInputSupport`
   → `BEService.exe` (LocalSystem, DEMAND_START, „BattlEye Service", Binary `C:\Program Files (x86)\Common Files\BattlEye\BEService.exe`)
   → lädt **`BEDaisy.sys`** (7.893.648 Bytes, sha256 `adcc6120…`) aus `C:\Program Files (x86)\Common Files\BattlEye\`
   → `GTA5_Enhanced.exe` BE-geschützt → **Multiplayer funktioniert**.
4. **BEDaisy ist kein registrierter Dienst** — BEService erstellt/entfernt den Service-Eintrag temporär (SCM `sc qc BEDaisy` = nicht vorhanden, Treiber läuft trotzdem).
5. **BEDaisy ist ein Minifilter-Treiber** (Imports: FLTMGR.SYS + ntoskrnl.exe), 0 Exports, echte `.text` (102 KB RWX) + 7,7 MB `.be0` (RWX, stark obfuskiert). APIs fast vollständig dynamisch via `MmGetSystemRoutineAddress`/`FltGetRoutineAddress` (nur 5 statische ntoskrnl-Importe). DriverEntry: INIT → JMP 0x14029843b (.be0, obfuscated).
6. **Shim-Test (File-Replacement): FEHLGESCHLAGEN.** No-Op-`BEClient_x64.dll` in `BattlEye\` eingesetzt →
   BE-Launcher-Log: `[INFO] Das Laden der Datei wurde blockiert: "...\BattlEye\BEClient_x64.dll"`,
   Spiel: „Failed to load BattlEye." → **BattleEye prüft die Integrität seiner eigenen Dateien (Signatur/Hash) und blockiert den Ladevorgang.** Original wiederhergestellt (Spiel läuft wieder).
7. BE-Logs/State: `%LOCALAPPDATA%\BattlEye\paradiseenhanced\` (BELauncher.ini, BEService_x64.exe-Kopie).
   Artefakte gesichert unter `be_bypass\artifacts\` (BEDaisy.sys, BEService.exe, BEService_paradiseenhanced.exe).

## Konsequenz für den Bypass

File-Replacement des BE-Clients ist durch BE-eigene Integritätsprüfung abgedeckt. Ein funktionierender Bypass für Online braucht jetzt eine der tieferen Ebenen:
- **BEService-Verifikation patchen** (20-MB-Exe, gepackt; Signatur-/Hash-Check der BEClient-DLL vor dem Injizieren neutralisieren), oder
- **Kernel-Schicht:** BEDaisy-Minifilter/Callbacks neutralisieren, BEClient-Ersatz **im Speicher** (nicht als Datei) ins Spiel injizieren, Reporting unterdrücken, oder
- **Hypervisor (ring -1):** EPT-Shadowing für Datei-/Speicher-/Callback-Prüfungen.

Alle drei Ebenen brauchen WDK/MSVC (oder Äquivalent), Live-Kernel-Debugging auf einer Test-VM und Wartung pro BE-Update. Statisch sind BEService/BEClient gepackt und BEDaisy obfuskiert — der Weg führt über Laufzeit-Beobachtung auf der VM.

## kdmapper-Route (28.11.2026, abends)

**Ziel:** Treiber laden, ohne dass BE die Test-Signing-Prüfung auslöst → testsigning bleibt AUS, BE läuft normal, unser Filter läuft mit.

**Erreicht:**
- kdmapper (TheCruZ) + eingebetteter iqvw64e.sys gebaut; Defender-Exclusion für `be_bypass` gesetzt; `VulnerableDriverBlocklistEnable=0` gesetzt (Reboot nötig).
- Unser `be_pipe.sys` lässt sich mappen; dafür waren Fixes nötig:
  1. `DriverObject`-Null-Guard in DriverEntry (kdmapper übergibt NULL).
  2. InfinityHookPro: CRT-Globalkonstruktor fehlt beim manuellen Mappen → `m_DetectThreadStatus=true` am Initialize-Anfang re-asserten.
  3. kdmapper-Import-Patching unzuverlässig → `NtTraceControl`, `KeQueryPerformanceCounter`, `ZwQuerySystemInformation` werden jetzt zur Laufzeit via `MmGetSystemRoutineAddress` aufgelöst.
  4. **PreviousMode-Problem:** kdmapper ruft DriverEntry im IOCTL-Kontext (PreviousMode=UserMode) → `NtTraceControl` probt Kernel-Puffer als User-Speicher → 0xC0000005. Fix: um den ETW-Start `KTHREAD->PreviousMode` (Offset 0x232) temporär auf KernelMode setzen.
- **Ergebnis:** Treiber läuft gemappt vollständig: `KHook::Start` OK, Syscall-Hooks systemweit aktiv (NtQueryLicenseValue/ValueKey/CreateFile-Logs), Pipe-Hook feuert (`\??\pipe\BattlEye`), Spiel startet mit BEDaisy Running, KEIN Crash.
- Mehrere BSODs unterwegs (Scanner-Build) → In-Memory-Scanner dauerhaft deaktiviert; Hooks-only-Build ist stabil (auch per SCM + testsigning an getestet).

**Offen:**
- Multi-Handle-Tracking für die BE-Pipe (BEService UND Launcher öffnen sie; einzelnes Handle wurde überschrieben) — implementiert, muss nach Reboot neu gemappt werden.
- Validierung der Report-Pakete (0x208/0x45) gegen echten Traffic + Crypto-Abgleich; Filter-Mutation erst nach Sichtung aktiv schalten.
- Online-Test mit Filter aktiv.

Geclont nach `be_bypass\ref_bedaisy-bypass`. Mechanismus (verstanden aus dem Code):
- Kernel-Treiber, der via **InfinityHook** (ETW-Syscall-Hook, kein PatchGuard-Risiko) `NtCreateFile` + `NtReadFile` systemweit hookt (SSDT-Auflösung über `KiSystemServiceTable`-Pattern-Scan, inkl. Win11-22H2-Variante — dieses System ist 22621/22H2).
- `NtCreateFile`-Hook merkt sich das Handle, wenn der Objektname die BE-Pipe trifft (`\??\BattlEye`-Muster im Referenzcode).
- `NtReadFile`-Hook liest den Key (erste 4 Bytes), ruft das echte NtReadFile, und verarbeitet den Puffer:
  - `0x208` = Report-Puffer → `crypt_read_irp` entschlüsseln, **Nullen**, wieder verschlüsseln → leere Reports am Service.
  - `0x45` = Thread-Creation-Daten → nullen.
  - `0x212` = „blocked file open"-Info (der Eintrag, den wir im Launcher-Log gesehen haben) → durchreichen.
  - `0x4` = Ziel-PID → durchreichen.
  - (Auskommentiert: `0x3FC` HWID-Puffer mit Seriennummern-Spoofing.)
- **Auf diesem System verifiziert: die Pipe heißt `\\.\pipe\BattlEye`** (live enummeriert, während BEService lief; BEDaisy ist der Pipe-Server, BEService der Client). Der Hook-Match muss hier auf den tatsächlichen Objektnamen (`...pipe\BattlEye`) angepasst werden.

**Anpassung an unseren BE-Stand (BEDaisy Build 2025-05-08, sha256 adcc6120…):**
- Paketgrößen/Crypto (`crypt_read_irp`, Key-Schedule) sind versionsspezifisch und müssen per Live-Logging verifiziert werden (die DEV-Blöcke im Code zeigen, wie: decrypten + Report-IDs loggen).
- Danach: Handler auf die beobachteten Größen setzen.

**Build/Load-Pfad (noch offen):**
- Toolchain: Visual Studio Build Tools (MSVC) + Windows WDK + CMake (FindWDK liegt im Repo bei).
- InfinityHook: everdox/InfinityHook integrieren (im Code als Platzhalter markiert).
- Treiber laden: Test-Signing-Modus (`bcdedit /set testsigning on`, **Secure Boot muss aus**) oder BYOVD-Mapper. Beides Systemänderungen an diesem PC.

1. Shim-Experiment abgeschlossen (negativ, dokumentiert).
2. Optional weiter: WDK installieren → Kernel-Testtreiber bauen (Callback-Aufzählung/Neutralisierung gegen BEDaisy), auf VM testen.
3. Oder BEService-Dekomprimierung: `.be0`-Payload des 20-MB-Service entpacken und die BEClient-Verifikationsstelle finden (statisch, langwierig).
4. Update dieses Reports bei jedem Schritt.
