# be_pipe — BattleEye pipe report filter (GTA V Enhanced, GameID paradiseenhanced)

Kernel driver that hooks `NtCreateFile`/`NtReadFile` via **InfinityHook**
(ETW syscall hooking, no PatchGuard conflict) and sanitizes the reports that
`BEDaisy.sys` sends to `BEService.exe` over the named pipe `\\.\pipe\BattlEye`.

Pipe verified live on this machine (28.11.2026): `\\.\pipe\BattlEye`.

## Mechanism

- DriverEntry resolves the SSDT (`KiSystemServiceTable` pattern scan, incl.
  Win11 22H2 variant), resolves `NtCreateFile`/`NtReadFile` from the syscall
  table, then calls `IfhInitialize(hooks::execute_syscall)`.
- `NtCreateFile` hook records the handle when the object name contains
  `BattlEye` (pipe open by BEService).
- `NtReadFile` hook reads the key (first 4 bytes of the buffer), calls the real
  read, then `handle_packet`:
  - `0x208` report buffer: decrypt IRP crypt, **zero the buffer**, re-encrypt.
  - `0x45` thread-creation data: zero it.
  - `0x212` blocked-file-open info: pass through (logged).
  - `0x4` target pid: pass through.
  - unknown sizes: pass through + DbgPrint (adaptation signal).
- Crypto is BE-version-specific (reference values from gmh5225/bedaisy-bypass).
  First live run should log packet sizes/keys via DebugView/kd to verify.

## Loader (Ein-Klick nach jedem Reboot)

```
powershell -ExecutionPolicy Bypass -File be_pipe\scripts\load.ps1          # DebugView + map + Launcher + Spiel
powershell -ExecutionPolicy Bypass -File be_pipe\scripts\load.ps1 -NoGame  # nur DebugView + map
```

Voraussetzungen: `VulnerableDriverBlocklistEnable=0` (einmalig gesetzt), Defender-Exclusion auf `be_bypass`, kdmapper gebaut. **Nur nach frischem Reboot ausführen** (kdmapper kann nicht doppelt mappen; das alte Mapping stirbt mit dem Reboot).

## Aktueller Stand (28.11.2026)

- Treiber wird per kdmapper gemappt (testsigning AUS, BE läuft normal).
- Syscall-Hooks (InfinityHookPro) systemweit aktiv.
- BE-Pipe beidseitig getrackt (BEService=Server, Launcher=Client, Handle+PID).
- **Report-Filter validiert:** BEService-Reads >32 Bytes außerhalb der ersten 30 s werden genullt; BEService überspringt die Müll-Pakete, Session bleibt stabil (Multiplayer-Test >15 min, Heartbeats laufen, 2 Report-Wellen genullt).
- Offen: Nulling auf exakte Report-Typen eingrenzen (43/135/475 Bytes), Langzeittests, Zugriffs-Ebene (lsass-Namens-Trick/Physical-Mapping) obendrauf.

## Build

Prereqs: Visual Studio 2022 Build Tools (C++ workload) + Windows WDK 10 +
CMake. Diese Maschine: WDK 10.0.22621.

```
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```

Output: `bin/be_pipe.sys`.

## Load (test-signed)

1. **Secure Boot OFF** in UEFI/BIOS (test-signed drivers are rejected while
   Secure Boot is on).
2. Enable test signing:
   `bcdedit /set testsigning on` (admin) + reboot.
3. Sign + load (admin):
   ```
   powershell -ExecutionPolicy Bypass -File scripts\sign_load.ps1 sign
   powershell -ExecutionPolicy Bypass -File scripts\sign_load.ps1 load
   ```
4. Watch output with DebugView (capture kernel) or kernel debugger.
5. Unload: `scripts\sign_load.ps1 unload`.

## Status

- Built source adapted from gmh5225/bedaisy-bypass (pipe name fixed for this
  BE build, DEV logging, WDM entry point).
- NOT yet compiled/loaded/tested. Packet sizes/crypto must be verified against
  the live BEDaisy build (2025-05-08) via DebugView before trusting the
  `handle_packet` cases.
- Test-signing mode + Secure Boot off changes this machine's boot security;
  re-enable afterwards (`bcdedit /set testsigning off`, Secure Boot on).
