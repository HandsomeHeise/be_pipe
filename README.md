# be_pipe — BattleEye Report-Filter + Access-Layer (GTA V Enhanced)

Privates Forschungs-/Entwicklungsrepo. Enthält einen Kernel-Treiber, der per
kdmapper geladen wird und (a) die Report-Pakete, die `BEDaisy.sys` an
`BEService.exe` schickt, abfängt/genullt und (b) über ein IOCTL-Device
Lese/Schreib-Zugriff auf beliebige Prozessspeicher bietet (externer Cheat-
Zugang ohne Injektion).

**Nur für eigene Testsysteme / eigene Accounts. Kein Support für Dritte.**

## Struktur

- `be_pipe/` — der Kernel-Treiber (WDM, MSVC/WDK):
  - InfinityHookPro-basierte Syscall-Hooks (`NtCreateFile`, `NtReadFile`,
    `NtWriteFile`, `NtCreateNamedPipeFile`, + Beobachtungs-Hooks)
  - Report-Nulling für BEService-Reads (>32 Bytes, außerhalb Init-Fenster)
  - IOCTL-Device `\\.\be_pipe`: READ / WRITE / MAINBASE
- `be_shim/` — No-Op-`BEClient_x64.dll` (historisch, vom Datei-Tausch-Experiment)
- `tools/` — Python-Werkzeuge (PE-Recon, PE-Exports, Frida-Captures, `be_client.py`)
- `test/` — Laufzeit-Skripte (Loader, DebugView, Stabilitäts-Watcher, Frida)
- `third_party/` — InfinityHookPro, kdmapper (inkl. eingebettetem iqvw64e.sys)
- `reports/` — eigene PE-Analysen
- `REA_REPORT.md` — vollständige Doku des Vorgehens & der Erkenntnisse

## Build (Treiber)

Visual Studio 2022 Build Tools (C++-Workload) + Windows WDK 10 + CMake:

```
cmake -S be_pipe -B be_pipe/build -G "Visual Studio 17 2022" -A x64
cmake --build be_pipe/build --config Release
```

kdmapper: `third_party/kdmapper/kdmapper.sln` (Release x64).

## Voraussetzungen auf dem Zielsystem

- `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable = 0` (+ Reboot)
- Defender-Ausnahme für den Projektordner (kdmapper wird als HackTool erkannt)
- Loader nach jedem Reboot: `powershell -ExecutionPolicy Bypass -File be_pipe\scripts\load.ps1`
