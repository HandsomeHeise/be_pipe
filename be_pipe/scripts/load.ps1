# ============================================================================
# be_pipe Loader - one-click setup after every reboot
# ============================================================================
# 1) starts DebugView (kernel capture)   [optional, -NoDbgView to skip]
# 2) maps be_pipe.sys via kdmapper       [UAC prompt]
# 3) starts Rockstar Launcher
# 4) starts the BattleEye game chain     [optional, -NoGame to skip]
#
# IMPORTANT: run this ONLY after a fresh reboot (kdmapper cannot map the
# same driver twice without crashing; the old mapping dies on reboot).
# ============================================================================

param(
    [switch]$NoDbgView,
    [switch]$NoGame,
    [int]$GameDelay = 15
)

$ErrorActionPreference = 'Continue'
$Root    = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Mapper  = Join-Path $Root 'third_party\kdmapper\x64\Release\kdmapper_Release.exe'
$Driver  = Join-Path $Root 'be_pipe\bin\Release\be_pipe.sys'
$LogFile = Join-Path $PSScriptRoot 'load.log'
$KdmLog  = Join-Path $PSScriptRoot 'kdmapper.log'

function Log($msg) {
    $line = "{0} {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}

Log "=== be_pipe loader start ==="

# --- 0) sanity checks --------------------------------------------------------
if (-not (Test-Path $Mapper)) { Log "ERROR: kdmapper not found: $Mapper"; exit 1 }
if (-not (Test-Path $Driver)) { Log "ERROR: driver not found: $Driver"; exit 1 }

# --- 1) DebugView ------------------------------------------------------------
if (-not $NoDbgView) {
    $dbg = Get-Process -Name Dbgview -ErrorAction SilentlyContinue
    if (-not $dbg) {
        Remove-Item (Join-Path $PSScriptRoot 'dbgview.log') -ErrorAction SilentlyContinue
        Start-Process dbgview.exe -Verb RunAs -ArgumentList '/k','/l',(Join-Path $PSScriptRoot 'dbgview.log')
        Log "DebugView started (kernel capture)"
    } else {
        Log "DebugView already running"
    }
}

# --- 2) map the driver (elevated) --------------------------------------------
Log "mapping driver via kdmapper (UAC prompt follows)"
$mapperScript = Join-Path $PSScriptRoot 'run_kdmapper.ps1'
Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',$mapperScript
Start-Sleep -Seconds 2
if (Test-Path $KdmLog) {
    $last = (Get-Content $KdmLog -Tail 3) -join ' | '
    Log "kdmapper: $last"
}
$mapped = (Get-Content $KdmLog -Tail 5 -ErrorAction SilentlyContinue) -match 'success'
if (-not $mapped) {
    Log "WARNING: kdmapper did not report success - check kdmapper.log"
} else {
    Log "driver mapped"
}

if ($NoGame) { Log "skipping game start (-NoGame)"; exit 0 }

# --- 3) Rockstar Launcher ----------------------------------------------------
$rglauncher = 'D:\Launcher\Launcher.exe'
if (Test-Path $rglauncher) {
    $rg = Get-Process -Name Launcher -ErrorAction SilentlyContinue
    if (-not $rg) { Start-Process $rglauncher; Log "Rockstar Launcher started" }
    else { Log "Rockstar Launcher already running" }
}

# --- 4) BattleEye game chain --------------------------------------------------
Log "waiting ${GameDelay}s for launcher..."
Start-Sleep -Seconds $GameDelay

$beExe = 'D:\GTA5\Grand Theft Auto V Enhanced\GTA5_Enhanced_BE.exe'
if (-not (Test-Path $beExe)) { Log "ERROR: BE launcher not found: $beExe"; exit 1 }

$already = Get-Process -Name GTA5_Enhanced_BE -ErrorAction SilentlyContinue
if ($already) { Log "GTA5_Enhanced_BE already running - skipping"; exit 0 }

Start-Process $beExe -ArgumentList '-fromRGL','-scDiscordClientId=1329870933695135785','-rglLanguage=en-US','-enableCrashpad','-useNativeInputSupport' -WorkingDirectory (Split-Path $beExe)
Log "BattleEye chain started - watch dbgview.log"
Log "=== loader done ==="
