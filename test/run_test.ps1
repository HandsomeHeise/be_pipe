param(
    [string]$Exe = 'D:\GTA5\Grand Theft Auto V Enhanced\GTA5_Enhanced.exe',
    [string[]]$GameArgs = @(),
    [int]$WaitSec = 60,
    [switch]$Kill
)
$ErrorActionPreference = 'Continue'
if ($GameArgs.Count -gt 0) {
    $p = Start-Process -FilePath $Exe -ArgumentList $GameArgs -PassThru -WorkingDirectory (Split-Path $Exe)
} else {
    $p = Start-Process -FilePath $Exe -PassThru -WorkingDirectory (Split-Path $Exe)
}
if (-not $p) {
    Write-Output "START_FAILED (no process handle)"
    exit 1
}
Write-Output ("STARTED pid={0} args='{1}'" -f $p.Id, ($GameArgs -join ' '))
$exitCode = $null
$elapsed = 0
for ($i = 1; $i -le $WaitSec; $i++) {
    Start-Sleep -Seconds 1
    $elapsed = $i
    $p.Refresh()
    if ($p.HasExited) { $exitCode = $p.ExitCode; break }
}
if ($exitCode -ne $null) {
    Write-Output ("EXITED after {0}s code=0x{1:X} ({1})" -f $elapsed, $exitCode)
} else {
    Write-Output ("STILL_RUNNING after {0}s pid={1}" -f $WaitSec, $p.Id)
    $mods = Get-Process -Id $p.Id -Module -ErrorAction SilentlyContinue |
        Where-Object { $_.ModuleName -match 'BEClient|BattlEye|BEDaisy' } |
        Select-Object ModuleName, FileName
    if ($mods) { Write-Output "BE_MODULES:"; $mods | Format-Table -AutoSize | Out-String | Write-Output }
    else { Write-Output "BE_MODULES: none visible" }
    $children = Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $p.Id } | Select-Object ProcessId, Name
    if ($children) { Write-Output "CHILDREN:"; $children | Format-Table -AutoSize | Out-String | Write-Output }
    if ($Kill) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Write-Output "KILLED pid=$($p.Id)"
    }
}
