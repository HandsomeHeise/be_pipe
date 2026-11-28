param([int]$Seconds = 900, [int]$Interval = 15)
$log = 'C:\Users\Shadow\be_bypass\test\stability.log'
Remove-Item $log -ErrorAction SilentlyContinue
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $drv = (sc.exe query be_pipe 2>&1 | Select-String 'STATE').ToString().Trim()
    $be = (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'GTA5|BEService' } | ForEach-Object { $_.ProcessName }) -join ','
    Add-Content -Path $log -Value ("{0} boot={1} drv=[{2}] be=[{3}]" -f (Get-Date -Format HH:mm:ss), $boot, $drv, $be)
    Start-Sleep -Seconds $Interval
}
Write-Output "stability watch done"
