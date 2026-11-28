param([int]$Seconds = 240, [int]$Interval = 5)
$log = 'C:\Users\Shadow\be_bypass\test\watch.log'
Remove-Item $log -ErrorAction SilentlyContinue
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'GTA5|BEService|BEServer|Launcher|SocialClub' } |
        ForEach-Object { "{0}({1})" -f $_.ProcessName, $_.Id }
    $daisySys = Test-Path 'C:\Windows\System32\drivers\BEDaisy.sys'
    $commonBE = Test-Path 'C:\Program Files (x86)\Common Files\BattlEye'
    $svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'BEService|BattlEye|BEDaisy' } |
        ForEach-Object { "{0}={1}" -f $_.Name, $_.Status }
    $drv = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'BEDaisy|BattlEye|BEService' } |
        ForEach-Object { "{0}={1} ({2})" -f $_.Name, $_.State, $_.PathName }
    Add-Content -Path $log -Value ("{0} procs={1} daisy={2} commonBE={3} svc=[{4}] drv=[{5}]" -f (Get-Date -Format HH:mm:ss), ($procs -join ','), $daisySys, $commonBE, ($svc -join ','), ($drv -join ','))
    Start-Sleep -Seconds $Interval
}
Write-Output "watch done -> $log"
