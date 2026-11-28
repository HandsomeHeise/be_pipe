param()
$log = 'C:\Users\Shadow\be_bypass\test\beservice.log'
$stop = sc.exe stop BEService 2>&1 | Out-String
Start-Sleep -Seconds 3
$start = sc.exe start BEService 2>&1 | Out-String
Add-Content -Path $log -Value ("{0} restart: stop={1} start={2}" -f (Get-Date -Format o), $stop.Trim(), $start.Trim())
Write-Output $stop
Write-Output $start
