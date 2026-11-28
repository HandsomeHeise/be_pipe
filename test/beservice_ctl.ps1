param(
    [Parameter(Mandatory=$true)][ValidateSet('start','stop')][string]$Action
)
$log = 'C:\Users\Shadow\be_bypass\test\beservice.log'
if ($Action -eq 'start') {
    $r = sc.exe start BEService 2>&1 | Out-String
} else {
    $r = sc.exe stop BEService 2>&1 | Out-String
}
Add-Content -Path $log -Value ("{0} {1}: {2}" -f (Get-Date -Format o), $Action, $r.Trim())
Write-Output $r
