param(
    [Parameter(Mandatory=$true)][ValidateSet('install','restore')][string]$Action
)
$gameDll  = 'D:\GTA5\Grand Theft Auto V Enhanced\BattlEye\BEClient_x64.dll'
$shim     = 'C:\Users\Shadow\be_bypass\be_shim\BEClient_x64.dll'
$backup   = 'C:\Users\Shadow\be_bypass\backup\BEClient_x64.dll.orig'
$log      = 'C:\Users\Shadow\be_bypass\test\swap.log'
try {
    if ($Action -eq 'install') { Copy-Item $shim $gameDll -Force }
    else                       { Copy-Item $backup $gameDll -Force }
    $hash = (Get-FileHash $gameDll -Algorithm SHA256).Hash
    Add-Content -Path $log -Value ("{0} {1} hash={2}" -f $Action, (Get-Date -Format o), $hash)
    Write-Output ("OK {0} hash={1}" -f $Action, $hash)
} catch {
    Write-Output ("FAIL {0}: {1}" -f $Action, $_.Exception.Message)
    exit 1
}
