param()
$src = 'C:\Program Files (x86)\Common Files\BattlEye'
$dst = 'C:\Users\Shadow\be_bypass\artifacts'
$log = 'C:\Users\Shadow\be_bypass\test\copy_artifacts.log'
New-Item -ItemType Directory -Force -Path $dst | Out-Null
foreach ($f in @('BEDaisy.sys','BEService.exe','BEService_paradiseenhanced.exe')) {
    try {
        Copy-Item (Join-Path $src $f) (Join-Path $dst $f) -Force
        $hash = (Get-FileHash (Join-Path $dst $f) -Algorithm SHA256).Hash
        Add-Content -Path $log -Value ("{0} ok hash={1}" -f $f, $hash)
        Write-Output ("OK {0} {1}" -f $f, $hash)
    } catch {
        Add-Content -Path $log -Value ("{0} fail {1}" -f $f, $_.Exception.Message)
        Write-Output ("FAIL {0}: {1}" -f $f, $_.Exception.Message)
    }
}
