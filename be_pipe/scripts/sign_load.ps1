# Signing + loading helpers for be_pipe.sys

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Sys  = Join-Path $Root 'bin\Release\be_pipe.sys'
$CertName = 'be_pipe test cert'
$Pfx = Join-Path $Root 'be_pipe_test.pfx'

function Find-Signtool {
    $candidates = @()
    $kits = @('C:\Program Files (x86)\Windows Kits\10\bin', 'C:\Program Files\Windows Kits\10\bin')
    foreach ($k in $kits) {
        if (Test-Path $k) {
            $candidates += Get-ChildItem $k -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName
        }
    }
    if (-not $candidates) { throw 'signtool.exe not found (Windows SDK missing?)' }
    return $candidates[0]
}

function Make-Cert {
    $existing = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "*$CertName*" }
    if (-not $existing) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertName" -CertStoreLocation Cert:\CurrentUser\My
    } else {
        $cert = $existing[0]
    }
    Export-PfxCertificate -Cert $cert -FilePath $Pfx -Password (ConvertTo-SecureString 'bepipe' -AsPlainText -Force) | Out-Null
    return $cert
}

switch ($args[0]) {
    'sign' {
        if (-not (Test-Path $Sys)) { throw "no $Sys - build first" }
        $cert = Make-Cert
        $signtool = Find-Signtool
        & $signtool sign /v /fd SHA256 /f $Pfx /p bepipe $Sys
        & $signtool verify /pa $Sys 2>&1 | Out-String | Write-Output
        Write-Output "signed: $Sys"
    }
    'load' {
        if (-not (Test-Path $Sys)) { throw "no $Sys" }
        sc.exe create be_pipe type= kernel start= demand binPath= "$Sys" | Out-Null
        sc.exe start be_pipe
    }
    'unload' {
        sc.exe stop be_pipe
        sc.exe delete be_pipe
    }
    default {
        Write-Output "usage: make_cert_sign.ps1 [sign|load|unload]"
    }
}
