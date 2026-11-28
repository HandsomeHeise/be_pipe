$ErrorActionPreference = 'Continue'
$log = 'C:\Users\Shadow\be_bypass\test\kdmapper.log'
"start $(Get-Date -Format o)" | Out-File -FilePath $log -Encoding utf8
try {
    $out = & 'C:\Users\Shadow\be_bypass\third_party\kdmapper\x64\Release\kdmapper_Release.exe' 'C:\Users\Shadow\be_bypass\be_pipe\bin\Release\be_pipe.sys' 2>&1 | Out-String
    $out | Out-File -FilePath $log -Encoding utf8 -Append
    "exit=$LASTEXITCODE" | Out-File -FilePath $log -Encoding utf8 -Append
} catch {
    "ERROR: $($_.Exception.Message)" | Out-File -FilePath $log -Encoding utf8 -Append
}
