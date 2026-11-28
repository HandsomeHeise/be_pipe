$log = 'C:\Users\Shadow\be_bypass\test\bcdedit.log'
$out = bcdedit /enum 2>&1 | Out-String
Add-Content -Path $log -Value $out
Write-Output $out | Select-String -Pattern 'testsigning|nointegritychecks'
