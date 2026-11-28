$log = 'C:\Users\Shadow\be_bypass\test\frida3_elevated.log'
Remove-Item $log -ErrorAction SilentlyContinue
python C:\Users\Shadow\be_bypass\test\frida_capture3.py 2>&1 | Tee-Object -FilePath $log
