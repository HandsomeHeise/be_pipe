# Build no-op BEClient_x64.dll shim with Zig as a C compiler.
# python -m pip install ziglang
$py = (Get-Command python).Source
& $py -m ziglang cc `
  -target x86_64-windows-gnu -shared `
  -o "$PSScriptRoot\BEClient_x64.dll" `
  "$PSScriptRoot\BEClient_x64_shim.c" `
  -Wl,--output-def,"$PSScriptRoot\shim.def"
