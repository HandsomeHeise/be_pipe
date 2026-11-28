# Build no-op BEClient_x64.dll shim with MSVC (Developer PowerShell for VS).
cl /LD /O2 /Fe:"$PSScriptRoot\BEClient_x64.dll" "$PSScriptRoot\BEClient_x64_shim.c" /link /DEF:"$PSScriptRoot\BEClient_x64.def" /DLL
