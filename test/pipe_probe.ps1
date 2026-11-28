try {
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'BattlEye')
    $client.Connect(2000)
    Write-Output 'connected'
    $client.Dispose()
} catch {
    Write-Output ('error: ' + $_.Exception.Message)
}
