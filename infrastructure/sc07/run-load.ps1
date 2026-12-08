$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Compose = Join-Path $ProjectRoot 'infrastructure\compose.sc07.yml'
Push-Location $ProjectRoot
try {
    $Monitor = Join-Path $ProjectRoot 'sc07\monitor.py'
    $Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
    Start-Process -FilePath $Python -ArgumentList @('"' + $Monitor + '"') -WindowStyle Hidden | Out-Null
    docker compose -p hybrid-iot-sc07 -f $Compose --profile load up -d --build sc07-load
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the bounded SC07 load client.' }
    Write-Output 'SC07 load is bounded to the isolated broker: at most 12 publishers, 1,300 seeded topics, 256 repeatedly updated topics, 120,000 QoS 1 publishes, and 45 seconds. The host monitor records CPU/RAM and recovery. Use restore.ps1 to stop and clear the test stack.'
} finally { Pop-Location }
