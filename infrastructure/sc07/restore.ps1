$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Compose = Join-Path $ProjectRoot 'infrastructure\compose.sc07.yml'
Push-Location $ProjectRoot
try {
    docker stop --time 2 sc07-load 2>$null | Out-Null
    docker compose -p hybrid-iot-sc07 -f $Compose down --volumes --remove-orphans
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore the isolated SC07 test stack.' }
    Write-Output 'SC07-only containers and disposable test volumes removed. Main broker, Wazuh, Shuffle, and other IoT devices were not changed.'
} finally { Pop-Location }
