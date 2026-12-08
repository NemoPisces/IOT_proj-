$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Compose = Join-Path $ProjectRoot 'infrastructure\compose.sc07.yml'
$PasswordFile = Join-Path $PSScriptRoot 'secrets\password_file'
if (-not (Test-Path $PasswordFile)) { & (Join-Path $PSScriptRoot 'setup.ps1') }
Push-Location $ProjectRoot
try {
    docker compose -p hybrid-iot-sc07 -f $Compose up -d --build sc07-broker sc07-plug
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the isolated SC07 broker and virtual plug.' }
    docker compose -p hybrid-iot-sc07 -f $Compose ps
} finally { Pop-Location }
