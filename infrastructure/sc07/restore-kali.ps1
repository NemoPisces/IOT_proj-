$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator, then rerun restore-kali.ps1.'
}
$block = Get-NetFirewallRule -DisplayName 'HybridIoT-SC07-Block-Kali' -ErrorAction SilentlyContinue
if ($block) { $block | Remove-NetFirewallRule }
$env:SC07_BIND_IP = [string](Get-Content (Join-Path $PSScriptRoot 'kali_config.json') -Raw | ConvertFrom-Json).host_ip
$Compose = Join-Path $ProjectRoot 'infrastructure\compose.sc07.yml'
Push-Location $ProjectRoot
try {
    docker stop --time 2 sc07-load 2>$null | Out-Null
    docker compose -p hybrid-iot-sc07 -f $Compose down --volumes --remove-orphans
    if ($LASTEXITCODE -ne 0) { throw 'Could not clear SC07 containers and disposable volumes.' }
    docker compose -p hybrid-iot-sc07 -f $Compose up -d --build sc07-broker sc07-plug
    if ($LASTEXITCODE -ne 0) { throw 'Could not recreate the clean SC07 broker and virtual plug.' }
    docker compose -p hybrid-iot-sc07 -f $Compose ps
    docker stats sc07-broker --no-stream
    Write-Output 'SC07 returned to a clean baseline; the Kali block is removed and the Kali-only allow rule remains.'
} finally { Pop-Location }
