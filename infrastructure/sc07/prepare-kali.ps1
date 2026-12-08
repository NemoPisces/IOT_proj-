$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Config = Get-Content (Join-Path $PSScriptRoot 'kali_config.json') -Raw | ConvertFrom-Json
$tokenPath = Join-Path $ProjectRoot '.local-deploy\shuffle-adapter-token'
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $tokenPath)) { throw 'Shuffle adapter token is missing: .local-deploy\shuffle-adapter-token' }
if (-not (Test-Path $Python)) { throw 'Project Python environment is missing: .venv\Scripts\python.exe' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator; the SC07 allow rule and Shuffle containment need it.'
}

& (Join-Path $PSScriptRoot 'setup-kali-firewall.ps1')
$env:SC07_BIND_IP = [string]$Config.host_ip
$Compose = Join-Path $ProjectRoot 'infrastructure\compose.sc07.yml'
Push-Location $ProjectRoot
try {
    # Recreate only the SC07 bridge so Docker applies its updated port and
    # network options. The main broker, Wazuh, Shuffle, and volumes are kept.
    docker compose -p hybrid-iot-sc07 -f $Compose down --remove-orphans
    if ($LASTEXITCODE -ne 0) { throw 'Could not recreate the isolated SC07 bridge.' }
    docker compose -p hybrid-iot-sc07 -f $Compose up -d --build sc07-broker sc07-plug
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the SC07 broker and virtual plug.' }
    $brokerHealth = docker inspect sc07-broker --format '{{.State.Health.Status}}'
    if ($LASTEXITCODE -ne 0 -or $brokerHealth.Trim() -ne 'healthy') { throw 'SC07 broker did not become healthy.' }
    $published = docker port sc07-broker 1883/tcp
    if ($LASTEXITCODE -ne 0 -or $published.Trim() -ne "$($Config.host_ip):$($Config.port)") {
        throw "SC07 broker did not bind only to $($Config.host_ip):$($Config.port). Current mapping: $published"
    }
} finally { Pop-Location }

$listener = Get-NetTCPConnection -State Listen -LocalPort 8787 -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($listener) {
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
    if ($owner.CommandLine -notmatch 'shuffle_iot_adapter\.py') {
        throw 'Port 8787 is already used by another program; leave it untouched and check the adapter setup.'
    }
    Stop-Process -Id $listener.OwningProcess -Force
}
$env:SHUFFLE_ADAPTER_TOKEN = (Get-Content $tokenPath -Raw).Trim()
$env:SC07_KALI_IP = [string]$Config.kali_ip
$AdapterLog = Join-Path $ProjectRoot 'evidence\local\sc07\adapter.stdout.log'
$AdapterError = Join-Path $ProjectRoot 'evidence\local\sc07\adapter.stderr.log'
New-Item -ItemType Directory -Force -Path (Split-Path $AdapterLog) | Out-Null
Start-Process -FilePath $Python -ArgumentList @('scripts\shuffle_iot_adapter.py', '--port', '8787') `
    -WorkingDirectory $ProjectRoot -WindowStyle Hidden `
    -RedirectStandardOutput $AdapterLog -RedirectStandardError $AdapterError | Out-Null

$ready = $false
for ($attempt = 0; $attempt -lt 15; $attempt++) {
    Start-Sleep -Seconds 1
    try {
        $health = Invoke-RestMethod 'http://127.0.0.1:8787/health' -TimeoutSec 2
        if ($health.ok -eq $true) { $ready = $true; break }
    } catch { }
}
if (-not $ready) { throw "SC07 adapter did not start; inspect $AdapterError" }
docker compose -p hybrid-iot-sc07 -f $Compose ps
docker stats sc07-broker --no-stream
Write-Output 'SC07 is ready. Broker port is bound only to the VMware host address; Wazuh/Shuffle must stay running.'
