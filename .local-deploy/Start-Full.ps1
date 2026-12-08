$ErrorActionPreference='Stop'
$rootPath=Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $rootPath
$env:PATH='C:\Program Files\Docker\Docker\resources\bin;'+$env:PATH
$env:DOCKER_CONTEXT='desktop-linux'
& "$rootPath\.venv\Scripts\python.exe" scripts/prepare_integrity_observer.py
if ($LASTEXITCODE -ne 0) { throw "Integrity observer setup failed" }
$state=Get-Content -LiteralPath "$PSScriptRoot\deployment.json" -Raw | ConvertFrom-Json
$env:MQTT_LAN_IP=$state.mqtt_lan_ip
& "$rootPath\.venv\Scripts\python.exe" scripts/prepare_defense.py
if ($LASTEXITCODE -ne 0) { throw 'Defense preparation failed' }
$env:GATEWAY_AUDIT_DIR="$rootPath/evidence/local/gateway"
docker compose -f infrastructure/docker-compose.yml -f infrastructure/compose.collector.yml -f infrastructure/compose.esp32.yml -f infrastructure/compose.integrity.yml -f infrastructure/compose.gateway-audit.yml -f .local-deploy/core.override.yml -f .local-deploy/handoff-collector.override.yml up -d --no-build
if ($LASTEXITCODE -ne 0) { throw 'Core startup failed' }
$env:BROKER_CONTAINER_ID=(docker inspect --format '{{.Id}}' hybrid-iot-security-mosquitto-1)

docker compose -f infrastructure/compose.sensor.yml up -d
if ($LASTEXITCODE -ne 0) { throw 'Sensor startup failed' }
& "$rootPath\.venv\Scripts\python.exe" scripts/ensure_sensor_namespace.py --repair
if ($LASTEXITCODE -ne 0) { throw 'Sensor namespace verification failed' }

docker compose -f infrastructure/wazuh/local/compose.yml -f infrastructure/compose.gateway-siem.yml -f .local-deploy/siem.override.yml up -d
if ($LASTEXITCODE -ne 0) { throw 'Wazuh startup failed' }
docker compose -f infrastructure/compose.ai.yml -f .local-deploy/ai.override.yml up -d
if ($LASTEXITCODE -ne 0) { throw 'AI startup failed' }
& "$rootPath\.venv\Scripts\python.exe" scripts/warm_agent_model.py
if ($LASTEXITCODE -ne 0) { throw 'AI model readiness failed; inspect warmup before analyzing incidents' }
$dashboardResponding=$false
try {
 $response=Invoke-WebRequest -Uri 'http://127.0.0.1:8765/api/phys/state' -TimeoutSec 5 -UseBasicParsing
 $dashboardResponding=($response.StatusCode -eq 200)
} catch { }
if (-not $dashboardResponding) {
 Start-Process -FilePath "$rootPath\.venv\Scripts\python.exe" -ArgumentList @('scripts/demo_dashboard.py') -WorkingDirectory $rootPath -WindowStyle Hidden -RedirectStandardOutput "$PSScriptRoot\dashboard.out.log" -RedirectStandardError "$PSScriptRoot\dashboard.err.log"
}
Write-Host 'Dashboard: http://127.0.0.1:8765/physical01 | Wazuh: https://127.0.0.1:8443'
