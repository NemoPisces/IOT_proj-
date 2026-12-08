# Resume only Phase 6. No firmware, application restarts or response actions.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$stateDir = Join-Path $root 'evidence/local/phase6'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
$statePath = Join-Path $stateDir 'deployment-state.json'
function Save-State([string]$stage, [string]$detail) {
    @{stage=$stage;detail=$detail;updated_utc=(Get-Date).ToUniversalTime().ToString('o')} |
        ConvertTo-Json | Set-Content -Encoding UTF8 $statePath
}
try {
    Save-State 'waiting_for_images' 'Existing Docker pull is in progress; no deployment success claimed.'
    $deadline = (Get-Date).AddMinutes(45)
    while ($true) {
        $ready = 0
        foreach ($image in @('wazuh/wazuh-manager:4.14.9','wazuh/wazuh-indexer:4.14.9','wazuh/wazuh-dashboard:4.14.9')) {
            $imageId = docker images --quiet $image
            if ($LASTEXITCODE -ne 0) { throw 'Docker Engine unavailable while waiting for images.' }
            if ($imageId) { $ready++ }
        }
        if ($ready -eq 3) { break }
        if ((Get-Date) -gt $deadline) { throw 'Images still incomplete after 45 minutes. Resume the official image pull.' }
        Start-Sleep -Seconds 15
    }
    Save-State 'starting' 'Images available; starting only the dedicated SIEM Compose project.'
    # Compose writes ordinary progress to stderr. Windows PowerShell otherwise
    # treats it as a terminating NativeCommandError with ErrorAction=Stop.
    $ErrorActionPreference = 'Continue'
    docker compose -f infrastructure/wazuh/local/compose.yml up -d 2>&1 |
        Set-Content -Encoding UTF8 (Join-Path $stateDir 'startup.txt')
    $startupExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($startupExit -ne 0) { throw 'Wazuh startup failed; inspect startup.txt.' }
    $managerDeadline = (Get-Date).AddMinutes(5)
    do {
        docker compose -f infrastructure/wazuh/local/compose.yml exec -T wazuh.manager /var/ossec/bin/wazuh-control status 2>&1 |
            Set-Content -Encoding UTF8 (Join-Path $stateDir 'manager-status.txt')
        $statusText = Get-Content -Raw (Join-Path $stateDir 'manager-status.txt')
        if ($statusText -match 'wazuh-analysisd is running') { break }
        if ((Get-Date) -gt $managerDeadline) { throw 'Manager not ready after five minutes.' }
        Start-Sleep -Seconds 10
    } while ($true)
    Save-State 'logtest' 'Manager started; testing synthetic fixtures separately from live ingestion.'
    & (Join-Path $root '.venv/Scripts/python.exe') scripts/test_wazuh_rules.py 2>&1 |
        Set-Content -Encoding UTF8 (Join-Path $stateDir 'logtest-summary.txt')
    if ($LASTEXITCODE -ne 0) { throw 'One or more Wazuh logtest fixtures failed; inspect logtest results.' }
    Save-State 'needs_live_validation' 'Logtest passed. Dashboard/indexing/live source validation remain required; Phase 6 incomplete.'
} catch {
    Save-State 'needs_attention' $_.Exception.Message
    throw
}
