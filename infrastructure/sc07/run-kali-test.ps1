$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Config = Get-Content (Join-Path $PSScriptRoot 'kali_config.json') -Raw | ConvertFrom-Json
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from Administrator PowerShell so the 90% safety response can block Kali.'
}
$Compose = Join-Path $ProjectRoot 'infrastructure\compose.sc07.yml'
$broker = docker inspect sc07-broker --format '{{.State.Health.Status}}'
if ($LASTEXITCODE -ne 0 -or $broker.Trim() -ne 'healthy') { throw 'SC07 broker is not healthy. Run prepare-kali.ps1 first.' }
$published = docker port sc07-broker 1883/tcp
if ($LASTEXITCODE -ne 0 -or $published.Trim() -ne "$($Config.host_ip):$($Config.port)") {
    throw "SC07 broker is not bound only to $($Config.host_ip):$($Config.port). Run prepare-kali.ps1."
}
$allow = Get-NetFirewallRule -DisplayName 'HybridIoT-SC07-Allow-Kali' -ErrorAction SilentlyContinue
if (-not $allow -or ($allow | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' }).Count -eq 0) {
    throw 'Kali-only firewall allow rule is missing. Run prepare-kali.ps1 as Administrator.'
}
foreach ($container in @('hybrid-iot-siem-wazuh.manager-1','shuffle-backend','shuffle-orborus')) {
    $running = docker inspect $container --format '{{.State.Running}}'
    if ($LASTEXITCODE -ne 0 -or $running.Trim().ToLowerInvariant() -ne 'true') {
        throw "$container is not running; start Wazuh and Shuffle before the test."
    }
}
try {
    $health = Invoke-RestMethod 'http://127.0.0.1:8787/health' -TimeoutSec 3
    if ($health.ok -ne $true) { throw 'Adapter health check failed.' }
} catch { throw 'Shuffle adapter is not healthy. Rerun prepare-kali.ps1 as Administrator.' }
$block = Get-NetFirewallRule -DisplayName 'HybridIoT-SC07-Block-Kali' -ErrorAction SilentlyContinue
if ($block) { throw 'Kali is still contained from the previous run. Run restore-kali.ps1 before starting again.' }
$existing = Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
    Where-Object { $_.CommandLine -match 'sc07\\monitor\.py' }
if ($existing) { throw 'An SC07 monitor is already running; do not start a duplicate test.' }

$env:SC07_EXTERNAL_SOURCE = 'kali'
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
$Monitor = Join-Path $ProjectRoot 'sc07\monitor.py'
$MonitorOut = Join-Path $ProjectRoot 'evidence\local\sc07\monitor.stdout.log'
$MonitorErr = Join-Path $ProjectRoot 'evidence\local\sc07\monitor.stderr.log'
Start-Process -FilePath $Python -ArgumentList @("`"$Monitor`"") -WorkingDirectory $ProjectRoot `
    -WindowStyle Hidden -RedirectStandardOutput $MonitorOut -RedirectStandardError $MonitorErr | Out-Null
Write-Output "Monitor is ready for one bounded Kali run. On Kali, run: python3 kali_load.py --password-file ./load_password (target $($Config.host_ip):$($Config.port), max 45 seconds)."
