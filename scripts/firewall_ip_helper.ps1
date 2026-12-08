# Admin helper for per-IP blocking of the lab MQTT TLS port (8883).
# Run ONCE in an ADMINISTRATOR PowerShell and leave it open:
#   cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
#   .\scripts\firewall_ip_helper.ps1
# It only acts on request files written by the dashboard after an operator approval.
# It never blocks protected addresses (Docker NAT, broker host, board, loopback, host VMnet8).
# Every action is appended to evidence\local\firewall\actions.ndjson.
param([int]$PollSeconds = 3)
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run in an Administrator PowerShell.' }

$root = Split-Path -Parent $PSScriptRoot
$reqDir = Join-Path $root 'evidence\local\firewall\requests'
$doneDir = Join-Path $root 'evidence\local\firewall\done'
$auditFile = Join-Path $root 'evidence\local\firewall\actions.ndjson'
New-Item -ItemType Directory -Force $reqDir, $doneDir | Out-Null

# Protected: never blockable from the dashboard.
$protected = @('127.0.0.0/8', '172.20.0.0/16', '10.217.38.0/24', '192.168.42.1/32')

function Test-IPv4([string]$ip) {
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed)) { return $false }
    return $parsed.AddressFamily -eq 'InterNetwork' -and $ip -match '^(\d{1,3}\.){3}\d{1,3}$'
}
function In-Cidr([string]$ip, [string]$cidr) {
    $parts = $cidr.Split('/'); $bits = [int]$parts[1]
    $ipNum = [BitConverter]::ToUInt32(([System.Net.IPAddress]::Parse($ip)).GetAddressBytes()[3..0], 0)
    $netNum = [BitConverter]::ToUInt32(([System.Net.IPAddress]::Parse($parts[0])).GetAddressBytes()[3..0], 0)
    $mask = if ($bits -eq 0) { [uint32]0 } else { [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $bits)) }
    return (($ipNum -band $mask) -eq ($netNum -band $mask))
}
function Audit($obj) {
    $obj['utc'] = (Get-Date).ToUniversalTime().ToString('o')
    Add-Content -Path $auditFile -Value ($obj | ConvertTo-Json -Compress)
}

$pfLog = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
$pfTail = Join-Path $root 'evidence\local\firewall\pfirewall-tail.log'
Write-Output "Helper running. Watching $reqDir"
while ($true) {
    foreach ($file in Get-ChildItem $reqDir -Filter *.json -ErrorAction SilentlyContinue) {
        $req = $null
        try { $req = Get-Content $file.FullName -Raw | ConvertFrom-Json } catch { Audit @{ event = 'bad_request_file'; file = $file.Name }; Move-Item $file.FullName $doneDir -Force; continue }
        $action = [string]$req.action; $ip = [string]$req.ip; $ruleName = 'HybridIoT-BLOCK-' + $ip
        if (-not (Test-IPv4 $ip)) { Audit @{ event = 'rejected'; reason = 'invalid_ip'; ip = $ip; request = $req.request_id }; Move-Item $file.FullName $doneDir -Force; continue }
        $blockedByPolicy = $protected | Where-Object { In-Cidr $ip $_ } | Select-Object -First 1
        if ($action -eq 'block' -and $blockedByPolicy) { Audit @{ event = 'rejected'; reason = 'protected_address'; ip = $ip; request = $req.request_id }; Move-Item $file.FullName $doneDir -Force; continue }
        if ($action -eq 'block') {
            Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
            New-NetFirewallRule -Name $ruleName -DisplayName ('Hybrid IoT SOAR block ' + $ip) -Direction Inbound -Action Block -Protocol TCP -LocalPort 8883 -RemoteAddress $ip -Profile Any | Out-Null
            Audit @{ event = 'blocked'; ip = $ip; port = 8883; operator = [string]$req.operator; incident = [string]$req.incident; request = [string]$req.request_id; rule = $ruleName }
        } elseif ($action -eq 'unblock') {
            Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
            Audit @{ event = 'unblocked'; ip = $ip; operator = [string]$req.operator; incident = [string]$req.incident; request = [string]$req.request_id; rule = $ruleName }
        } else {
            Audit @{ event = 'rejected'; reason = 'unknown_action'; ip = $ip; request = $req.request_id }
        }
        Move-Item $file.FullName $doneDir -Force
    }
    # Export the recent firewall log so the dashboard can read real source addresses (it cannot read this file itself).
    if (Test-Path $pfLog) { Get-Content $pfLog -Tail 3000 | Set-Content -Path $pfTail -Encoding utf8 }
    Start-Sleep -Seconds $PollSeconds
}
