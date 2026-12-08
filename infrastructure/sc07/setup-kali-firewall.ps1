$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Config = Get-Content (Join-Path $PSScriptRoot 'kali_config.json') -Raw | ConvertFrom-Json
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell as Administrator, then rerun setup-kali-firewall.ps1.'
}
if (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }) {
    throw 'Windows Firewall is disabled for at least one profile; enable it before opening the SC07 test port.'
}

$hostAddress = [string]$Config.host_ip
$kaliAddress = [string]$Config.kali_ip
$port = [int]$Config.port
$localAddress = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
    Where-Object { $_.IPAddress -eq $hostAddress -and $_.AddressState -eq 'Preferred' } |
    Select-Object -First 1
if (-not $localAddress) { throw "Host address $hostAddress is not assigned. Recheck infrastructure\sc07\kali_config.json." }
$kaliSsh = Test-NetConnection -ComputerName $kaliAddress -Port 22 -WarningAction SilentlyContinue
if (-not $kaliSsh.TcpTestSucceeded) { throw "Kali SSH is not reachable at $kaliAddress. Update kali_config.json after checking Kali's IP." }

$allowName = 'HybridIoT-SC07-Allow-Kali'
$blockName = 'HybridIoT-SC07-Block-Kali'
Get-NetFirewallRule -DisplayName $allowName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Get-NetFirewallRule -DisplayName $blockName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $allowName -Direction Inbound -Action Allow -Protocol TCP `
    -LocalAddress $hostAddress -LocalPort $port -RemoteAddress $kaliAddress -Profile Any | Out-Null

Write-Output "Firewall ready: TCP $port is allowed only from Kali $kaliAddress to VMware host $hostAddress."
