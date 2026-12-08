# Scoped inbound firewall for the lab MQTT TLS listener (TCP 8883).
# Run in an ADMINISTRATOR PowerShell. Allows only the board network, the VMware VMnet8
# network used by Kali, and loopback. Every other IPv4 source is blocked on 8883.
# Block rules take precedence over allow rules, so the block list is the complement of the allow list.
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an Administrator PowerShell. No firewall changes made.'
}
$allowName = 'HybridIoT-MQTT-8883-Allow-Lab'
$blockName = 'HybridIoT-MQTT-8883-Block-Others'
$blockRanges = @(
'0.0.0.0-7.255.255.255','8.0.0.0-9.255.255.255','10.0.0.0-10.84.31.255','10.84.33.0-10.127.255.255','10.128.0.0-10.191.255.255','10.192.0.0-10.207.255.255',
'10.208.0.0-10.215.255.255','10.216.0.0-10.216.255.255','10.217.0.0-10.217.31.255','10.217.32.0-10.217.35.255','10.217.36.0-10.217.37.255',
'10.217.39.0-10.217.39.255','10.217.40.0-10.217.47.255','10.217.48.0-10.217.63.255','10.217.64.0-10.217.127.255','10.217.128.0-10.217.255.255',
'10.218.0.0-10.219.255.255','10.220.0.0-10.223.255.255','10.224.0.0-10.255.255.255','11.0.0.0-11.255.255.255','12.0.0.0-15.255.255.255',
'16.0.0.0-31.255.255.255','32.0.0.0-63.255.255.255','64.0.0.0-95.255.255.255','96.0.0.0-111.255.255.255','112.0.0.0-119.255.255.255',
'120.0.0.0-123.255.255.255','124.0.0.0-125.255.255.255','126.0.0.0-126.255.255.255','128.0.0.0-191.255.255.255','192.0.0.0-192.127.255.255',
'192.128.0.0-192.159.255.255','192.160.0.0-192.167.255.255','192.168.0.0-192.168.31.255','192.168.32.0-192.168.39.255','192.168.40.0-192.168.41.255',
'192.168.43.0-192.168.43.255','192.168.44.0-192.168.47.255','192.168.48.0-192.168.63.255','192.168.64.0-192.168.127.255','192.168.128.0-192.168.255.255',
'192.169.0.0-192.169.255.255','192.170.0.0-192.171.255.255','192.172.0.0-192.175.255.255','192.176.0.0-192.191.255.255','192.192.0.0-192.255.255.255',
'193.0.0.0-193.255.255.255','194.0.0.0-195.255.255.255','196.0.0.0-199.255.255.255','200.0.0.0-207.255.255.255','208.0.0.0-223.255.255.255',
'224.0.0.0-255.255.255.255')
Remove-NetFirewallRule -Name $allowName, $blockName -ErrorAction SilentlyContinue
New-NetFirewallRule -Name $allowName -DisplayName 'Hybrid IoT MQTT 8883 allow lab sources' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8883 -RemoteAddress @('10.84.32.0/24', '10.217.38.0/24', '192.168.42.0/24', '127.0.0.1') -Profile Any | Out-Null
New-NetFirewallRule -Name $blockName -DisplayName 'Hybrid IoT MQTT 8883 block other sources' -Direction Inbound -Action Block -Protocol TCP -LocalPort 8883 -RemoteAddress $blockRanges -Profile Any | Out-Null
Write-Output 'Created: allow for 10.84.32.0/24, 10.217.38.0/24, 192.168.42.0/24, 127.0.0.1; block for all other IPv4 sources on TCP 8883.'
