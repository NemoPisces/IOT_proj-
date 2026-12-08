# Enable Windows Firewall on the Wi-Fi (Public) and Radmin VPN (Private) profiles for the IoT lab,
# keeping every lab service reachable. Run in an ADMINISTRATOR PowerShell.
# Rollback: scripts\lab_firewall_rollback.ps1
# Docker Desktop and WSL adapters are NOT changed by this script.
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run in an Administrator PowerShell. No firewall changes made.'
}

# 1. Lab allow rules first, so nothing needed is blocked when the firewall turns on.
#    8883: MQTT TLS (board 10.217.38.0/24, Kali on VMnet8 192.168.42.0/24, loopback).
#    8788: replay-capture endpoint used by Kali in the replay scenario (VMnet8 only).
$rules = @(
    @{ Name='HybridIoT-LAB-MQTT-8883'; Port=8883; Remote=@('10.217.38.0/24','192.168.42.0/24','127.0.0.1') },
    @{ Name='HybridIoT-LAB-REPLAY-8788'; Port=8788; Remote=@('192.168.42.0/24','127.0.0.1') }
)
foreach ($r in $rules) {
    Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $r.Name -DisplayName ('Hybrid IoT lab ' + $r.Port) -Direction Inbound -Action Allow -Protocol TCP -LocalPort $r.Port -RemoteAddress $r.Remote -Profile Any | Out-Null
}

# 2. Turn the firewall on for the two profiles that currently have it off.
Set-NetFirewallProfile -Profile Public, Private -Enabled True

# 3. Report state.
Get-NetFirewallProfile -Profile Public, Private | Select-Object Name, Enabled | Format-Table -AutoSize | Out-String
Write-Output 'Firewall enabled on Public and Private. Lab allow rules: 8883, 8788.'
Write-Output 'Check board (MQTT on 8883), Kali, and the dashboard. If anything breaks, run scripts\lab_firewall_rollback.ps1.'
