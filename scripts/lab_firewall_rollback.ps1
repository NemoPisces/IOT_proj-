# Roll back scripts\lab_firewall_enable.ps1: turn the Public and Private firewall profiles back off
# and remove the lab allow rules it created. Run in an ADMINISTRATOR PowerShell.
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run in an Administrator PowerShell. No firewall changes made.'
}
Set-NetFirewallProfile -Profile Public, Private -Enabled False
Remove-NetFirewallRule -Name 'HybridIoT-LAB-MQTT-8883', 'HybridIoT-LAB-REPLAY-8788' -ErrorAction SilentlyContinue
Get-NetFirewallProfile -Profile Public, Private | Select-Object Name, Enabled | Format-Table -AutoSize | Out-String
Write-Output 'Rolled back: Public and Private firewall off; lab allow rules removed.'
