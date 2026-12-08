param(
    [Parameter(Mandatory=$true)][System.Net.IPAddress]$LaptopIp,
    [Parameter(Mandatory=$true)][System.Net.IPAddress]$Esp32Ip
)
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an Administrator PowerShell. No firewall changes made.'
}
$localAddress = $LaptopIp.ToString()
$remoteAddress = $Esp32Ip.ToString()
if (-not (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -EQ $localAddress)) {
    throw 'LaptopIp is not assigned to this host.'
}
if ($Esp32Ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { throw 'Use IPv4 addresses.' }
$ruleName = 'HybridIoT-ESP32-MQTT-TLS'
$blockName = 'HybridIoT-ESP32-MQTT-TLS-BlockOthers'
if ((Get-NetFirewallRule -Name $ruleName,$blockName -ErrorAction SilentlyContinue)) {
    throw 'Lab firewall rules already exist; inspect them before changing scope.'
}
function ConvertTo-Number([System.Net.IPAddress]$Address) {
    [uint64]$value = 0
    foreach ($octet in $Address.GetAddressBytes()) { $value = ($value * 256) + $octet }
    return $value
}
function ConvertTo-Address([uint64]$Value) {
    return ('{0}.{1}.{2}.{3}' -f (($Value -shr 24) -band 255), (($Value -shr 16) -band 255), (($Value -shr 8) -band 255), ($Value -band 255))
}
# Explicit blocks override unrelated broad inbound Docker allow rules.
$allowed = @(ConvertTo-Number $LaptopIp; ConvertTo-Number $Esp32Ip) | Sort-Object -Unique
$blocked = @()
[uint64]$start = 0
foreach ($entry in $allowed) {
    if ($entry -gt $start) { $blocked += ((ConvertTo-Address $start) + '-' + (ConvertTo-Address ($entry - 1))) }
    $start = $entry + 1
}
if ($start -le 4294967295) { $blocked += ((ConvertTo-Address $start) + '-255.255.255.255') }
New-NetFirewallRule -Name $blockName -DisplayName 'Hybrid IoT MQTT TLS block other IPv4 sources' -Direction Inbound -Action Block -Protocol TCP -LocalAddress $localAddress -LocalPort 8883 -RemoteAddress $blocked -Profile Any | Out-Null
New-NetFirewallRule -Name $ruleName -DisplayName 'Hybrid IoT ESP32 MQTT TLS' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $localAddress -LocalPort 8883 -RemoteAddress $remoteAddress,$localAddress -Profile Any | Out-Null
Write-Output 'Created scoped TLS allow/block rules for the board and this laptop only.'
Write-Output 'Next set MQTT_LAN_IP to the laptop address and recreate the ESP32 Compose overlay.'
