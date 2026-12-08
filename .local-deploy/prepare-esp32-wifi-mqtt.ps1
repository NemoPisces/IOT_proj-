[CmdletBinding()]
param(
    [ValidateSet('Install', 'Remove')]
    [string]$Action = 'Install',
    [string]$ListenAddress,
    [string]$Esp32Address = '10.55.61.27'
)

$ErrorActionPreference = 'Stop'
$brokerAddress = '192.168.42.1'
$port = 8883
$firewallRuleName = 'Hybrid-IoT-MQTT-ESP32-only'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Mo PowerShell bang Run as administrator roi chay lai script nay.'
}

if ([string]::IsNullOrWhiteSpace($ListenAddress)) {
    $wifiAddresses = @(Get-NetIPAddress -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254*' })
    if ($wifiAddresses.Count -ne 1) {
        throw 'Khong tu nhan duoc duy nhat mot IPv4 tren Wi-Fi; truyen -ListenAddress theo IP hien tai.'
    }
    $ListenAddress = $wifiAddresses[0].IPAddress
}
$listenAddress = $ListenAddress
$esp32Address = $Esp32Address

if ($Action -eq 'Remove') {
    Get-NetFirewallRule -DisplayName $firewallRuleName -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
    & netsh interface portproxy delete v4tov4 listenaddress=$listenAddress listenport=$port 2>$null | Out-Null
    [pscustomobject]@{ result = 'removed'; listener = "${listenAddress}:${port}"; target = "${brokerAddress}:${port}" }
    exit 0
}

if (-not (Get-NetIPAddress -AddressFamily IPv4 -IPAddress $listenAddress -ErrorAction SilentlyContinue)) {
    throw "IP Wi-Fi $listenAddress khong con gan tren may Windows; dung lai va cap nhat IP truoc khi tao proxy."
}

$brokerTest = [System.Net.Sockets.TcpClient]::new()
try {
    $connect = $brokerTest.BeginConnect($brokerAddress, $port, $null, $null)
    if (-not $connect.AsyncWaitHandle.WaitOne(2500)) { throw 'Broker TLS host-only khong phan hoi.' }
    $brokerTest.EndConnect($connect)
} finally {
    $brokerTest.Dispose()
}

if ((Get-Service iphlpsvc).Status -ne 'Running') {
    Start-Service iphlpsvc
}

& netsh interface portproxy delete v4tov4 listenaddress=$listenAddress listenport=$port 2>$null | Out-Null
& netsh interface portproxy add v4tov4 listenaddress=$listenAddress listenport=$port connectaddress=$brokerAddress connectport=$port
if ($LASTEXITCODE -ne 0) { throw 'Windows PortProxy khong tao duoc listener.' }

Get-NetFirewallRule -DisplayName $firewallRuleName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $firewallRuleName `
    -Description 'Allow MQTT TLS only from the current ESP32-S3 address to the broker proxy.' `
    -Direction Inbound -Action Allow -Protocol TCP `
    -LocalAddress $listenAddress -LocalPort $port `
    -RemoteAddress $esp32Address -Profile Any -EdgeTraversalPolicy Block | Out-Null

# A pre-existing catch-all MQTT block rule overrides allow rules in Windows Firewall.
# Rebuild applicable block ranges from their intended allow lists plus the current board IP.
function ConvertTo-IPv4Number([string]$Address) {
    $octets = $Address.Split('.')
    if ($octets.Count -ne 4) { throw "Invalid IPv4 address in firewall range: $Address" }
    [uint64]$number = 0
    foreach ($octet in $octets) { $number = ($number * 256) + [uint64]$octet }
    return $number
}
function ConvertTo-IPv4Address([uint64]$Number) {
    return ('{0}.{1}.{2}.{3}' -f (($Number -shr 24) -band 255), (($Number -shr 16) -band 255), (($Number -shr 8) -band 255), ($Number -band 255))
}
function ConvertTo-IPv4Interval([string]$Entry) {
    if ($Entry -match '^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$') {
        return [pscustomobject]@{ Start = (ConvertTo-IPv4Number $Matches[1]); End = (ConvertTo-IPv4Number $Matches[2]) }
    }
    if ($Entry -match '^(\d{1,3}(?:\.\d{1,3}){3})/([^/]+)$') {
        [uint64]$addressNumber = ConvertTo-IPv4Number $Matches[1]
        $maskText = $Matches[2]
        if ($maskText -match '^\d{1,2}$') {
            $prefix = [int]$maskText
            if ($prefix -lt 0 -or $prefix -gt 32) { throw "Invalid IPv4 prefix: $Entry" }
            [uint64]$mask = if ($prefix -eq 0) { 0 } else { 4294967295 - [math]::Pow(2, 32 - $prefix) + 1 }
        } else { [uint64]$mask = ConvertTo-IPv4Number $maskText }
        [uint64]$start = $addressNumber -band $mask
        [uint64]$end = $start + (4294967295 - $mask)
        return [pscustomobject]@{ Start = $start; End = $end }
    }
    [uint64]$single = ConvertTo-IPv4Number $Entry
    return [pscustomobject]@{ Start = $single; End = $single }
}
function Get-ComplementIPv4Ranges([string[]]$AllowedEntries) {
    $intervals = @()
    foreach ($entry in $AllowedEntries) { $intervals += (ConvertTo-IPv4Interval $entry) }
    $ordered = @($intervals | Sort-Object Start)
    $merged = @()
    foreach ($interval in $ordered) {
        if ($merged.Count -eq 0 -or [uint64]$interval.Start -gt ([uint64]$merged[-1].End + 1)) {
            $merged += [pscustomobject]@{ Start = [uint64]$interval.Start; End = [uint64]$interval.End }
        } elseif ([uint64]$interval.End -gt [uint64]$merged[-1].End) {
            $merged[-1].End = [uint64]$interval.End
        }
    }
    $blocked = @()
    [uint64]$cursor = 0
    [uint64]$maxIPv4 = 4294967295
    foreach ($interval in $merged) {
        if ($cursor -lt [uint64]$interval.Start) {
            $blocked += ((ConvertTo-IPv4Address $cursor) + '-' + (ConvertTo-IPv4Address ([uint64]$interval.Start - 1)))
        }
        if ([uint64]$interval.End -ge $maxIPv4) { $cursor = $maxIPv4 + 1; break }
        $cursor = [uint64]$interval.End + 1
    }
    if ($cursor -le $maxIPv4) { $blocked += ((ConvertTo-IPv4Address $cursor) + '-255.255.255.255') }
    return $blocked
}
$blockingRules = Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Direction Inbound -Action Block -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'Hybrid IoT MQTT.*8883|Hybrid IoT MQTT TLS' }
foreach ($blockingRule in $blockingRules) {
    $portFilter = $blockingRule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
    if ($portFilter.LocalPort -notcontains "$port" -and $portFilter.LocalPort -notcontains 'Any') { continue }
    $addressFilter = $blockingRule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
    $localAddresses = @($addressFilter.LocalAddress)
    if ($localAddresses -notcontains 'Any' -and $localAddresses -notcontains $listenAddress) { continue }
    if ($blockingRule.DisplayName -eq 'Hybrid IoT MQTT 8883 block other sources') {
        $baseAllowRule = Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName 'Hybrid IoT MQTT 8883 allow lab sources' -ErrorAction SilentlyContinue
        if (-not $baseAllowRule) { throw 'Cannot find the base MQTT lab allow rule; will not weaken the block rule.' }
        $baseAllowFilter = $baseAllowRule | Get-NetFirewallAddressFilter
        $allowedEntries = @($baseAllowFilter.RemoteAddress) + @($esp32Address)
    } else {
        $allowedEntries = @($listenAddress, $esp32Address)
    }
    $newRanges = @(Get-ComplementIPv4Ranges $allowedEntries)
    if ($newRanges.Count -eq 0) { throw "Refusing to remove all remote-address blocks from $($blockingRule.DisplayName)." }
    if (($addressFilter.RemoteAddress -join '|') -ne ($newRanges -join '|')) {
        Set-NetFirewallAddressFilter -InputObject $addressFilter -RemoteAddress $newRanges | Out-Null
    }
}

$listener = $false
for ($attempt = 0; $attempt -lt 10; $attempt++) {
    $probe = [System.Net.Sockets.TcpClient]::new()
    try {
        $connect = $probe.BeginConnect($listenAddress, $port, $null, $null)
        if ($connect.AsyncWaitHandle.WaitOne(500)) {
            try { $probe.EndConnect($connect); $listener = $true } catch { }
        }
    } finally {
        $probe.Dispose()
    }
    if ($listener) { break }
    Start-Sleep -Milliseconds 300
}
if (-not $listener) { throw 'Proxy listener chua mo; kiem tra lai portproxy va Firewall.' }

[pscustomobject]@{
    result = 'proxy_ready_waiting_for_esp32'
    listener = "${listenAddress}:${port}"
    forwards_to = "${brokerAddress}:${port}"
    firewall_source_only = $esp32Address
    note = 'Proxy and scoped firewall are installed; verify MQTT reconnect from ESP32 before running a scenario.'
}
