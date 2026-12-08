[CmdletBinding()]
param(
    [string]$WifiInterfaceAlias,
    [string]$Esp32Address,
    [string]$SerialPort,
    [string]$MqttContainer = 'hybrid-iot-security-mosquitto-1',
    [switch]$RefreshWifiCredentials,
    [ValidateRange(15, 240)][int]$WaitSeconds = 120
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$prepare = Join-Path $PSScriptRoot 'prepare-esp32-wifi-mqtt.ps1'
$config = Join-Path $projectRoot 'esp32\config.py'
$stagedConfig = Join-Path $PSScriptRoot 'thonny-upload\config.py'
$armNow = Join-Path $PSScriptRoot 'thonny-upload\arm_now.py'
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
$broker = '192.168.42.1'
$brokerPort = 8883
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Mo PowerShell bang Run as administrator roi chay lai script.'
}
if (Get-Process -Name thonny -ErrorAction SilentlyContinue) {
    throw 'Hay dong Thonny truoc; no dang giu cong USB cua ESP32.'
}
foreach ($path in @($prepare, $config, $stagedConfig, $armNow, $python)) {
    if (-not (Test-Path -LiteralPath $path)) { throw ('Thieu file can thiet: ' + $path) }
}

# Find the connected WLAN and its current IPv4 address.
$rawWifi = (& netsh wlan show interfaces 2>$null | Out-String)
$wifiBlocks = [regex]::Split($rawWifi, '(?:\r?\n){2,}')
$wifi = $null
foreach ($block in $wifiBlocks) {
    if ($block -notmatch '(?mi)^\s*State\s*:\s*connected\s*$') { continue }
    $nameMatch = [regex]::Match($block, '(?mi)^\s*Name\s*:\s*(.+?)\s*$')
    $ssidMatch = [regex]::Match($block, '(?mi)^\s*SSID\s*:\s*(.+?)\s*$')
    if (-not $ssidMatch.Success) { continue }
    $alias = if ($WifiInterfaceAlias) { $WifiInterfaceAlias } elseif ($nameMatch.Success) { $nameMatch.Groups[1].Value.Trim() } else { 'Wi-Fi' }
    $adapter = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue
    if (-not $adapter) { continue }
    $ips = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' })
    if ($ips.Count -eq 1) {
        $wifi = [pscustomobject]@{ Alias=$alias; Ssid=$ssidMatch.Groups[1].Value.Trim(); Ip=$ips[0].IPAddress; Prefix=[int]$ips[0].PrefixLength }
        break
    }
}
if (-not $wifi) { throw 'Khong doc duoc Wi-Fi dang ket noi va IPv4 cua may.' }

function ConvertTo-PyString([string]$value) {
    return "'" + $value.Replace('\','\\').Replace("'","\'") + "'"
}
function Update-Config([string]$path, [System.Collections.IDictionary]$values) {
    $lines = @([System.IO.File]::ReadAllText($path) -split '\r?\n')
    $found = @{}
    for ($i=0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*([A-Z_]+)\s*=') {
            $key = $Matches[1]
            if ($values.Contains($key)) { $lines[$i] = $key + ' = ' + $values[$key]; $found[$key] = $true }
        }
    }
    foreach ($key in $values.Keys) { if (-not $found.ContainsKey($key)) { $lines += ($key + ' = ' + $values[$key]) } }
    [System.IO.File]::WriteAllText($path, (($lines -join [Environment]::NewLine).TrimEnd() + [Environment]::NewLine), [System.Text.UTF8Encoding]::new($false))
}
function Test-BoardStatus([string]$ip) {
    $response = $null
    try {
        $request = [System.Net.HttpWebRequest]::Create('http://' + $ip + '/status')
        $request.Method = 'GET'; $request.Timeout = 1200; $request.ReadWriteTimeout = 1200; $request.Proxy = $null
        $response = $request.GetResponse()
        $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
        try { $body = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $status = $body | ConvertFrom-Json
        return ($status.state_basis -eq 'gpio_output_not_physical_feedback' -and $null -ne $status.fans -and $null -ne $status.sensor)
    } catch { return $false }
    finally { if ($response) { $response.Dispose() } }
}
function ConvertTo-IpNumber([string]$ip) {
    [uint64]$n=0
    foreach ($b in [System.Net.IPAddress]::Parse($ip).GetAddressBytes()) { $n=($n*256)+[uint64]$b }
    return $n
}
function ConvertTo-IpString([uint64]$n) {
    return ('{0}.{1}.{2}.{3}' -f (($n -shr 24)-band 255),(($n -shr 16)-band 255),(($n -shr 8)-band 255),($n-band 255))
}
function Find-Board([int]$waitSeconds) {
    $targets = @()
    if ($Esp32Address) { $targets = @($Esp32Address) }
    else {
        if ($wifi.Prefix -lt 1 -or $wifi.Prefix -gt 30) { throw 'Subnet khong ho tro quet tu dong; hay truyen -Esp32Address.' }
        [uint64]$hostBits=[math]::Pow(2,32-$wifi.Prefix)-1
        if ($hostBits -gt 1023) { throw 'Subnet lon hon 1024 dia chi; hay truyen -Esp32Address.' }
        [uint64]$network=(ConvertTo-IpNumber $wifi.Ip) -band (4294967295-$hostBits)
        for ([uint64]$n=$network+1; $n -lt ($network+$hostBits); $n++) { $targets += (ConvertTo-IpString $n) }
    }
    $deadline=[DateTime]::UtcNow.AddSeconds($waitSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        for ($base=0; $base -lt $targets.Count; $base+=40) {
            $pending=[System.Collections.Generic.List[object]]::new()
            $end=[math]::Min($base+40,$targets.Count)
            for ($i=$base; $i -lt $end; $i++) {
                $client=[System.Net.Sockets.TcpClient]::new()
                try { $pending.Add([pscustomobject]@{Ip=$targets[$i];Client=$client;Async=$client.BeginConnect($targets[$i],80,$null,$null);Done=$false}) }
                catch { $client.Dispose() }
            }
            $until=[DateTime]::UtcNow.AddMilliseconds(400)
            do {
                $waiting=$false
                foreach ($p in $pending) { if (-not $p.Done -and $p.Async.AsyncWaitHandle.WaitOne(0)) { $p.Done=$true }; if (-not $p.Done) { $waiting=$true } }
                if ($waiting -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 20 }
            } while ($waiting -and [DateTime]::UtcNow -lt $until)
            foreach ($p in $pending) {
                $open=$false
                try { if ($p.Done) { $p.Client.EndConnect($p.Async); $open=$p.Client.Connected } } catch { } finally { $p.Client.Dispose() }
                if ($open -and (Test-BoardStatus $p.Ip)) { return $p.Ip }
            }
        }
        Start-Sleep -Seconds 2
    }
    return $null
}
function Test-Tcp([string]$ip,[int]$port) {
    $client=[System.Net.Sockets.TcpClient]::new()
    try { $a=$client.BeginConnect($ip,$port,$null,$null); if (-not $a.AsyncWaitHandle.WaitOne(2500)) { return $false }; $client.EndConnect($a); return $true }
    catch { return $false } finally { $client.Dispose() }
}

# The VM broker must be reachable before editing or uploading board settings.
if (-not (Test-Tcp $broker $brokerPort)) { throw 'Broker lab 192.168.42.1:8883 chua truy cap duoc; chua thay doi cau hinh.' }

$portName = $SerialPort
if (-not $portName) {
    $ids='VID_303A&PID_4001|VID_303A&PID_1001|VID_10C4&PID_EA60|VID_1A86&PID_7523'
    $foundPorts=@(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
        Where-Object { $_.PNPDeviceID -match $ids -and $_.Name -match '\((COM\d+)\)' } |
        ForEach-Object { [regex]::Match($_.Name,'\((COM\d+)\)').Groups[1].Value } | Sort-Object -Unique)
    if ($foundPorts.Count -ne 1) { throw 'Khong tim duoc duy nhat cong USB ESP32; truyen -SerialPort COM5.' }
    $portName=$foundPorts[0]
}
if ($portName -notmatch '^COM\d+$') { throw 'SerialPort phai co dang COM5.' }

$sourceText=[System.IO.File]::ReadAllText($config)
$oldSsid=[regex]::Match($sourceText,'(?m)^\s*SSID\s*=\s*[''"]([^''"]*)[''"]\s*$')
if (-not $oldSsid.Success) { throw 'Khong doc duoc SSID trong esp32\config.py.' }
$password=$null
if ($RefreshWifiCredentials -or $oldSsid.Groups[1].Value -ne $wifi.Ssid) {
    $secure=Read-Host ('Nhap mat khau Wi-Fi ' + $wifi.Ssid) -AsSecureString
    $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr); $secure.Dispose() }
}

$now=[DateTimeOffset]::UtcNow
$epoch=$now.ToUnixTimeSeconds()
$weekday=(([int]$now.UtcDateTime.DayOfWeek+6)%7)
$rtc='('+$now.Year+','+$now.Month+','+$now.Day+','+$weekday+','+$now.Hour+','+$now.Minute+','+$now.Second+',0)'
$values=[ordered]@{
    SSID=(ConvertTo-PyString $wifi.Ssid)
    MQTT_HOST=(ConvertTo-PyString $wifi.Ip)
    WEB_ALLOWED_CLIENTS=('('+(ConvertTo-PyString $wifi.Ip)+',)')
    HOST_SYNC_EPOCH=[string]$epoch
}
if ($null -ne $password) { $values['PASSWORD']=ConvertTo-PyString $password }
$backup=Join-Path $PSScriptRoot ('backups\wifi-refresh-'+$now.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,6))
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item -LiteralPath $config -Destination (Join-Path $backup 'config.py')
Copy-Item -LiteralPath $stagedConfig -Destination (Join-Path $backup 'thonny-config.py')
Update-Config $config $values
Update-Config $stagedConfig $values

# mpremote 1.29: chay tung lenh rieng. KHONG noi nhieu "fs cp" tren mot dong
# vi "cp" nuot cac token ke sau va coi file cuoi la thu muc dich -> "destination does not exist".
$dev = 'port:' + $portName
$copyOutput = @()
$rc = 0
$copyOutput += (& $python -m mpremote connect $dev fs cp $config ':config.py' 2>&1); if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE }
if ($rc -eq 0) { $copyOutput += (& $python -m mpremote connect $dev fs cp $armNow ':arm_now.py' 2>&1); if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE } }
if ($rc -eq 0) { $copyOutput += (& $python -m mpremote connect $dev exec ('import machine; machine.RTC().datetime(' + $rtc + ')') 2>&1); if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE } }
if ($rc -eq 0) { $copyOutput += (& $python -m mpremote connect $dev soft-reset 2>&1); if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE } }
if ($rc -ne 0) {
    Copy-Item -LiteralPath (Join-Path $backup 'config.py') -Destination $config -Force
    Copy-Item -LiteralPath (Join-Path $backup 'thonny-config.py') -Destination $stagedConfig -Force
    throw ('Upload qua '+$portName+' that bai; cau hinh local da duoc khoi phuc. Dong Thonny va thu lai.')
}
$password=$null
Write-Host ('Da nap Wi-Fi va gio UTC tu Windows qua USB ('+$portName+'); dang tim ESP32 tren Wi-Fi...')
$board=Find-Board $WaitSeconds
if (-not $board) { throw 'ESP32 chua tra loi /status. Kiem tra SSID/mat khau; cau hinh moi da duoc nap vao board.' }

& $prepare -Action Install -ListenAddress $wifi.Ip -Esp32Address $board | Out-Null
$logStart=$now.ToString('yyyy-MM-ddTHH:mm:ssZ')
$mqtt=$false
$deadline=[DateTime]::UtcNow.AddSeconds(90)
while ([DateTime]::UtcNow -lt $deadline) {
    $logs=& docker logs --since $logStart --timestamps $MqttContainer 2>$null
    if ($LASTEXITCODE -eq 0 -and (($logs -join [Environment]::NewLine) -match 'Received (PINGREQ|PUBLISH) from esp32-s3-01')) { $mqtt=$true; break }
    Start-Sleep -Seconds 5
}
[pscustomobject]@{
    result=if ($mqtt) {'ready_for_scenario'} else {'network_ready_mqtt_unconfirmed'}
    wifi_ssid=$wifi.Ssid
    windows_wifi_ip=$wifi.Ip
    esp32_ip=$board
    mqtt_proxy=($wifi.Ip+':8883 -> '+$broker+':8883')
    esp32_status_http='verified'
    mqtt_seen_by_broker=$mqtt
    rtc_source='Windows UTC transferred over USB'
    backup=$backup
    note=if ($mqtt) {'Wi-Fi, ESP32 status, proxy and fresh MQTT traffic are verified.'} else {'Mang da san sang; kiem tra Mosquitto logs va ESP32 shell truoc khi chay kich ban.'}
}
