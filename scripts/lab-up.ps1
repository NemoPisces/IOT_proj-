<#
    lab-up.ps1  -  Khoi dong lab ESP32 + MQTT chi bang 1 lenh.

    Tu dong (TU XIN QUYEN ADMIN):
      1. Do IP Wi-Fi hien tai cua host.
      2. Cap nhat config.py (MQTT_HOST, WEB_ALLOWED_CLIENTS, HOST_SYNC_EPOCH) cho ca
         esp32\ va .local-deploy\thonny-upload\.
      3. Firewall: mo TCP 8883 cho subnet hien tai (+ 192.168.42.0/24 + loopback),
         go luat block cu.
      4. Proxy: dung lai netsh portproxy  <WiFi-IP>:8883 -> <broker VM>:8883  va bind that.
      5. Board: nap config.py + arm_now.py qua USB, set dong ho UTC, soft-reset (neu board cam USB).
      6. Kiem chung: proxy listen + broker thay esp32-s3-01.

    Dung:
      .\scripts\lab-up.ps1                 # lam het, tu tim cong COM
      .\scripts\lab-up.ps1 -Com COM5       # chi dinh cong board
      .\scripts\lab-up.ps1 -SkipBoard      # chi sua host (tu reboot board trong Thonny)
#>
[CmdletBinding()]
param(
    [string]$Com,
    [string]$BrokerVmIp = '192.168.42.1',
    [switch]$SkipBoard
)
$ErrorActionPreference = 'Stop'

# --- Tu xin quyen Administrator ---
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host '[*] Can quyen Administrator - dang mo cua so admin...' -ForegroundColor Yellow
    $a = @('-NoExit', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Com) { $a += @('-Com', $Com) }
    if ($SkipBoard) { $a += '-SkipBoard' }
    Start-Process powershell -Verb RunAs -ArgumentList $a
    return
}

function Ok($m){ Write-Host "[OK] $m" -ForegroundColor Green }
function Info($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# --- 0) Dong bo dong ho Windows qua HTTPS (hotspot chan NTP/UDP123) ---
# Lab (Docker/simulator) theo gio Windows. Neu Windows lech gio that, don tan cong
# tu Kali (lay gio that qua HTTPS) se bi simulator loai "expired_or_future". Dong bo de khop.
# Thu nhieu host vi hotspot co the chan/timeout mot so domain.
$timeHosts = @('https://www.google.com', 'https://www.cloudflare.com', 'https://www.microsoft.com', 'https://example.com')
$synced = $false
foreach ($h in $timeHosts) {
    try {
        $g = (Invoke-WebRequest -UseBasicParsing -Method Head $h -TimeoutSec 6).Headers['Date']
        if (-not $g) { continue }
        $utc = [datetime]::ParseExact($g, 'ddd, dd MMM yyyy HH:mm:ss \G\M\T', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
        $skew = ((Get-Date).ToUniversalTime() - $utc.ToUniversalTime()).TotalSeconds
        if ([math]::Abs($skew) -ge 2) { Set-Date $utc.ToLocalTime() | Out-Null; Ok ("Dong bo dong ho Windows qua $h (lech {0:N1}s) -> gio that." -f $skew) }
        else { Ok "Dong ho Windows dung (lech < 2s, qua $h)." }
        $synced = $true
        break
    } catch { continue }
}
if (-not $synced) { Warn "Khong dong bo duoc dong ho qua HTTPS (het host thu). Neu don tan cong bi loai 'expired_or_future', set gio tay: Set-Date." }

# --- 1) IP Wi-Fi hien tai ---
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
$ip = (Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^169\.254' -and $_.IPAddress -ne '127.0.0.1' } | Select-Object -First 1).IPAddress
if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "Khong do duoc IP Wi-Fi. Kiem tra ket noi mang." }
$subnet = ($ip -replace '\.\d+$', '.0') + '/24'
Info "IP host: $ip   |   subnet: $subnet   |   broker VM: $BrokerVmIp"

# --- 2) Cap nhat config.py ---
$now = [DateTimeOffset]::UtcNow
$epoch = $now.ToUnixTimeSeconds()
$wd = (([int]$now.UtcDateTime.DayOfWeek + 6) % 7)
$rtc = '(' + $now.Year + ',' + $now.Month + ',' + $now.Day + ',' + $wd + ',' + $now.Hour + ',' + $now.Minute + ',' + $now.Second + ',0)'
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Set-Cfg([string]$path, [hashtable]$kv) {
    if (-not (Test-Path $path)) { return }
    $t = [IO.File]::ReadAllText($path)
    foreach ($k in $kv.Keys) {
        $pat = "(?m)^\s*$k\s*=.*$"
        if ([regex]::IsMatch($t, $pat)) { $t = [regex]::Replace($t, $pat, ($k + ' = ' + $kv[$k])) }
        else { $t = $t.TrimEnd() + "`r`n" + $k + ' = ' + $kv[$k] + "`r`n" }
    }
    [IO.File]::WriteAllText($path, $t, $utf8)
}
$cfgMain = Join-Path $root 'esp32\config.py'
$cfgStaged = Join-Path $root '.local-deploy\thonny-upload\config.py'
$kv = @{ 'MQTT_HOST' = "'$ip'"; 'WEB_ALLOWED_CLIENTS' = "('$ip',)"; 'HOST_SYNC_EPOCH' = [string]$epoch }
Set-Cfg $cfgMain $kv
Set-Cfg $cfgStaged $kv
Ok "Da cap nhat config.py (MQTT_HOST=$ip, HOST_SYNC_EPOCH moi)."

# --- 3) Firewall ---
# Don TAT CA rule dong 8883 bat ke ten (qua nhieu lan sua tay truoc day co the con
# sot rule Block voi ten khac nhau), roi tao lai dung 1 rule Allow sach.
$old8883 = Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq '8883' } | Get-NetFirewallRule -ErrorAction SilentlyContinue
foreach ($r in $old8883) { Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue }
if ($old8883) { Info ("Da go {0} rule firewall cu tren cong 8883." -f (@($old8883).Count)) }
New-NetFirewallRule -Name 'HybridIoT-MQTT-8883-Allow-Hotspot' -DisplayName 'Hybrid IoT MQTT 8883 allow hotspot' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8883 -RemoteAddress $subnet, '192.168.42.0/24', '127.0.0.1' -Profile Any | Out-Null
Ok "Firewall: mo 8883 cho $subnet + 192.168.42.0/24 + loopback (khong con rule block nao khac)."

# --- 3b) Kiem tra Docker/broker dang chay truoc khi dung proxy ---
$brokerUp = (Test-NetConnection $BrokerVmIp -Port 8883 -WarningAction SilentlyContinue -ErrorAction SilentlyContinue).TcpTestSucceeded
if (-not $brokerUp) {
    Warn "Broker $BrokerVmIp`:8883 CHUA phan hoi. Kiem tra Docker Desktop da bat va stack da 'docker compose up' chua."
    Warn "Script van tiep tuc dung proxy, nhung se khong bind duoc neu broker chua chay."
} else {
    Ok "Broker $BrokerVmIp`:8883 dang phan hoi."
}

# --- 4) Proxy (netsh portproxy) ---
# Xoa moi entry 8883 cu (ke ca IP cu da doi), roi them moi va bind that.
$existing = (netsh interface portproxy show v4tov4) 2>$null
foreach ($line in $existing) {
    if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+8883\s') {
        netsh interface portproxy delete v4tov4 listenaddress=$($Matches[1]) listenport=8883 2>$null | Out-Null
    }
}
netsh interface portproxy add v4tov4 listenaddress=$ip listenport=8883 connectaddress=$BrokerVmIp connectport=8883 | Out-Null
Restart-Service iphlpsvc
Start-Sleep -Seconds 2
$proxyOk = (Test-NetConnection $ip -Port 8883 -WarningAction SilentlyContinue).TcpTestSucceeded
if ($proxyOk) { Ok "Proxy listen $($ip):8883 -> $($BrokerVmIp):8883 (OK)." }
else { Warn "Proxy chua listen. Kiem tra Docker/broker dang chay ($BrokerVmIp:8883)." }

# --- 5) Board qua USB ---
if (-not $SkipBoard) {
    if (Get-Process -Name thonny -ErrorAction SilentlyContinue) {
        Warn "Thonny dang mo -> BO QUA nap board (cong USB bi giu). Dong Thonny roi chay lai, hoac dung -SkipBoard va tu reboot board."
    } else {
        $com = $Com
        if (-not $com) {
            $ids = 'VID_303A&PID_4001|VID_303A&PID_1001|VID_10C4&PID_EA60|VID_1A86&PID_7523'
            $found = @(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -match $ids -and $_.Name -match '\((COM\d+)\)' } | ForEach-Object { [regex]::Match($_.Name, '\((COM\d+)\)').Groups[1].Value } | Sort-Object -Unique)
            if ($found.Count -eq 1) { $com = $found[0] }
            elseif ($found.Count -eq 0) { Warn "Khong thay cong USB ESP32. Cam board hoac truyen -Com COM5." }
            else { Warn "Thay nhieu cong: $($found -join ', '). Chay lai voi -Com <COMx>." }
        }
        if ($com) {
            $py = Join-Path $root '.venv\Scripts\python.exe'
            $arm = Join-Path $root '.local-deploy\thonny-upload\arm_now.py'
            Info "Nap config + dong ho vao board tren $com ..."
            $dev = 'port:' + $com
            # Chay tung lenh rieng va KIEM TUNG BUOC (mpremote khong duoc noi nhieu
            # "fs cp" tren mot dong - xem bug da gap voi refresh-esp32-wifi.ps1).
            $rc = 0
            & $py -m mpremote connect $dev fs cp $cfgMain ':config.py' 2>&1 | Out-Host; if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE }
            if ($rc -eq 0) { & $py -m mpremote connect $dev fs cp $arm ':arm_now.py' 2>&1 | Out-Host; if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE } }
            if ($rc -eq 0) { & $py -m mpremote connect $dev exec ('import machine; machine.RTC().datetime(' + $rtc + ')') 2>&1 | Out-Host; if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE } }
            if ($rc -eq 0) { & $py -m mpremote connect $dev soft-reset 2>&1 | Out-Host; if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE } }
            if ($rc -eq 0) { Ok "Da nap board + set gio + reboot ($com). Board dang khoi dong lai." }
            else { Warn "Nap board loi o mot buoc (exit $rc). Dong Thonny va thu lai, hoac nap tay." }
        }
    }
} else {
    Info "Bo qua board (-SkipBoard). Hay reboot board trong Thonny (Ctrl-D)."
}

# --- 6) Kiem chung board len broker ---
Info "Cho board nối broker (~15s)..."
Start-Sleep -Seconds 15
$seen = docker logs --since 1m hybrid-iot-security-mosquitto-1 2>$null | Select-String 'esp32-s3-01'
if ($seen) { Ok "Board da len broker:"; $seen | Select-Object -Last 3 | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray } }
else { Warn "Chua thay esp32-s3-01 tren broker. Xem log Thonny: neu con 'MQTT connect failed' -> doi them 10-20s; neu board dang o REPL -> Ctrl-D de chay main.py." }

Write-Host ''
Ok "XONG. Muon chay kich ban thi mo Thonny va arm:  exec(open('arm_now.py').read())"
Write-Host "   (Arm trong ~5 phut sau khi chay script de con dung gio.)" -ForegroundColor DarkGray
