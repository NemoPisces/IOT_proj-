<#
    fix_mqtt_after_wifi.ps1
    Khac phuc loi MQTT tren ESP32 sau khi DOI WIFI.

    Nguyen nhan goc khi doi WiFi:
      1) Host nhan IP LAN moi  -> config.py cua board (MQTT_HOST) tro sai IP broker.
      2) Board phai vao WiFi moi -> SSID/PASSWORD trong config.py phai dung mang moi.
      3) Firewall 8883 chi mo cho subnet cu -> subnet WiFi moi bi chan.
    Cert TLS gan voi hostname "iot-broker.lab" (server_hostname), KHONG gan IP,
    nen doi IP KHONG can tao lai cert.

    Script lam (phia host, tu dong):
      - Do IP LAN hien tai cua host.
      - Cap nhat config.py (esp32\ va .local-deploy\thonny-upload\): MQTT_HOST,
        WEB_ALLOWED_CLIENTS, va SSID/PASSWORD neu truyen -Ssid/-Password.
      - Mo firewall TCP 8883 cho subnet WiFi moi (+ cac subnet lab + loopback).
      - Kiem tra broker dang nghe 8883.
      - (Tuy chon) tu nap config.py vao board qua mpremote neu truyen -Com.

    Vi du:
      .\scripts\fix_mqtt_after_wifi.ps1
      .\scripts\fix_mqtt_after_wifi.ps1 -Ssid 'WiFi_Moi' -Password 'matkhau123'
      .\scripts\fix_mqtt_after_wifi.ps1 -Ssid 'WiFi_Moi' -Password 'matkhau123' -Com COM3
#>
[CmdletBinding()]
param(
    [string]$Ssid,
    [string]$Password,
    [string]$Com,
    [string]$HostIp,
    [switch]$SkipFirewall
)
$ErrorActionPreference = 'Stop'

function Info($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m){ Write-Host "[OK] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

# --- 0) Thu muc du an ---
$root = Split-Path -Parent $PSScriptRoot
Info "Thu muc du an: $root"
$cfgPaths = @(
    (Join-Path $root 'esp32\config.py'),
    (Join-Path $root '.local-deploy\thonny-upload\config.py')
) | Where-Object { Test-Path $_ }
if (-not $cfgPaths) { throw 'Khong tim thay config.py nao de cap nhat.' }

# --- 1) Do IP LAN hien tai cua host ---
if ($HostIp) {
    $ip = $HostIp
    Info "Dung IP do nguoi dung chi dinh: $ip"
} else {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
             Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1
    if (-not $route) { throw 'Khong xac dinh duoc tuyen mac dinh. Truyen -HostIp <IP> thu cong.' }
    $ipObj = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
             Where-Object { $_.IPAddress -notmatch '^169\.254' -and $_.IPAddress -ne '127.0.0.1' } |
             Select-Object -First 1
    if (-not $ipObj) { throw 'Khong lay duoc IPv4 cua adapter mac dinh. Truyen -HostIp <IP> thu cong.' }
    $ip = $ipObj.IPAddress
    $ifName = (Get-NetAdapter -InterfaceIndex $route.InterfaceIndex).Name
    Info "Adapter mac dinh: $ifName  ->  IP host moi: $ip"
}
if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "IP khong hop le: $ip" }

# IP cu (de doi chieu)
$oldIp = $null
$firstCfg = Get-Content -Raw -Encoding UTF8 $cfgPaths[0]
$m = [regex]::Match($firstCfg, "MQTT_HOST\s*=\s*['""]([^'""]*)['""]")
if ($m.Success) { $oldIp = $m.Groups[1].Value }
if ($oldIp) { Info "MQTT_HOST cu: $oldIp  ->  moi: $ip" }

# --- 2) Cap nhat config.py ---
$utf8 = New-Object System.Text.UTF8Encoding($false)
foreach ($p in $cfgPaths) {
    $t = [IO.File]::ReadAllText($p)
    $t = [regex]::Replace($t, "MQTT_HOST\s*=\s*['""][^'""]*['""]", "MQTT_HOST = '$ip'")
    $t = [regex]::Replace($t, "WEB_ALLOWED_CLIENTS\s*=\s*\([^)]*\)", "WEB_ALLOWED_CLIENTS = ('$ip',)")
    if ($PSBoundParameters.ContainsKey('Ssid') -and $Ssid) {
        $t = [regex]::Replace($t, "SSID\s*=\s*['""][^'""]*['""]", "SSID = '$Ssid'")
    }
    if ($PSBoundParameters.ContainsKey('Password') -and $Password) {
        $t = [regex]::Replace($t, "^PASSWORD\s*=\s*['""][^'""]*['""]", "PASSWORD = '$Password'", 'Multiline')
    }
    [IO.File]::WriteAllText($p, $t, $utf8)
    Ok "Da cap nhat: $p"
}
if (-not ($PSBoundParameters.ContainsKey('Ssid') -and $Ssid)) {
    Warn "Chua doi SSID/PASSWORD. Neu ban doi SANG MANG WIFI KHAC, chay lai voi -Ssid '<ten>' -Password '<mk>' de board vao duoc mang moi."
}

# --- 3) Firewall: mo 8883 cho subnet WiFi moi ---
if (-not $SkipFirewall) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $subnet = ($ip -replace '\.\d+$', '.0') + '/24'
    if ($isAdmin) {
        $allow = @($subnet, '10.84.32.0/24', '10.217.38.0/24', '192.168.42.0/24', '127.0.0.1')
        Remove-NetFirewallRule -Name 'HybridIoT-MQTT-8883-Block-Others' -ErrorAction SilentlyContinue
        Remove-NetFirewallRule -Name 'HybridIoT-MQTT-8883-Allow-Lab' -ErrorAction SilentlyContinue
        New-NetFirewallRule -Name 'HybridIoT-MQTT-8883-Allow-Lab' `
            -DisplayName 'Hybrid IoT MQTT 8883 allow (WiFi subnet + lab)' `
            -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8883 `
            -RemoteAddress $allow -Profile Any | Out-Null
        Ok "Firewall: cho phep 8883 tu $subnet + subnet lab + loopback (cac nguon khac mac dinh bi chan)."
    } else {
        Warn "Khong phai Administrator -> bo qua firewall. Neu board van khong ket noi, mo PowerShell (Administrator) va chay:"
        Write-Host "    New-NetFirewallRule -Name 'HybridIoT-MQTT-8883-Allow-Lab' -DisplayName 'Hybrid IoT MQTT 8883' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8883 -RemoteAddress '$subnet','127.0.0.1' -Profile Any" -ForegroundColor DarkGray
    }
}

# --- 4) Kiem tra broker dang nghe 8883 ---
$listen = (netstat -ano | Select-String ':8883' | Select-String 'LISTENING')
if ($listen) {
    Ok "Broker dang nghe 8883:"
    $listen | ForEach-Object { Write-Host "    $($_.Line.Trim())" -ForegroundColor DarkGray }
} else {
    Warn "KHONG thay 8883 LISTENING. Bat Docker Desktop va dam bao broker da chay (xem SHUFFLE_SCENARIO_RUNBOOK.md)."
}
try {
    $tnc = Test-NetConnection -ComputerName $ip -Port 8883 -WarningAction SilentlyContinue
    if ($tnc.TcpTestSucceeded) { Ok "Ket noi TCP toi ${ip}:8883 OK." }
    else { Warn "Chua ket noi duoc TCP toi ${ip}:8883 (kiem tra Docker + firewall)." }
} catch { Warn "Khong test duoc ket noi 8883: $($_.Exception.Message)" }

# --- 5) (Tuy chon) Tu nap config.py vao board qua mpremote ---
$thonnyCfg = Join-Path $root '.local-deploy\thonny-upload\config.py'
if ($Com) {
    $mpr = Join-Path $root '.venv\Scripts\mpremote.exe'
    if (-not (Test-Path $mpr)) { $mpr = 'mpremote' }
    Warn "DONG THONNY truoc khi nap (cong COM dung doc quyen). Dang nap config.py vao board tren $Com ..."
    try {
        & $mpr connect $Com fs cp "$thonnyCfg" ":config.py"
        & $mpr connect $Com reset
        Ok "Da nap config.py va reset board tren $Com. Theo doi log board trong Thonny."
    } catch {
        Warn "Nap qua mpremote that bai: $($_.Exception.Message). Hay nap thu cong bang Thonny."
    }
} else {
    Write-Host ''
    Info "BUOC CUOI tren board (Thonny):"
    Write-Host "    1) Mo Thonny, chon cong USB Serial/CH343 (vd COM3)." -ForegroundColor White
    Write-Host "    2) Upload de len board: .local-deploy\thonny-upload\config.py" -ForegroundColor White
    Write-Host "    3) Ctrl-D (soft reboot). Phai thay 'WIFI OK' va MQTT ket noi lai." -ForegroundColor White
    Write-Host "    (Hoac chay lai script voi -Com COM3 de tu nap, nho DONG Thonny truoc.)" -ForegroundColor DarkGray
}

Write-Host ''
Ok "Hoan tat. IP broker moi: $ip"
