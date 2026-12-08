$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $project

Write-Host '=== Khoi dong Shuffle IoT ===' -ForegroundColor Cyan

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Khong tim thay Docker. Hay mo Docker Desktop truoc.'
}

$env:DOCKER_CONTEXT = 'desktop-linux'
$dockerDesktop = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'

function Test-DockerReady {
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo.FileName = $env:ComSpec
    $p.StartInfo.Arguments = '/c docker info >nul 2>&1'
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.CreateNoWindow = $true
    [void]$p.Start()
    if (-not $p.WaitForExit(3000)) {
        try { $p.Kill() } catch { }
        return $false
    }
    return ($p.ExitCode -eq 0)
}

$dockerReady = $false
if (Test-DockerReady) { $dockerReady = $true }
if (-not $dockerReady -and (Test-Path $dockerDesktop)) {
    Write-Host '[0/3] Docker Desktop dang tat, dang mo...' -ForegroundColor Yellow
    Start-Process -FilePath $dockerDesktop
    1..60 | ForEach-Object {
        if (-not $dockerReady) {
            Start-Sleep -Seconds 2
            if (Test-DockerReady) { $dockerReady = $true }
        }
    }
}
if (-not $dockerReady) {
    throw 'Docker Desktop chua san sang. Hay mo Docker Desktop, doi den khi Ready roi bam lai.'
}

$compose = Join-Path $project 'infrastructure\shuffle\docker-compose.yml'
$envFile = Join-Path $project 'infrastructure\shuffle\.env'

Write-Host '[1/3] Bat cac container Shuffle...' -ForegroundColor Yellow
docker compose --env-file $envFile -f $compose up -d
if ($LASTEXITCODE -ne 0) { throw 'Khong khoi dong duoc Shuffle.' }

Write-Host '[2/3] Bat adapter IoT...' -ForegroundColor Yellow
& (Join-Path $PSScriptRoot 'restart-shuffle-adapter.ps1')
if ($LASTEXITCODE -ne 0) { throw 'Khong khoi dong duoc adapter IoT.' }

Write-Host '[3/3] Cho giao dien Shuffle san sang...' -ForegroundColor Yellow
$ready = $false
1..30 | ForEach-Object {
    if (-not $ready) {
        try {
            $r = Invoke-WebRequest 'http://127.0.0.1:3001' -UseBasicParsing -TimeoutSec 2
            $ready = ($r.StatusCode -ge 200 -and $r.StatusCode -lt 500)
        } catch { }
        if (-not $ready) { Start-Sleep -Seconds 2 }
    }
}

if ($ready) {
    Start-Process 'http://127.0.0.1:3001'
    Write-Host 'Shuffle da san sang: http://127.0.0.1:3001' -ForegroundColor Green
} else {
    Write-Warning 'Container da bat nhung giao dien chua tra loi. Thu mo http://127.0.0.1:3001 sau vai giay.'
}

Write-Host 'Adapter: http://127.0.0.1:8787/health' -ForegroundColor Gray
Write-Host 'Nhan Enter de dong cua so nay.' -ForegroundColor DarkGray
[void](Read-Host)
