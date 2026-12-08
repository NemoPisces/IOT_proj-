# Verified official portable runtime; no installer, PATH changes or MQTT actions.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Set-Location $root
$out=Join-Path $root 'evidence/local/ai'
$runtime=Join-Path $out 'runtime'
$archive=Join-Path $runtime 'ollama-windows-amd64.zip'
$manifest=Join-Path $runtime 'sha256sum.txt'
$version='0.40.13'
$model='qwen3:1.7b'
function Save-PortableState([string]$stage,[string]$detail) {
    @{stage=$stage;detail=$detail;runtime='windows_portable_cpu';model=$model;updated_utc=(Get-Date).ToUniversalTime().ToString('o')} |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $out 'deployment-state.json')
}
try {
    $deadline=(Get-Date).AddMinutes(30)
    while (-not (Test-Path -LiteralPath ($archive+'.complete'))) {
        if ((Get-Date) -gt $deadline) { throw 'Portable download/checksum manifest incomplete.' }
        Start-Sleep -Seconds 5
    }
    $entry=@(Get-Content -LiteralPath $manifest | Where-Object { $_ -match 'ollama-windows-amd64\.zip$' })
    if ($entry.Count -ne 1) { throw 'Expected exactly one official checksum entry.' }
    $expected=($entry[0] -split '\s+')[0]
    if ($expected -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
        throw 'Official portable archive checksum mismatch; refusing to execute.'
    }
    Save-PortableState 'extracting_verified_runtime' 'Official ZIP checksum verified; extracting CPU-capable runtime.'
    $install=Join-Path $runtime "portable-$version"
    if (-not (Test-Path (Join-Path $install 'ollama.exe'))) {
        Expand-Archive -LiteralPath $archive -DestinationPath $install -Force
    }
    $exe=Join-Path $install 'ollama.exe'
    if (-not (Test-Path -LiteralPath $exe)) { throw 'Portable executable not found.' }
    $listener=Get-NetTCPConnection -State Listen -LocalPort 11434 -ErrorAction SilentlyContinue
    if (-not $listener) {
        # Some Windows CIM snapshots omit an active loopback listener.
        foreach ($line in (netstat -ano -p tcp)) {
            if ($line -match '^\s*TCP\s+127\.0\.0\.1:11434\s+\S+\s+LISTENING\s+(\d+)\s*$') {
                $listener=[pscustomobject]@{OwningProcess=[int]$Matches[1]}
                break
            }
        }
    }
    $reuse=$false
    $processFile=Join-Path $out 'portable-process.json'
    if ($listener) {
        if (Test-Path -LiteralPath $processFile) {
            $previous=Get-Content -Raw -LiteralPath $processFile | ConvertFrom-Json
            $existing=Get-Process -Id $previous.pid -ErrorAction SilentlyContinue
            $reuse=$existing -and $existing.Path -eq $exe -and @($listener.OwningProcess | Select-Object -Unique).Count -eq 1 -and $listener[0].OwningProcess -eq $previous.pid
        }
        if (-not $reuse) { throw 'Port 11434 belongs to an unverified runtime; refusing to replace it.' }
    }
    $env:OLLAMA_HOST='127.0.0.1:11434'
    $env:OLLAMA_NO_CLOUD='1'
    $env:OLLAMA_MODELS=Join-Path $runtime 'models'
    $env:OLLAMA_CONTEXT_LENGTH='4096'
    $env:OLLAMA_NUM_PARALLEL='1'
    $env:OLLAMA_MAX_LOADED_MODELS='1'
    $env:OLLAMA_VULKAN='0'
    $env:CUDA_VISIBLE_DEVICES='-1'
    if (-not $reuse) {
        $server=Start-Process -FilePath $exe -ArgumentList @('serve') -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $out 'portable-server.stdout.log') `
            -RedirectStandardError (Join-Path $out 'portable-server.stderr.log')
        @{pid=$server.Id;executable=$exe;model=$model;archive_sha256=$expected} |
            ConvertTo-Json | Set-Content -Encoding UTF8 $processFile
    }
    $ready=$false
    for ($attempt=0;$attempt -lt 20;$attempt++) {
        try {
            $serverVersion=Invoke-RestMethod -Uri http://127.0.0.1:11434/api/version -TimeoutSec 3
            if ($serverVersion.version -ne $version) { throw 'Unexpected local runtime version.' }
            $ready=$true
            break
        } catch { Start-Sleep -Seconds 2 }
    }
    if (-not $ready) { throw 'Verified portable server did not become ready.' }
    Save-PortableState 'pulling_local_model' 'Downloading local Qwen3 1.7B weights; no inference success claimed.'
    $pull=Start-Process -FilePath $exe -ArgumentList @('pull',$model) -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $out 'portable-model.stdout.log') `
        -RedirectStandardError (Join-Path $out 'portable-model.stderr.log')
    # Cache the native handle before exit; Windows PowerShell may otherwise
    # expose a null ExitCode for a short-lived Start-Process child.
    $null=$pull.Handle
    $pullDeadline=(Get-Date).AddHours(2)
    while (-not $pull.WaitForExit(1000)) {
        if ((Get-Date) -gt $pullDeadline) {
            Stop-Process -Id $pull.Id
            throw 'Model download timeout; cached partial weights retained for resume.'
        }
    }
    if ($null -ne $pull.ExitCode -and $pull.ExitCode -ne 0) { throw 'Local model pull failed; inspect portable-model.stderr.log.' }
    $installed=Invoke-RestMethod -Uri http://127.0.0.1:11434/api/tags -TimeoutSec 5
    if (@($installed.models | Where-Object name -eq $model).Count -ne 1) {
        throw 'Expected local model is not present after pull.'
    }
    Save-PortableState 'validating_real_agent' 'Weights available; running bounded read-only model tool-calling verification.'
    & (Join-Path $root '.venv/Scripts/python.exe') scripts/verify_ai_agent.py --require-model --model $model 2>&1 |
        Set-Content -Encoding UTF8 (Join-Path $out 'real-agent-validation.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Real agent validation failed or fell back; inspect model-summary.json.' }
    Save-PortableState 'real_agent_validated' 'Real local model selected tools and produced a validated advisory assessment; SOAR state and broker ACL unchanged.'
} catch {
    Save-PortableState 'needs_attention' $_.Exception.Message
    throw
}
