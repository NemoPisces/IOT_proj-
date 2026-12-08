# Install only the local model service; no SOAR or MQTT mutations.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Set-Location $root
$out=Join-Path $root 'evidence/local/ai'
New-Item -ItemType Directory -Path $out -Force | Out-Null
function Save-AiState([string]$stage,[string]$detail) {
    @{stage=$stage;detail=$detail;updated_utc=(Get-Date).ToUniversalTime().ToString('o')} |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $out 'deployment-state.json')
}
try {
    Save-AiState 'waiting_for_image' 'Ollama official image pull is in progress.'
    $deadline=(Get-Date).AddMinutes(60)
    while (-not (docker images --quiet ollama/ollama:0.40.13)) {
        if ($LASTEXITCODE -ne 0) { throw 'Docker Engine unavailable.' }
        if ((Get-Date) -gt $deadline) { throw 'Ollama image is still incomplete; resume the pull.' }
        Start-Sleep -Seconds 10
    }
    Save-AiState 'starting_local_server' 'Starting localhost-only Ollama with no credentials or Docker socket mounts.'
    $ErrorActionPreference='Continue'
    docker compose -f infrastructure/compose.ai.yml up -d 2>&1 | Set-Content -Encoding UTF8 (Join-Path $out 'startup.txt')
    $startupExit=$LASTEXITCODE
    $ErrorActionPreference='Stop'
    if ($startupExit -ne 0) { throw 'Local model service startup failed; inspect startup.txt.' }
    $ready=$false
    for ($attempt=0;$attempt -lt 20;$attempt++) {
        try {
            $version=Invoke-RestMethod -Uri http://127.0.0.1:11434/api/version -TimeoutSec 3
            $ready=$true
            break
        } catch { Start-Sleep -Seconds 3 }
    }
    if (-not $ready) { throw 'Local Ollama server did not become ready.' }
    Save-AiState 'pulling_local_model' 'Downloading qwen3:1.7b weights into persistent model volume; inference not yet validated.'
    $ErrorActionPreference='Continue'
    docker compose -f infrastructure/compose.ai.yml exec -T ollama ollama pull qwen3:1.7b 2>&1 |
        Set-Content -Encoding UTF8 (Join-Path $out 'model-pull.txt')
    $modelExit=$LASTEXITCODE
    $ErrorActionPreference='Stop'
    if ($modelExit -ne 0) { throw 'Local model download failed; inspect model-pull.txt.' }
    Save-AiState 'model_ready_needs_agent_test' 'Local model downloaded; real agent tool-calling validation still required.'
} catch {
    Save-AiState 'needs_attention' $_.Exception.Message
    throw
}
