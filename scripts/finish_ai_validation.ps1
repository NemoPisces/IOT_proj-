# Wait for local weights, then perform only read-only Phase 8 verification.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Set-Location $root
$out=Join-Path $root 'evidence/local/ai'
$deadline=(Get-Date).AddMinutes(65)
try {
    while ($true) {
        $ready=$false
        try {
            $tags=Invoke-RestMethod -Uri http://127.0.0.1:11434/api/tags -TimeoutSec 3
            $ready=@($tags.models | Where-Object name -eq 'qwen3:1.7b').Count -gt 0
        } catch { }
        if ($ready) { break }
        if ((Get-Date) -gt $deadline) { throw 'Local weights are not ready; real model inference remains unverified.' }
        Start-Sleep -Seconds 10
    }
    & (Join-Path $root '.venv/Scripts/python.exe') scripts/verify_ai_agent.py --require-model 2>&1 |
        Set-Content -Encoding UTF8 (Join-Path $out 'real-agent-validation.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Real model agent validation failed or fell back; inspect validation/model-summary.json.' }
    @{stage='real_agent_validated';detail='Real local model selected read-only tools and produced a validated advisory assessment. SOAR state and broker ACL unchanged.';updated_utc=(Get-Date).ToUniversalTime().ToString('o')} |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $out 'deployment-state.json')
} catch {
    @{stage='needs_attention';detail=$_.Exception.Message;updated_utc=(Get-Date).ToUniversalTime().ToString('o')} |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $out 'validation-state.json')
    throw
}
