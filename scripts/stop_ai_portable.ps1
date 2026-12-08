$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$processFile=Join-Path $root 'evidence/local/ai/portable-process.json'
if (-not (Test-Path -LiteralPath $processFile)) { throw 'No managed portable runtime record found.' }
$record=Get-Content -Raw -LiteralPath $processFile | ConvertFrom-Json
$expected=[IO.Path]::GetFullPath((Join-Path $root 'evidence/local/ai/runtime/portable-0.40.13/ollama.exe'))
$process=Get-Process -Id $record.pid -ErrorAction SilentlyContinue
if (-not $process) { Write-Output 'Managed portable runtime already stopped.'; exit 0 }
if ($record.executable -ne $expected -or $process.Path -ne $expected) {
    throw 'PID or executable no longer matches the managed runtime; refusing to stop it.'
}
Stop-Process -Id $process.Id
Write-Output 'Stopped the managed portable Ollama server. Existing Docker services were not changed.'
