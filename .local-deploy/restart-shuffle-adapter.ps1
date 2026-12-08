$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
# A Windows venv launch normally appears as two python.exe processes: the
# venv launcher and the real interpreter.  Stop both copies of this adapter,
# not just the listening child, so repeated restarts never leave a stale
# parent behind.
$adapterProcesses = Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
    Where-Object { $_.CommandLine -like '*scripts/shuffle_iot_adapter.py*' -or $_.CommandLine -like '*scripts\shuffle_iot_adapter.py*' }
foreach ($proc in $adapterProcesses) {
    Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 500
$env:SHUFFLE_ADAPTER_TOKEN = (Get-Content (Join-Path $project '.local-deploy\shuffle-adapter-token') -Raw).Trim()
# One-minute evidence window: Wazuh/dashboard remain in the incident state
# before Shuffle sends the corrective door-lock command.
$env:SHUFFLE_DOOR_CAPTURE_WINDOW_SECONDS = '60'
Start-Process -FilePath (Join-Path $project '.venv\Scripts\python.exe') `
    -ArgumentList 'scripts/shuffle_iot_adapter.py --host 0.0.0.0 --port 8787' `
    -WorkingDirectory $project -WindowStyle Hidden
Start-Sleep -Seconds 2
Invoke-RestMethod 'http://127.0.0.1:8787/health'
