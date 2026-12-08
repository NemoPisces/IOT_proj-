param(
    [ValidateRange(10,120)][int]$Seconds = 30,
    [ValidateSet('simulators','tls')][string]$Traffic = 'simulators',
    [switch]$BuildCaptureImage
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$image = 'hybrid-iot-capture:phase5'
$tshark = 'C:\Program Files\Wireshark\tshark.exe'
if (-not (Test-Path -LiteralPath $tshark)) { throw 'Wireshark/TShark is required.' }
$ids = @(docker ps --filter 'label=com.docker.compose.project=hybrid-iot-security' --filter 'label=com.docker.compose.service=mosquitto' --format '{{.ID}}')
if ($LASTEXITCODE -ne 0 -or $ids.Count -ne 1) { throw 'Exactly one running project broker is required.' }
$broker = $ids[0].Trim()
if ($BuildCaptureImage) {
    docker build -t $image -f (Join-Path $root 'infrastructure/suricata/Dockerfile.capture') (Join-Path $root 'infrastructure/suricata')
    if ($LASTEXITCODE -ne 0) { throw 'Capture image build failed.' }
}
$imageId = docker image inspect $image --format '{{.Id}}'
if ($LASTEXITCODE -ne 0) { throw 'Use -BuildCaptureImage once with Internet access.' }
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
$out = Join-Path $root "evidence/local/phase5/$stamp-$Traffic"
New-Item -ItemType Directory -Path $out -Force | Out-Null
$filter = if ($Traffic -eq 'simulators') { 'tcp port 1883' } else { 'tcp port 8883' }
$networks = docker inspect $broker --format '{{json .NetworkSettings.Networks}}'
if ($LASTEXITCODE -ne 0) { throw 'Broker network inspection failed.' }
$interfaces = docker run --rm --network "container:$broker" --cap-drop ALL --cap-add NET_RAW --security-opt no-new-privileges:true --read-only $image -D
if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate capture interfaces.' }
$interfaces | Set-Content -Encoding UTF8 (Join-Path $out 'interfaces.txt')
$started = (Get-Date).ToUniversalTime().ToString('o')
# No promiscuous mode, host namespace, Docker socket or secrets mounts.
# timeout returns 124 after ending a healthy bounded capture.
docker run --rm --network "container:$broker" --cap-drop ALL --cap-add NET_RAW --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges:true --read-only --memory 96m --cpus 0.5 --mount "type=bind,source=$out,target=/capture" --entrypoint timeout $image --signal=INT --kill-after=5s "${Seconds}s" tcpdump -i eth0 -p -nn -Z root -s 0 -U -c 500 -w /capture/traffic.pcap $filter
$captureExit = $LASTEXITCODE
if ($captureExit -notin @(0,124)) { throw "Capture failed: $captureExit. Evidence: $out" }
$pcap = Join-Path $out 'traffic.pcap'
$packets = @(& $tshark -r $pcap -T fields -E header=y -E 'separator=,' -e frame.number -e frame.time_epoch -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.flags.syn -e tcp.flags.ack -e tcp.len)
if ($LASTEXITCODE -ne 0) { throw 'TShark cannot read PCAP.' }
$packets | Set-Content -Encoding UTF8 (Join-Path $out 'packets.csv')
$conversations = & $tshark -r $pcap -q -z conv,tcp
if ($LASTEXITCODE -ne 0) { throw 'Conversation verification failed.' }
$conversations | Set-Content -Encoding UTF8 (Join-Path $out 'conversations.txt')
$metadata = [ordered]@{
    started_utc = $started
    ended_utc = (Get-Date).ToUniversalTime().ToString('o')
    broker_container = $broker
    capture_image_id = "$imageId"
    interface = 'eth0 in broker network namespace'
    filter = $filter
    timeout_seconds = $Seconds
    packet_limit = 500
    capture_exit = $captureExit
    packet_count = [Math]::Max(0,$packets.Count-1)
    sha256 = (Get-FileHash -LiteralPath $pcap -Algorithm SHA256).Hash
    broker_networks = ($networks | ConvertFrom-Json)
    verdict = 'PENDING_MANUAL_REVIEW'
}
$metadata | ConvertTo-Json -Depth 12 | Set-Content -Encoding UTF8 (Join-Path $out 'metadata.json')
if ($metadata.packet_count -eq 0) { throw "Empty capture; visibility gate failed. Evidence: $out" }
Write-Output "Evidence: $out"
Write-Output 'Review endpoint identity, both directions and time correlation before enabling IDS. Keep PCAP private.'
