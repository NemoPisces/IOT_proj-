# Phase 5 — Quan sát mạng và Suricata

## Đường đi được kiểm tra

Phương án đầu tiên trên Docker Desktop: tcpdump chia sẻ network namespace của broker (`--network container:<id>`), quan sát `eth0` là endpoint thực sự của MQTT. Không giả định container cùng bridge thấy mọi unicast. Không dùng host networking để tuyên bố thấy toàn bộ Docker Desktop.

```mermaid
flowchart LR
  V[Năm simulator] --> N[Docker bridge iot_net]
  N --> B[eth0 Mosquitto]
  E[ESP32] --> H[Wi-Fi laptop TLS 8883]
  H --> D[Docker port forwarding]
  D --> B
  B -. shared network namespace .-> C[tcpdump và sensor sau capture gate]
```

Phạm vi chỉ gồm lưu lượng đi qua broker. Không thấy Web API trực tiếp trên ESP32 hoặc toàn bộ LAN. Port forwarding có thể thay IP nguồn; cần đối chiếu log broker và capture Wi-Fi trước khi quy kết phiên TLS cho ESP32. Khi broker được recreate, sensor phải được tạo lại để gắn namespace mới.

Nếu capture namespace không đạt, phương án dự phòng là đặt broker và sensor trên cùng Ubuntu VM, xác minh NIC vào broker và Linux bridge riêng. VM đứng bên cạnh không tự thấy lưu lượng ESP32.

## Bắt gói có giới hạn

```powershell
Set-Location F:\iot\hybrid-iot-security
docker version
docker ps --filter label=com.docker.compose.project=hybrid-iot-security
.\scripts\capture_broker.ps1 -Traffic simulators -Seconds 30 -BuildCaptureImage
# Khi ESP32 đã kết nối và có bằng chứng đối chiếu danh tính:
.\scripts\capture_broker.ps1 -Traffic tls -Seconds 30
```

Lần build đầu cần Internet. Khi image đã có, capture chỉ cần mạng lab. Script không recreate broker, không sửa firewall hoặc firmware, không gửi lệnh quạt. Giới hạn 500 packet và 10–120 giây. Capability NET_RAW cho capture, SETUID/SETGID cho bước đổi danh tính của tcpdump; không privileged, không NET_ADMIN, không Docker socket, không mount secrets.

Bằng chứng nằm trong `evidence/local/phase5/<UTC>-<traffic>/`: PCAP, metadata/hash/image ID, danh sách interface, packet metadata và TCP conversations. Thư mục và PCAP đã được ignore. PCAP plaintext có thể chứa credential lab; không commit/chia sẻ công khai. Build từ tag có thể thay đổi giữa hai lần; lưu image ID của lần thực tế.

## Capture gate

1. PCAP đọc được bằng TShark, packet > 0, hash và interface rõ ràng.
2. Ánh xạ IP broker/simulator bằng Docker network. Có traffic hai chiều và payload TCP, không chỉ ACK hoặc healthcheck.
3. Đối chiếu timestamp telemetry với capture. Phiên đang mở có thể không chứa handshake; cần một phiên mới được kiểm soát để xác minh handshake, không tự reset ESP32.
4. Với TLS: port 8883 không tự chứng minh ESP32. Đối chiếu IP trước NAT/log broker/capture Wi-Fi và thời gian hoạt động board.
5. `metadata.json` mặc định `PENDING_MANUAL_REVIEW`; script exit 0 không đồng nghĩa nghiệm thu.

## Sau capture gate

Chỉ sau khi xác minh traffic mới cấu hình Suricata IDS thụ động trên interface đó, chạy `suricata -T`, bật EVE flow/stats/alert/TLS và MQTT nếu bản cài hỗ trợ. Rule thử nghiệm chỉ dùng marker trên topic lab được cấp quyền, không điều khiển phần cứng. Replay PCAP chỉ kiểm thử offline; cần alert live riêng. Rule marker chứng minh đường phát hiện, không chứng minh phát hiện tấn công.

Giữ nguyên TLS ESP32. Suricata không giải mã MQTT bên trong TLS; xác thực, ACL, replay cần log broker/ứng dụng. Không bắt đầu Wazuh trong Phase 5.

## Chạy lại sensor đã kiểm chứng

Kết quả thực tế nằm trong [phase-5-verification.md](phase-5-verification.md). Đảm bảo broker đang chạy, namespace và subnet vẫn đúng. Những lệnh này chỉ quản lý project sensor, không recreate broker. Lệnh marker dùng account lab riêng và topic đã được ACL cho phép; PUBACK 16 có nghĩa đã chấp nhận nhưng không có subscriber, không phải từ chối.

```powershell
Set-Location F:\iot\hybrid-iot-security
$env:BROKER_CONTAINER_ID = docker ps --filter label=com.docker.compose.project=hybrid-iot-security --filter label=com.docker.compose.service=mosquitto --format '{{.ID}}'
docker compose -f infrastructure/compose.sensor.yml config --quiet
docker compose -f infrastructure/compose.sensor.yml run --rm --no-deps suricata -T -c /config/suricata.yaml
docker compose -f infrastructure/compose.sensor.yml up -d --force-recreate
docker compose -f infrastructure/compose.sensor.yml logs --tail 15
# Chờ log Engine started trước khi gửi marker.
.\.venv\Scripts\python.exe scripts/mqtt_client.py pub --user lab-denied-test --topic lab/test/lab-denied-test/events --message PHASE5_VISIBILITY_MARKER
.\.venv\Scripts\python.exe scripts/mqtt_client.py pub --user lab-denied-test --topic lab/test/lab-denied-test/events --message PHASE5_NORMAL_CONTROL
docker compose -f infrastructure/compose.sensor.yml stop
Get-Content evidence/local/phase5/live/eve.json | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object event_type -eq alert | Select-Object timestamp,alert
```

Mỗi lần phát marker tạo thêm alert trong file có thể đã chứa lịch sử: đối chiếu timestamp cửa sổ mới, không đếm toàn bộ file thành kết quả một lần chạy. Lưu hoặc đổi tên EVE cũ khi sensor đã dừng nếu cần bộ bằng chứng tách biệt. Không chạy sensor lâu ngoài phiên thử vì EVE chưa có rotation tự động.

Replay PCAP TLS đã lưu, tách output khỏi live:

```powershell
$root = 'F:\iot\hybrid-iot-security'
$image = 'jasonish/suricata:8.0@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3'
$pcapDir = Join-Path $root 'evidence/local/phase5/20261031T035036978Z-tls'
$replayDir = Join-Path $root ('evidence/local/phase5/replay-' + (Get-Date -Format yyyyMMddHHmmss))
New-Item -ItemType Directory -Path $replayDir | Out-Null
docker run --rm --network none --cap-drop ALL --mount "type=bind,source=$replayDir,target=/var/log/suricata" --mount "type=bind,source=$pcapDir,target=/capture,readonly" --mount "type=bind,source=$root/infrastructure/suricata,target=/config,readonly" --mount "type=bind,source=$root/detections/suricata,target=/rules,readonly" --entrypoint suricata $image -c /config/suricata.yaml -l /var/log/suricata -r /capture/traffic.pcap -k none --runmode single
```

Đổi `$pcapDir` thành thư mục capture marker để kiểm tra rule offline. Rollback Phase 5 chỉ cần `docker compose -f infrastructure/compose.sensor.yml stop`; không chạy `down -v` trên application stack.

## Nguồn chính thức

- Docker network namespace: https://docs.docker.com/engine/network/
- Suricata capture interface: https://docs.suricata.io/en/latest/quickstart.html
- EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-output.html

`latest` có thể là bản phát triển; khi cài phải đối chiếu tài liệu đúng phiên bản và kiểm tra cấu hình thực tế.
