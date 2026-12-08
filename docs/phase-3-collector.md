# Phase 3 — Event Collector

## Kiến trúc đã triển khai

Một Python service riêng đọc hai nguồn và ghi NDJSON vào persistent volume:

1. MQTT: chỉ `lab/devices/+/telemetry`, `/events`, `/state`, `/status`, dùng account `collector` chỉ đọc.
2. Mosquitto: mount volume broker_logs read-only, parse `Denied PUBLISH` và authentication rejection. Không giả định `$SYS` cung cấp các publish bị từ chối.

Không mount Docker socket, không publish command, không có API chạy shell. Service non-root UID1883 để đọc log broker mode600 cùng UID, root filesystem read-only, drop capabilities. Chỉ mount password collector, không mount toàn bộ credentials. Output ở `/data/events.ndjson`, volume `hybrid-iot-security_collector_data`.

## Vận hành trên Windows

```powershell
Set-Location F:\iot\hybrid-iot-security
$dc = @('-f', 'infrastructure/docker-compose.yml', '-f', 'infrastructure/compose.simulators.yml', '-f', 'infrastructure/compose.collector.yml')

# Already performed on the current machine; needed on a fresh checkout.
.\.venv\Scripts\python.exe scripts/prepare_collector.py
docker compose @dc up -d --build --wait
docker compose @dc ps

# Read the last normalized events without opening a second MQTT connection.
.\.venv\Scripts\python.exe scripts/show_events.py --last 5
.\.venv\Scripts\python.exe scripts/show_events.py --device temperature-01 --event-type telemetry --last 3
.\.venv\Scripts\python.exe scripts/show_events.py --event-type mqtt_publish_denied --last 3

# Operational diagnostics, distinct from the event NDJSON file.
docker compose @dc logs --tail 20 collector
```

**Không chạy subscriber cũ bằng account collector trong lúc service collector đang hoạt động.** Mosquitto dùng username làm client ID nên phiên thứ hai sẽ ngắt phiên trước. Từ Phase 3 dùng `show_events.py` để xem dữ liệu. Các test live Phase 1/2 có fixture tự dừng collector rồi khởi động lại để tránh xung đột identity. Node-RED observer riêng sẽ được cấu hình sau; không chia sẻ credential giữa dịch vụ đang chạy.

## Event schema

| Trường | Ý nghĩa |
|---|---|
| schema_version | Version chuẩn hóa, hiện1 |
| event_id | UUID cho bản ghi collector, độc lập ID của thiết bị |
| device_event_id | ID nguyên bản hợp lệ nếu có; không bắt buộc cho log broker/derived |
| collected_at | UTC khi MQTT callback nhận message; broker/derived lấy lúc xử lý |
| device_timestamp | Giá trị thời gian gốc thiết bị, nullable; chuỗi tối đa80 ký tự |
| device_timestamp_utc | Chuẩn hóa timestamp có timezone về UTC; null nếu thiếu/lỗi |
| device_timestamp_trusted | Luôn false: parse được không chứng minh clock đúng |
| device_id | Lấy từ topic allowlist, không từ payload; null nếu không xác định hoặc event broker |
| source | simulator/device theo registry hoặc mosquitto/collector theo nguồn local |
| device_source / device_event_type / device_result | Claim gốc hợp lệ, giữ riêng để kiểm tra |
| event_type / result | Loại và kết quả event; dữ liệu bị từ chối dùng validation_error/rejected |
| correlation_id / correlation_id_origin | Giữ correlation hợp lệ hoặc tạo UUID khi thiếu; không tự nối sự kiện broker với app |
| simulated | Từ registry theo topic: năm simulator=true, ESP32=false; broker/service=null |
| payload | Object đã giới hạn kích thước, độ sâu, chuỗi và redact key nhạy cảm |
| validation_status / validation_errors | valid/warning/rejected và lý do cho dữ liệu MQTT |
| mqtt_topic / mqtt_qos / mqtt_retained | Metadata transport MQTT |
| identity_basis | topic_acl_namespace hoặc local_broker_log; không khẳng định đã đọc username MQTT publisher |
| raw_sha256 / raw_bytes | Hash và độ dài input MQTT, không lưu raw message lỗi |
| duplicate_observed | Cùng device ID + event ID + hash đã thấy trong cache4096 mục; vẫn lưu bản ghi |
| device_metadata | boot_id, sequence, mode, device_type nếu là scalar hợp lệ |

Broker event thêm `broker_timestamp`, file identity và byte offset để đối chiếu log gốc. Actor publish bị deny lấy từ broker client ID vì đã cấu hình `use_username_as_clientid`; không suy actor từ IP NAT hoặc payload. Authentication rejection có thể không xác định username nên actor null.

Topic chỉ cho sáu device ID đã provision. Envelope ID lệch topic, sai simulated flag hoặc thiếu các trường bắt buộc sẽ bị rejected, không cập nhật monitor. Thiếu event/correlation ID được bổ sung hoặc để null kèm warning. Timestamp thiếu/null không bị giả thành thời gian nhận; timestamp sai định dạng được giữ riêng khi là chuỗi, kèm warning.

Giới hạn MQTT payload16 KiB, object payload tối đa128 keys mỗi cấp, list128 phần tử, depth8, string512 ký tự. JSON NaN/Infinity, non-object, invalid UTF-8 và input quá sâu đều bị xử lý thành validation error. Redact đệ quy các key như password/token/secret/credential/authorization/api_key/private_key/ssid. Đây không phải DLP tổng quát: secret đặt trong free text hoặc key không nhận diện có thể vẫn lọt, nên thiết bị không được gửi secret trong telemetry.

## Durability và fault tolerance

- Queue bounded256; broker MQTTv5 ReceiveMaximum32, QoS1; network thread không ghi disk.
- `manual_ack=True`: chỉ ACK sau khi ghi record và derived observations, flush + fsync thành công. [Paho manual ACK API](https://eclipse.dev/paho/files/paho.mqtt.python/html/client.html).
- Session expiry3600 giây, clean_start=false; broker giữ subscription và có thể redeliver message chưa ACK. Broker queue vẫn bị giới hạn100 message từ Phase 1. Không tuyên bố zero-loss/exactly-once; crash có thể tạo duplicate.
- Khi disk write lỗi hoặc queue đầy, ghi diagnostic an toàn rồi process exit để Docker restart; không ACK message chưa ghi xong. Không ACK packet ID từ connection generation cũ trên session mới.
- Reconnect backoff1–15 giây; subscribe lại sau kết nối. Retained snapshot được ghi với flag rõ ràng và không dùng như heartbeat mới hoặc evidence anomaly.
- Mỗi file NDJSON tối đa khoảng5 MiB, giữ5 backups (tổng khoảng30 MiB cộng sai số một record). Rotation rename; unit test dùng ngưỡng nhỏ để kiểm tra nội dung/retention. Cursor broker lưu riêng trong cùng volume, theo inode/offset để theo rename rotation; đọc backup cũ trước file hiện hành.
- Broker cursor chỉ tiến sau khi callback xử lý xong, event được fsync trước checkpoint. Crash giữa hai bước có thể replay broker event; dùng file ID/offset/hash để nhận diện. Nếu retention broker đã xóa file trước khi đọc hết, dữ liệu đó có thể mất; chưa có spooling vô hạn.
- Startup phát hiện tail NDJSON chưa đủ newline và truncate phần record dang dở; số byte sửa được ghi trong `collector_started`. Không che giấu disk-full bằng cách coi write là thành công.
- Healthcheck kiểm tra worker tick dưới10 giây và MQTT connected, không tạo phiên MQTT thứ hai. Broker offline khiến healthcheck fail; container không tự restart chỉ vì unhealthy, Paho vẫn retry. Docker restart policy xử lý process exit.

## Observations phục vụ phase sau

Collector tạo observation local, **chưa phải Wazuh alert**:

- `device_timeout`: không nhận live message của thiết bị đã từng thấy trong35 giây. Không alert ESP32 chưa từng online; không dựa retained snapshot. Tạm ngưng timeout khi mất broker và có grace35 giây sau reconnect. Phân loại availability, không kết luận malicious.
- `device_recovered`: nhận live message sau offline/timeout. LWT/OFFLINE từ device cũng được giữ trong normalized availability event.
- `telemetry_integrity_anomaly`: temperature ngoài -40..85°C hoặc humidity ngoài0..100%; plug OFF nhưng power>5 W trong3 mẫu telemetry liên tiếp. Bản ghi chứa tối đa20 recent event IDs và ID evidence, phân loại `anomaly_not_confirmed_attack`. State topic không được đếm lần thứ hai. Duplicate trong cache không được tính thêm mẫu.

History/last-seen/duplicate cache chỉ trong RAM, reset khi restart. Timeout là mất thông tin nhận tại collector, chưa chứng minh thiết bị vật lý tắt. Timestamp hợp lệ nhưng clock sai vẫn có thể xuất hiện; không tự quy lỗi clock thành attack. Rule mức severity/correlation Wazuh triển khai ở Phase 6.

## Demo và khôi phục

```powershell
# Create an application anomaly and inspect the observation.
.\.venv\Scripts\python.exe scripts/simulator_control.py temperature-01 set_mode unrealistic
Start-Sleep -Seconds 6
.\.venv\Scripts\python.exe scripts/show_events.py --event-type telemetry_integrity_anomaly --last 2
.\.venv\Scripts\python.exe scripts/simulator_control.py temperature-01 set_mode normal

# Expected exit code 1 / PUBACK 135, then inspect normalized broker evidence.
.\.venv\Scripts\python.exe scripts/mqtt_client.py pub --user lab-denied-test --topic lab/devices/esp32-s3-01/commands --message denied-test
Start-Sleep -Seconds 2
.\.venv\Scripts\python.exe scripts/show_events.py --event-type mqtt_publish_denied --last 1

# Recreate collector; keep logs and cursor volume.
docker compose @dc up -d --force-recreate --wait collector
```

Không dùng `down -v` nếu cần giữ incident evidence. Phase 3 chưa tự xuất file log ra Windows; xem bằng `show_events.py` hoặc chủ động export volume khi cần. File dữ liệu có thể chứa metadata lab nên không commit toàn bộ log runtime.

## Kiểm thử

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_collector_unit.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_collector_live.py -v --tb=short
```

Live suite có dừng/khởi động temperature và restart broker/collector thuộc project để kiểm tra recovery. Không chạy song song với scenario khác. Xem [báo cáo Phase 3](phase-3-verification.md) và cặp [input thực từ simulator](examples/phase-3-input.json) / [output collector](examples/phase-3-output.json).
