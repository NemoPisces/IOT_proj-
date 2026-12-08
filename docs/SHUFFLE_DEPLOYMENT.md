# Shuffle trong lab IoT

## Luồng xử lý

`Wazuh alert → Shuffle webhook → HTTP action → shuffle_iot_adapter.py → broker/thiết bị → IOT_EVENT/Wazuh → audit.ndjson`

Shuffle chỉ điều phối. Adapter là điểm thực thi duy nhất và chỉ nhận action đã allowlist; nó không nhận shell command từ alert.

## Đã triển khai

- Giao diện Shuffle: `http://127.0.0.1:3001`
- API Shuffle: `http://127.0.0.1:5001`
- Adapter: `http://127.0.0.1:8787/health`
- Docker Swarm đã bật để Orborus chạy worker HTTP.
- Wazuh manager đã nối hai webhook:
  - rule `110210` → khóa `door-01`;
  - rule `110104` → cô lập identity `temperature-01` trên broker.
- Connection-burst Wazuh rule `110172` → workflow `IOT Shuffle - MQTT Connection Burst Cooldown`; action này hiện ghi nhận cooldown marker, chưa phải limiter native của Mosquitto.
- Command-flood Wazuh rule `110107` → workflow `IOT Shuffle - Command Flood Response` (workflow id `42c1f097-cf40-4180-ac2e-3291f0337b30`); Wazuh đọc audit `/gateway/events.ndjson` và cảnh báo khi Gateway từ chối request với `reason=rate_limited` cho `plug-01`. Gateway giới hạn `lab-rate-test` ở 20 lệnh/10 giây; rule bỏ qua cảnh báo lặp trong 60 giây.
- Physical01 rule `110130` → workflow `IOT Shuffle - Physical01 Safe Response` (workflow id `c558758e-c743-43dd-9836-b0537f39418b`); workflow gửi lệnh `physical_set_fan` tới ESP32 thật `esp32-s3-01` qua topic `lab/physical01/.../forward`.
- Physical01 KB1 rule `110140` → workflow `IOT Shuffle - Physical01 Gateway Pivot Response` (workflow id `452ee019-c987-4ccf-bab9-389a20752c88`); workflow ép chế độ đèn về `manual` và xác minh event thật.
- Physical01 KB2 rule `110150` → workflow `IOT Shuffle - Physical01 Replay Response` (workflow id `64641624-8bc2-4e3f-8c9f-2ff8108a4e1f`); workflow tắt Fan 1 và xác minh event thật.
- Tài khoản đăng nhập Shuffle là `admin`; mật khẩu nằm trong `infrastructure/shuffle/.env` và không đưa vào tài liệu.

## Chạy lab

```powershell
docker compose -f infrastructure/shuffle/docker-compose.yml up -d
docker compose -f infrastructure/wazuh/local/compose.yml up -d wazuh.manager
Invoke-RestMethod http://127.0.0.1:8787/health
```

Mở Shuffle, kiểm tra các workflow `IOT Shuffle - Door Lock Response`, `IOT Shuffle - Temperature Quarantine`, `IOT Shuffle - Command Flood Response`, `IOT Shuffle - MQTT Connection Burst Cooldown`, `IOT Shuffle - Physical01 Gateway Pivot Response` và `IOT Shuffle - Physical01 Replay Response` đang có webhook ở trạng thái running. `Physical01 Safe Response` là workflow smoke-test cũ cho rule `110130`, không dùng để tính bộ kịch bản chính.

## Kết quả kiểm thử đã xác nhận

- Door: webhook chạy qua worker HTTP, adapter publish `set_lock=true`; Collector đọc lại `locked=true` và ghi `verified=true`.
- Temperature: webhook chạy qua worker HTTP, adapter thêm `topic deny #` vào đúng block `temperature-01`; đọc lại ACL khớp; sau kiểm thử ACL đã được khôi phục về SHA-256 baseline `835214f8e55b636bd27ca63a944484219fcc4df1ab51578035641b1c182291b9`.
- Wazuh integration: script dependency-free đã gửi alert `110210` vào webhook và tạo thêm audit `shuffle_response_executed`.
- Physical01: adapter đọc state retained để lấy phiên ARM hiện tại, publish lệnh gateway có TTL 20 giây, rồi chỉ trả `verified=true` khi nhận `fan_control`/`fan_command_executed` tương ứng từ `IOT_EVENT` của ESP32. Nếu board chưa ARM, workflow fail-closed với `physical_session_not_armed`.

Audit xem tại `evidence/local/soar/audit.ndjson` hoặc trên Wazuh với log source `/soar/audit.ndjson`.

## Chạy từ Kali

Kali vẫn là nguồn tấn công; Windows không giả làm attacker:

```bash
python attack.py door --execute
python attack.py sensor-spoof --execute
python attack.py cmdflood --execute
```

Sau mỗi lượt, chờ Wazuh tạo đúng rule rồi kiểm tra workflow/audit. Nếu Kali timeout tới `192.168.42.1:8883`, xử lý routing/firewall trước; không tăng số lần thử.

## Giới hạn đã nói rõ

`mqtt_rate_limit` của Shuffle ghi nhận phản ứng cooldown trong audit. Việc chặn command flooding của kịch bản này được thực thi tại Command Gateway (20 lệnh/10 giây); nó không phải bằng chứng rằng Mosquitto đã chặn một cuộc DoS mạng.
