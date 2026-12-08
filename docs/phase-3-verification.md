# Phase 3 — Báo cáo nghiệm thu Event Collector

Hoàn tất ngày 2026-10-28 (Asia/Bangkok). Implementation và live suite được thực hiện ngày 2026-10-27; ngày28 tiếp tục từ checkpoint, xác minh lại môi trường, regression và hoàn thiện bằng chứng. Không triển khai Phase4.

## Kết quả thực tế

| Kiểm tra | Thời điểm | Kết quả |
|---|---|---|
| Collector unit: schema, malformed/missing fields, identity, redaction, rotation, cursor, monitor, durable ACK | 2026-10-27 | 34 passed in0.28s |
| Collector live: năm simulator, input lỗi, broker deny/auth, anomaly/history, persistence, reconnect, timeout/recovery | 2026-10-27 | 8 passed in76.04s |
| Chạy lại collector unit | 2026-10-28 | **34 passed in3.45s** |
| MQTT regression cùng fixture tạm dừng/restore collector | 2026-10-28 | **18 passed in44.26s** |
| Export cặp event thật từ simulator log và collector NDJSON | 2026-10-28 | ID, correlation, payload và raw SHA256 khớp |
| CLI show_events đọc telemetry mới | 2026-10-28 | Thành công, source simulator, validation valid |
| Docker stack sau kiểm thử | 2026-10-28 | Mosquitto/collector healthy; năm simulator Up |

Không chạy lại toàn bộ collector live suite ngày28 vì runtime collector không bị sửa trong lượt hoàn thiện này; bảng phân biệt rõ kết quả đã ghi nhận và kết quả chạy lại. Test MQTT regression có dừng tạm các simulator/collector để không tranh chấp identity, cleanup đã khởi động lại thành công.

## Commands đã chạy khi tiếp tục

```powershell
Set-Location F:\iot\hybrid-iot-security
docker desktop start
$dc = @('-f', 'infrastructure/docker-compose.yml', '-f', 'infrastructure/compose.simulators.yml', '-f', 'infrastructure/compose.collector.yml')
docker compose @dc up -d --wait --wait-timeout 90
.\.venv\Scripts\python.exe -m pytest tests/test_collector_unit.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_mqtt_integration.py -q --tb=short
.\.venv\Scripts\python.exe scripts/export_collector_example.py
.\.venv\Scripts\python.exe scripts/show_events.py --device temperature-01 --event-type telemetry --last 1
docker compose @dc ps
```

## Ví dụ input/output thực

Input: [phase-3-input.json](examples/phase-3-input.json), lấy từ telemetry log của temperature simulator. Output: [phase-3-output.json](examples/phase-3-output.json), đọc từ `/data/events.ndjson` của collector. Cả hai giữ `simulated=true`.

- Device event ID: `6c9a5b81d3a841198a0196ca2bd20eb7`.
- Thời gian collector nhận: `2026-10-28T08:26:41.173512Z`.
- Raw message SHA256: `d3a8e10345bee63e4a89362607bf3a8d22c3f15e6b5e21add33522f041cebcd4`.
- Script xuất tái lập `scripts/export_collector_example.py` kiểm tra source event ID bằng output device_event_id, payload/correlation không đổi và hash đúng cách simulator serialize MQTT message. Script thất bại nếu không tìm được cặp, không tạo evidence giả.
- Output thêm collection UTC, canonical identity từ topic, validation metadata và ID bản ghi riêng; giữ timestamp thiết bị riêng. Parse timestamp thành công không biến clock thiết bị thành nguồn tin cậy.

Chạy lại export sẽ thay cặp mẫu bằng evidence mới; cần cập nhật các ID trong báo cáo nếu muốn dùng mẫu mới cho hồ sơ nghiệm thu.

## Lỗi đã gặp và xử lý

1. Ngày27, unit rotation ban đầu31 pass/1 fail do các file broker có mtime trùng nhau. Đã chuyển sang thứ tự suffix backup cũ trước, current sau; suite sau sửa đạt.
2. Ngày27, live suite ban đầu6 pass/1 fail do gửi command trước khi simulator subscription sẵn sàng. Test đã đợi telemetry mới và xác nhận command_executed theo correlation ID; suite sau sửa8/8 đạt.
3. Ngày28, Docker Engine chưa chạy, named pipe không tồn tại. Đã dùng `docker desktop start`, sau đó Compose up/wait thành công. Không reset data hoặc xóa volume.

## Giới hạn và trạng thái phần cứng

- Đây là collector/logging và observation local; chưa phải Wazuh alert, chưa có PCAP/Suricata hoặc SOAR action.
- QoS1/persistent session có giới hạn queue/expiry; không đảm bảo zero-loss hoặc exactly-once. Có thể replay sau crash. Cache duplicate/history chỉ trong RAM.
- Rotation/partial-record recovery và lỗi fsync có unit tests; chưa tạo tình huống disk đầy thật hoặc tải kéo dài.
- Timeout biểu thị không nhận live message, không chứng minh thiết bị bị tấn công. Anomaly không phải kết luận malicious.
- Tài khoản collector chỉ có một session; dùng show_events để xem log, không mở MQTT subscriber cùng identity khi service đang chạy.
- File ESP32 `F:\iot\smart_home_2fans_pir_gesture_fixed.py` có SHA256 `415BAC35405A22898AF87FC2BE778A217A819B72D252C6C1F2BEAB1B52C4E25F`, khớp đầu Phase3 khi kiểm tra ngày28. Không sửa hoặc flash, chưa hardware-test.

## Bước tiếp theo

Phase4 chỉ bắt đầu khi người dùng đồng ý: đọc lại bản ESP32 hiện hành, tạo bản tích hợp riêng, hướng dẫn upload thủ công và chờ kết quả test phần cứng trước Phase5.
