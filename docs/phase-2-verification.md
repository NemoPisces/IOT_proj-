# Báo cáo kiểm tra Phase 2

Ngày thực hiện: 2026-10-27. Target duy nhất: Compose project `hybrid-iot-security`, broker host `127.0.0.1:1884`. Không điều khiển board hoặc các container lab khác.

## Commands và kết quả thực tế

```powershell
Set-Location F:\iot\hybrid-iot-security
$dc = @('-f', 'infrastructure/docker-compose.yml', '-f', 'infrastructure/compose.simulators.yml')
.\.venv\Scripts\python.exe scripts/prepare_simulators.py
docker compose @dc config --quiet
docker compose @dc build temperature
.\.venv\Scripts\python.exe -m pytest tests/test_simulator_unit.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_simulator_live.py -v --tb=short
.\.venv\Scripts\python.exe -m pytest tests/test_mqtt_integration.py -q --tb=short
```

| Kiểm tra | Kết quả |
|---|---|
| Export per-device secret, Compose validate, build image | Đạt |
| Unit tests: deterministic seed, modes, command validation, interval bounds | **38 passed in 0.19s** |
| Live tests: từng thiết bị, cả năm cùng nhau, fault modes, control/dedup/reject, offline, LWT, broker reconnect | **20 passed in 91.90s** |
| MQTT Phase 1 regression sau thêm fixture tránh trùng session simulator | **18 passed in 21.57s** |
| Secrets Git ignore | File per-device nằm trong ignored infrastructure/secrets |
| CLI subscribe/control | Nhận 10 messages từ đủ năm identities trong cửa sổ12 giây; plug OFF xuất hiện trong telemetry; đã restore ON |
| Container Python runtime | Xác minh Python3.11.18 |
| Trạng thái kết thúc | Broker healthy, năm simulator Up, các mode normal |

Live suite khởi chạy từng service độc lập, nhận telemetry và heartbeat, stop và nhận graceful OFFLINE. Sau đó chạy cả năm; lần lượt command từng fault mode và kiểm tra telemetry; restore mode normal. Test smoke offline xác nhận không có telemetry trong cửa sổ6 giây, rồi restart phục hồi. Test SIGKILL xác nhận broker LWT `connection_lost` với device timestamp null; restart phục hồi. Test restart Mosquitto xác nhận cả năm phát telemetry trở lại mà không restart simulator.

Unit tests chạy host Python3.14.6; simulator chạy image Python3.11. Base image digest đã pin trong Dockerfile. Chưa có lỗi test trong hai suite simulator. Một lệnh kiểm tra Python trong container được chạy đúng lúc regression fixture đang stop simulator nên báo service not running; chạy lại sau khi suite cleanup khởi động dịch vụ, không diễn giải lỗi đó là simulator crash.

## Ranh giới bằng chứng

- Đây là dữ liệu thật từ chương trình **mô phỏng**, không phải số đo cảm biến vật lý.
- ONLINE/heartbeat và LWT là availability; không tự tạo security verdict.
- Chưa có collector NDJSON, Wazuh alert, Suricata PCAP hoặc SOAR action.
- Queue/dedup chỉ trong RAM; mode và state điều khiển reset khi restart. Không đảm bảo exactly-once hoặc zero-loss khi broker mất kết nối.
- Command gateway trong Phase 2 là CLI lab có allowlist năm simulator; gateway policy theo actor sẽ triển khai sau.
- Log rotation đã cấu hình; chưa stress-test disk đầy, packet loss kéo dài hoặc load cao.

## Nguồn ESP32 ngoài phạm vi phase này

Khi kiểm tra cuối Phase 2, `F:\iot\smart_home_2fans_pir_gesture_fixed.py` có17874 bytes, LastWriteTime2026-10-27 14:51:28 và SHA256 `F8963BAC40636B3B7EDBFDF961929C54AC1B3CD5008A791B5B1CDECC9ED1EC0D`, khác baseline trước. Agent không ghi vào file này và không xác định tác nhân thay đổi. Không tự khôi phục hoặc ghi đè; cần đọc lại bản hiện hành ở Phase 4, không dùng hash cũ để tuyên bố đã giữ nguyên toàn phiên.
