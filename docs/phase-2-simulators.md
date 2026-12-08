# Phase 2 — Năm thiết bị IoT mô phỏng

## Phạm vi

Năm container Python dùng chung runtime nhỏ và có file cấu hình riêng. Dữ liệu **hoàn toàn mô phỏng**, không đo từ phần cứng. Không thay PIR thật GPIO4 trên ESP32 bằng simulator motion. Chưa triển khai collector, gateway policy hoặc SIEM ở Phase 2.

| Compose service | Device ID / MQTT username / client ID | Chế độ |
|---|---|---|
| temperature | temperature-01 | normal, high_temperature, unrealistic, spoofed |
| smart-door | door-01 | normal, unauthorized_open, rapid_changes |
| motion | motion-01 | normal, nighttime, frequent |
| smart-plug | plug-01 | normal, abnormal_energy, inconsistent |
| smoke | smoke-01 | normal, alarm, offline |

Mỗi container chỉ mount password của chính nó, chạy UID10001 không root, filesystem read-only, drop capabilities; RAM96 MB/CPU0.25 mỗi service. Không xuất port ra host. Kết nối broker `mosquitto:1883` qua `hybrid-iot-security_iot_net`. Host dùng `127.0.0.1:1884` như Phase 1.

Python base 3.11 slim-bookworm pin digest trong Dockerfile; Paho pin 2.1.0. [Paho client API](https://eclipse.dev/paho/files/paho.mqtt.python/html/client.html) được dùng với callback VERSION2, MQTTv5, asynchronous network loop và reconnect backoff 1–15 giây.

## Khởi động và xem dữ liệu

PowerShell, từ repository:

```powershell
Set-Location F:\iot\hybrid-iot-security
$dc = @('-f', 'infrastructure/docker-compose.yml', '-f', 'infrastructure/compose.simulators.yml')

# Export only the five device passwords; existing credentials are reused.
.\.venv\Scripts\python.exe scripts/prepare_simulators.py
docker compose @dc build temperature
docker compose @dc up -d
docker compose @dc ps

# Receive all telemetry for 30 seconds.
.\.venv\Scripts\python.exe scripts/subscribe_telemetry.py --seconds 30
```

Tất cả service dùng cùng image `hybrid-iot-simulator:phase2`, nên build một service đủ để tạo image dùng chung. Cấu hình thiết bị nằm ở `virtual-devices/<service>/config.json`, bind read-only vào container. Sau khi sửa interval/mode/seed trong file, `docker compose @dc restart <service>` để đọc lại. Interval/heartbeat nhận giá trị hữu hạn từ 1–300 giây, mặc định 5/10 giây; seed riêng từng thiết bị. Có hỗ trợ environment `SIM_MODE`, `TELEMETRY_INTERVAL`, `HEARTBEAT_INTERVAL`, `SIM_SEED` nếu khai báo trong Compose override.

Chạy riêng một thiết bị:

```powershell
docker compose @dc stop temperature smart-door motion smart-plug smoke
docker compose @dc up -d temperature
docker compose @dc logs --tail 10 temperature
# Restore all five after the individual check.
docker compose @dc up -d
```

## Chế độ và lệnh lab

`simulator_control.py` chỉ cho phép năm simulator; không có target ESP32. Nó dùng credential `command-gateway` đã có từ Phase 1 để publish trực tiếp lệnh lab. **Đây chưa phải gateway kiểm soát request/rate/authorization của Phase 4**. Không chạy đồng thời nhiều CLI gateway hoặc nhiều subscriber dùng collector: Mosquitto ràng buộc username thành client ID và sẽ ngắt kết nối cũ.

```powershell
# Temperature modes
.\.venv\Scripts\python.exe scripts/simulator_control.py temperature-01 set_mode high_temperature
.\.venv\Scripts\python.exe scripts/simulator_control.py temperature-01 set_mode unrealistic
.\.venv\Scripts\python.exe scripts/simulator_control.py temperature-01 set_mode spoofed

# Door and motion modes
.\.venv\Scripts\python.exe scripts/simulator_control.py door-01 set_mode unauthorized_open
.\.venv\Scripts\python.exe scripts/simulator_control.py door-01 set_mode rapid_changes
.\.venv\Scripts\python.exe scripts/simulator_control.py motion-01 set_mode nighttime
.\.venv\Scripts\python.exe scripts/simulator_control.py motion-01 set_mode frequent

# Plug and smoke modes
.\.venv\Scripts\python.exe scripts/simulator_control.py plug-01 set_mode abnormal_energy
.\.venv\Scripts\python.exe scripts/simulator_control.py plug-01 set_mode inconsistent
.\.venv\Scripts\python.exe scripts/simulator_control.py smoke-01 set_mode alarm
.\.venv\Scripts\python.exe scripts/simulator_control.py smoke-01 set_mode offline
```

Mỗi lệnh CLI in `command_id` và PUBACK; broker ACK không chứng minh device thực thi. Tìm event `command_executed` có cùng correlation ID trong log thiết bị:

```powershell
docker compose @dc logs --tail 20 smart-plug
```

Lệnh điều khiển vận hành:

```powershell
.\.venv\Scripts\python.exe scripts/simulator_control.py plug-01 set_state false
.\.venv\Scripts\python.exe scripts/simulator_control.py plug-01 set_state true
.\.venv\Scripts\python.exe scripts/simulator_control.py door-01 set_lock false
.\.venv\Scripts\python.exe scripts/simulator_control.py door-01 set_lock true
```

Các lệnh yêu cầu `command_id`, UTC `issued_at`, TTL tối đa 60 giây, action/type hợp lệ. Không chấp nhận payload >2048 bytes, retained command, timestamp thiếu timezone, command hết hạn, boolean dạng chuỗi hoặc action tùy ý. Duplicate ID trong cache 256 mục được ghi `command_duplicate` và không thực thi lại. Cache chỉ trong RAM, reset khi restart; không tuyên bố chống replay bền vững. Không đăng command trở lại command topic.

## Ý nghĩa dữ liệu mô phỏng

- Temperature normal 23–28 °C và humidity45–65%; high60–75 °C; unrealistic180 °C/145%; spoofed gắn `injection_demo` và `claimed_device_id` giả trong payload. Topic và envelope ID vẫn temperature-01, không vượt ACL.
- Door normal khởi động CLOSED/locked; khi được unlock có chu kỳ OPEN/CLOSED. Unauthorized attempt ghi event denied, giữ cửa đóng. Rapid mode đổi OPEN/CLOSED mỗi mẫu, có thể mâu thuẫn locked; đây là fault cố ý.
- Motion normal theo chu kỳ sáu mẫu; frequent và nighttime phát motion; nighttime có `simulated_local_hour=2`, không giả mạo UTC thật của message.
- Plug normal tính power=voltage×current; OFF thì current/power=0. Abnormal dùng18 A; inconsistent khai OFF nhưng vẫn tiêu thụ điện.
- Smoke normal/alarm và health; offline gửi OFFLINE rồi disconnect, ngừng heartbeat/telemetry. Process còn sống để giữ trạng thái offline cố ý, nên container Up không chứng minh device ONLINE.
- Rapid/frequent giới hạn một mẫu mỗi giây (có telemetry/state/event), không phải flooding. Các mode khác theo interval cấu hình.

## Topics, events và timestamp

Publish `lab/devices/<id>/telemetry`, `/events`, `/state`, `/status`; subscribe `/commands`. State/status retained; telemetry/events không retained. QoS1 có thể giao trùng. Mỗi message chứa `schema_version`, `event_id`, `boot_id`, `sequence`, `device_timestamp`, `device_id`, `source=simulator`, `simulated=true`, `device_type`, `mode`, `event_type`, `result`, `correlation_id`, `payload`.

`sequence` và seed chỉ có ý nghĩa trong một boot; không persist state thiết bị. UTC timestamp được lấy từ clock container. Last Will được chuẩn bị lúc startup nên `device_timestamp=null`; không dùng timestamp chuẩn bị Will làm thời gian offline thực tế. Collector ở Phase 3 mới bổ sung thời gian nhận.

Telemetry/state/events cùng một mẫu dùng chung correlation ID. `command_executed` dùng command ID để truy vết ACK; telemetry định kỳ không mang command ID đó. Log stdout NDJSON có UTC, rotate qua Docker local driver 3 MiB×3. Log `published` nghĩa đã enqueue vào Paho, không phải bằng chứng broker đã lưu; test live xác nhận delivery riêng.

## Offline, khôi phục và reconnect

SIGTERM gửi retained OFFLINE với reason `graceful_shutdown`, chờ publish tối đa2 giây rồi disconnect. Khi bị SIGKILL, broker phát LWT `connection_lost`; đây là availability, không tự kết luận tấn công. Khi broker restart, Paho reconnect/backoff và subscribe lại; không cần restart simulator. Queue command32, queue publish64; telemetry mới lúc mất kết nối bị bỏ và ghi `publish_skipped`, không có disk spool hoặc đảm bảo zero-loss.

Khôi phục sau demo (runtime mode/control reset theo config và defaults):

```powershell
docker compose @dc restart temperature smart-door motion smart-plug smoke
.\.venv\Scripts\python.exe scripts/subscribe_telemetry.py --seconds 15
```

Riêng offline không thể nhận lệnh MQTT để online lại vì đã disconnect: restart smoke. Không dùng `down -v` để cleanup. Muốn chỉ dừng simulator, giữ broker:

```powershell
docker compose @dc stop temperature smart-door motion smart-plug smoke
```

## Kiểm thử

Chạy tuần tự, không mở thêm subscriber/CLI dùng cùng credentials. Live suite có stop/start/kill/restart **chỉ các service thuộc project này**, gồm restart broker; các client lab đang kết nối sẽ bị gián đoạn ngắn.

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_simulator_unit.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_simulator_live.py -v --tb=short
```

Kết quả thực tế sẽ được ghi trong `docs/phase-2-verification.md`. Không dùng test identity ESP32 ở Phase 1 để khẳng định board thật hoạt động. Không có PCAP hoặc alert Wazuh từ Phase 2.
