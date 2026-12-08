# Phase 1 — MQTT infrastructure

Trạng thái: triển khai và kiểm thử thành công trên Docker Desktop Linux Engine ngày 2026-10-27. Chưa triển khai simulator, collector, gateway logic, Node-RED, Wazuh hoặc MQTT trên board. Các MQTT clients trong test chỉ là chương trình Python trên host.

## Cấu hình thực tế

- Compose project `hybrid-iot-security`, service `mosquitto`, network riêng `hybrid-iot-security_iot_net`.
- Endpoint Windows: **127.0.0.1:1884**. Port 1883 đã có broker `iot-mqtt-broker` của lab khác; không chỉnh sửa hoặc dừng lab đó.
- Endpoint dành cho container cùng network: `mosquitto:1883`.
- Image `eclipse-mosquitto:2.0.22`, pin digest `sha256:09b62ff32c2e7b64d4b431b9a89236073289b68db273de2b089edeb9b0d92b5c`.
- Không anonymous; 12 username/password riêng, client ID phía broker được ràng buộc username bằng `use_username_as_clientid`. Vì vậy mỗi username chỉ dùng một kết nối đồng thời; test không chạy song song với device/client thật dùng cùng account.
- Mỗi thiết bị chỉ publish telemetry/events/state/status của mình và đọc commands của mình. Collector chỉ đọc telemetry/events/state/status. Node-RED chỉ ghi request namespace của nó; chỉ command-gateway được ghi command cho sáu target allowlist.
- `lab-rate-test` chỉ ghi requests tới plug-01; `lab-denied-test` chỉ ghi namespace test riêng; `healthcheck` chỉ ghi `lab/healthcheck`.
- Network bridge có egress thông thường; không gọi đây là air-gap. Host publish chỉ loopback, không mở firewall/LAN. Plain MQTT chỉ dùng lab host và Docker network này; **chưa có TLS**, ESP32 chưa thể kết nối từ Wi-Fi. Không đổi bind sang `0.0.0.0` để bỏ qua bước TLS/LAN ở Phase 4.

## Secrets và provisioning

Provisioning sinh ngẫu nhiên password 32-byte cho từng tài khoản, hash bằng `mosquitto_passwd -U` trong container không network. Không đưa password vào CLI arguments hoặc stdout. Thư mục `infrastructure/secrets/` ignored; trên Windows giới hạn quyền thư mục cho tài khoản hiện tại và SYSTEM. `credentials.json` chứa password plaintext cho lab clients: không chia sẻ hoặc commit. Broker chỉ mount hash password file và credential healthcheck, không mount toàn bộ credentials JSON.

Chạy **một lần** trên bản clone mới:

```powershell
Set-Location F:\iot\hybrid-iot-security
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r tests\requirements.txt
.\.venv\Scripts\python.exe scripts\provision_mqtt.py
docker compose -f infrastructure/docker-compose.yml config --quiet
docker compose -f infrastructure/docker-compose.yml up -d --wait --wait-timeout 60
```

Máy hiện tại đã provisioning; **không cần chạy lại**. Script từ chối overwrite secrets. Nếu hashing thất bại, script xóa file password chưa hash và giữ credentials local để xử lý, không tự khởi động broker.

Danh sách tài khoản nằm trong `scripts/provision_mqtt.py`, quyền ở `infrastructure/mosquitto/acl`. Khi bổ sung identity trong phase sau phải cập nhật cả provisioning và ACL, cấp mật khẩu riêng. Không chỉnh password trực tiếp trong Compose hoặc hard-code vào source. Quy trình revoke/restore tài khoản đang online sẽ làm ở Phase 7, chưa triển khai ở đây.

## Vận hành hiện tại

```powershell
Set-Location F:\iot\hybrid-iot-security
docker compose -f infrastructure/docker-compose.yml ps
docker compose -f infrastructure/docker-compose.yml logs --tail 50 mosquitto
.\.venv\Scripts\python.exe -m pytest tests/test_mqtt_integration.py -v --tb=short
```

Smoke test hai cửa sổ PowerShell, cùng working directory. Cửa sổ A chờ một message tối đa 60 giây:

```powershell
.\.venv\Scripts\python.exe scripts\mqtt_client.py sub --user collector --topic lab/devices/temperature-01/telemetry --timeout 60
```

Cửa sổ B:

```powershell
.\.venv\Scripts\python.exe scripts\mqtt_client.py pub --user temperature-01 --topic lab/devices/temperature-01/telemetry --message phase1-smoke-test
```

Expected: cửa sổ A nhận payload; cửa sổ B PUBACK reason 0 (hoặc 16 nếu không có subscriber, vẫn là publish được chấp nhận).

Test trái quyền (exit code 1 là expected):

```powershell
.\.venv\Scripts\python.exe scripts\mqtt_client.py pub --user lab-denied-test --topic lab/devices/esp32-s3-01/commands --message denied-test
docker compose -f infrastructure/docker-compose.yml exec -T mosquitto tail -n 40 /mosquitto/log/broker.log
```

Expected: PUBACK reason 135 và `Denied PUBLISH from lab-denied-test`. Đây là broker evidence, **chưa phải alert Wazuh**. MQTT subscription có thể được SUBACK chấp nhận nhưng delivery bị ACL lọc; test xác minh không nhận payload, không chỉ nhìn SUBACK.

## Persistence, logs và health

Volumes `hybrid-iot-security_broker_data` và `hybrid-iot-security_broker_logs` giữ database retained messages và broker logs. Config/ACL/secrets là bind mounts tồn tại ngoài vòng đời container. Auth/ACL được copy vào tmpfs với owner UID1883 và mode600 trước startup để xử lý permission của Windows mounts; thay ACL/password cần **recreate/restart**, gửi HUP đơn thuần không cập nhật các bản copy.

Healthcheck mỗi 20 giây thực hiện authenticated QoS1 publish với identity riêng; không có quyền device command. Container non-root UID1883, read-only rootfs, drop capabilities, no-new-privileges, RAM128 MB/CPU0.5.

Broker log có UTC, connection/auth/ACL events, ghi đồng thời stdout và `/mosquitto/log/broker.log`. Wrapper kiểm tra mỗi 5 giây, rotate ở 5 MiB, giữ ba bản `.1`–`.3`, HUP reopen file. Đây là ngưỡng mềm: có thể vượt 5 MiB giữa hai lần kiểm tra. Docker stdout dùng local driver 5 MiB ×3. Rotation theo dung lượng đã cấu hình nhưng chưa stress-test ngưỡng file trong Phase 1. Lưu ý `log_type all` phù hợp lab/debug; cần đánh giá lưu lượng và retention khi chạy toàn stack.

```powershell
# Restart, preserving configuration and volumes
docker compose -f infrastructure/docker-compose.yml restart mosquitto
# Recreate container, preserving volumes
docker compose -f infrastructure/docker-compose.yml up -d --force-recreate --wait mosquitto
# Stop the project; preserve data (do not add -v)
docker compose -f infrastructure/docker-compose.yml down
# Start again
docker compose -f infrastructure/docker-compose.yml up -d --wait
```

## Kết quả xác minh thực tế

`pytest`: **18 passed in 18.95s** sau khi sửa lỗi cấu hình ban đầu.

Kiểm tra bổ sung: CLI `mqtt_client.py` pub/sub đạt (PUBACK 0, payload nhận đúng); CLI trái quyền trả exit 1/PUBACK 135; `docker compose config --quiet` đạt; secrets được Git ignore; SHA256 firmware baseline không đổi; liên kết tài liệu local đạt. Các container lab khác vẫn hoạt động, broker cũ vẫn ở port 1883. Đã sửa lỗi dấu tiếng Việt trong phần ghi chú baseline của sáu tài liệu từ lượt cập nhật trước.

| Nhóm | Số test | Kết quả |
|---|---:|---|
| Sáu identity thiết bị publish telemetry và nhận command qua client giả lập | 6 | Pass |
| Anonymous/sai password | 2 | Bị từ chối |
| Protected publish bị deny + không delivery + có broker log | 1 | Pass |
| Cross-identity/role publish | 5 | Bị từ chối |
| Trái quyền đọc không nhận message, reader hợp lệ vẫn nhận | 1 | Pass |
| Node-RED/lab-rate-test request namespace | 2 | Pass |
| Restart và force-recreate giữ retained state/password + recheck ACL | 1 | Pass |

Test retained state dùng topic temperature state và xóa retained test payload trong cleanup. Test identity ESP32 chỉ là Paho client chạy trên host; **không phải kiểm thử board thật**. Test không chạy song song và không chạy khi board/simulator thực đang dùng cùng identities. Không dùng test này với broker khác.

Cập nhật Phase 2: MQTT test module tự dừng các simulator đang chạy của project trước khi dùng identity của chúng, rồi khởi động lại trong cleanup. Không tự dừng board thật; vẫn không chạy suite khi board dùng identity ESP32. Tránh chạy test đồng thời với observer dùng collector hoặc CLI dùng command-gateway.

Lỗi ban đầu: 18 tests thất bại vì host port chưa truy cập được với network internal; healthcheck thiếu client ID nên bị identifier rejected. Đã chuyển sang network bridge thường với loopback port binding và healthcheck ID rõ ràng. Auth/ACL copy tmpfs loại bỏ warnings permission Windows. Sau đó chạy lại toàn suite đạt.

Tham chiếu: [Mosquitto configuration](https://mosquitto.org/man/mosquitto-conf-5.html), [Mosquitto 2.0.22 release](https://mosquitto.org/blog/2025/07/version-2-0-22-released/). Phiên bản được pin cho tính tái lập, không tuyên bố là bản mới nhất.
