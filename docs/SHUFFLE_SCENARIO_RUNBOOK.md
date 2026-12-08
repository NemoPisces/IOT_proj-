# Runbook demo: Kali → Wazuh → Shuffle → phản ứng IoT

Tài liệu này mô tả một lượt demo hoàn chỉnh cho hai kịch bản:

1. Giả mạo lệnh cửa: attacker gửi lệnh mở khóa `door-01`; hệ thống phát hiện và khóa cửa lại.
2. Giả mạo cảm biến: attacker gửi nhiệt độ/độ ẩm bất thường của `temperature-01`; hệ thống phát hiện và cô lập identity của cảm biến trên MQTT broker.

## 1. Vai trò của từng thành phần

```text
Kali (attacker)
    ↓ MQTT/TLS
Mosquitto broker + Collector
    ↓ sự kiện chuẩn hóa
Wazuh (phát hiện, tạo alert)
    ↓ webhook theo rule
Shuffle (điều phối workflow)
    ↓ HTTP action
shuffle_iot_adapter.py (thực thi action allowlist)
    ↓
Thiết bị ảo / ACL broker
    ↓
Collector + audit.ndjson (kiểm chứng)
```

- Kali chỉ tạo hành vi tấn công trong lab.
- Wazuh là nơi xác định có alert hay không.
- Shuffle không tự phát hiện; nó nhận alert, gọi đúng workflow và theo dõi trạng thái xử lý.
- Adapter là điểm thực thi duy nhất. Alert không được biến thành shell command.

## 2. Chuẩn bị trước khi demo

### 2.1. Trên Windows: khởi động dịch vụ

Mở PowerShell:

```powershell
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT

docker compose -f infrastructure\shuffle\docker-compose.yml up -d
docker compose -f infrastructure\wazuh\local\compose.yml up -d wazuh.manager
```

Kiểm tra Shuffle:

```powershell
Invoke-RestMethod http://127.0.0.1:8787/health
docker compose -f infrastructure\shuffle\docker-compose.yml ps
docker service ls
```

Kết quả cần có:

- Adapter trả về `ok: true`.
- `shuffle-backend`, `shuffle-frontend`, `shuffle-orborus`, `shuffle-opensearch` ở trạng thái `Up`.
- Các worker HTTP của Shuffle có replica đang chạy.

Nếu adapter chưa chạy, mở một PowerShell riêng và chạy:

```powershell
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
$env:SHUFFLE_ADAPTER_TOKEN=(Get-Content .local-deploy\shuffle-adapter-token -Raw).Trim()
.venv\Scripts\python.exe scripts\shuffle_iot_adapter.py --port 8787
```

Không đóng cửa sổ PowerShell này trong lúc demo.

### 2.2. Kiểm tra giao diện

- Shuffle: [http://127.0.0.1:3001](http://127.0.0.1:3001)
- Wazuh Dashboard: [https://127.0.0.1:8443](https://127.0.0.1:8443)

Đăng nhập Shuffle bằng tài khoản `admin`. Mật khẩu được lưu trong `infrastructure/shuffle/.env`, không hard-code vào kịch bản.

Trong Shuffle, kiểm tra hai workflow đang ở trạng thái **Running**:

- `IOT Shuffle - Door Lock Response`
- `IOT Shuffle - Temperature Quarantine`

### 2.3. Trên Kali: kiểm tra đường tới broker

```bash
cd ~/KALI_BUNDLE_SC01
getent hosts iot-broker.lab
nc -vz -w 3 192.168.42.1 8883
```

Nếu TCP `8883` không kết nối được thì dừng demo và sửa routing/firewall trước. Không chạy lặp attack khi Kali chưa tới được broker.

## 3. Kịch bản 1 — Giả mạo lệnh mở khóa cửa

### 3.1. Hành vi của attacker

Trên Kali chạy:

```bash
python attack.py door --execute
```

Script dùng credential `command-gateway` của lab và gửi một MQTT command có dạng:

```json
{
  "action": "set_lock",
  "locked": false,
  "ttl_seconds": 30
}
```

Đây là lệnh mở khóa trái phép. Đầu ra bình thường trên Kali sẽ có các dòng tương tự:

```text
mqtt_connected
publish_ack
finished
```

`PUBACK` chỉ chứng minh broker nhận packet; chưa được coi là thiết bị đã đổi trạng thái.

### 3.2. Những gì cần thấy trên hệ thống giám sát

Mở Wazuh Dashboard → **Threat Hunting/Security events** và lọc theo:

```text
rule.id: 110210
```

Alert cần thấy:

- Rule: `110210`
- Mô tả bắt đầu bằng: `[VIRTUAL][DOOR] Smart-door reported UNLOCKED`
- Thiết bị: `door-01`
- Trạng thái quan sát được: `locked=false`

Đây là bằng chứng Wazuh đã phát hiện, chưa phải bằng chứng Shuffle đã khóa cửa.

### 3.3. Những gì cần thấy trên Shuffle

Mở workflow:

`IOT Shuffle - Door Lock Response`

Luồng chạy phải là:

```text
Wazuh door lock alert → Lock door-01
```

Vào **Executions** ngay sau khi Wazuh tạo alert. Workflow đã được cấu hình
cửa sổ quan sát **60 giây (1 phút)** trước action khóa cửa. Trong thời gian
này execution sẽ ở trạng thái **RUNNING** và cửa vẫn giữ trạng thái mở để có
thể chụp bằng chứng. Kết quả mong đợi:

- Trigger nhận alert rule `110210`.
- Action HTTP gọi `shuffle_iot_adapter` với action `door_lock`.
- Có thể chụp Wazuh alert, tile dashboard và execution đang `RUNNING`.
- Sau khoảng 1 phút, execution kết thúc bằng `FINISHED`.

Nếu muốn chạy workflow trực tiếp để trình diễn mà không chờ Wazuh, gửi webhook từ PowerShell:

```powershell
$body = '{"rule_id":"110210","device_id":"door-01","description":"manual door lock test"}'
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5001/api/v1/hooks/webhook_9af3c788-683f-5ed4-9b8e-22c64b9b41f6" -ContentType "application/json" -Body $body
```

Lưu ý: gọi webhook trực tiếp chỉ kiểm tra Shuffle workflow; muốn trình diễn đầy đủ nguồn tấn công thì dùng lệnh Kali ở mục 3.1.

Không gọi lại webhook hoặc lệnh tấn công trong cửa sổ 1 phút. Nếu gọi lại,
mỗi execution sẽ có một bộ đếm riêng và khó đối chiếu ảnh chụp với
`correlation_id`.

### 3.4. Kiểm chứng phản ứng khóa cửa

Trên Windows:

```powershell
$audit = 'F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT\evidence\local\soar\audit.ndjson'
Get-Content $audit -Tail 20 | Select-String 'door_lock|verified|observed_locked'
```

Phải thấy một record tương tự:

```json
{
  "event_type":"shuffle_response_executed",
  "payload":{
    "adapter_action":"door_lock",
    "device_id":"door-01",
    "requested_locked":true,
    "observed_locked":true,
    "verified":true
  }
}
```

Ý nghĩa:

```text
Wazuh phát hiện cửa mở
→ Shuffle gọi workflow
→ Adapter gửi set_lock=true
→ Collector đọc lại trạng thái
→ verified=true: phản ứng thành công
```

Muốn chạy lại kịch bản, chỉ cần chạy lại lệnh Kali. Không cần sửa ACL cho kịch bản cửa.

## 4. Kịch bản 2 — Giả mạo cảm biến nhiệt độ

### 4.1. Hành vi của attacker

Trên Kali chạy:

```bash
python attack.py sensor-spoof --execute
```

Script gửi telemetry giả của `temperature-01`:

```json
{
  "temperature_c": 180.0,
  "humidity_percent": 145.0
}
```

Đầu ra bình thường sẽ có:

```text
mqtt_connected
forged_telemetry_published
```

### 4.2. Những gì cần thấy trên Wazuh Dashboard

Mở Wazuh Dashboard và lọc:

```text
rule.id: 110104
```

Alert cần thấy:

- Rule: `110104`
- Mô tả: `[DEVICE][ANOMALY] Telemetry violates configured bounds; cause unconfirmed`
- Thiết bị: `temperature-01`
- Lý do: `temperature_c_implausible` và/hoặc `humidity_percent_implausible`

Wazuh chỉ kết luận telemetry vi phạm ngưỡng. Nó chưa khẳng định sensor chắc chắn bị chiếm quyền; workflow mới thực hiện biện pháp cô lập tạm thời.

### 4.3. Những gì cần thấy trên Shuffle

Mở workflow:

`IOT Shuffle - Temperature Quarantine`

Luồng chạy phải là:

```text
Wazuh temperature anomaly alert → Quarantine temperature-01
```

Vào **Executions**, mở execution mới nhất và kiểm tra:

- Trigger nhận rule `110104`.
- Action gọi adapter với `sensor_quarantine` và target `temperature-01`.
- Execution kết thúc bằng `FINISHED`.

### 4.4. Kiểm chứng cô lập trên broker

Kiểm tra block ACL của sensor:

```powershell
docker exec hybrid-iot-security-mosquitto-1 sh -lc 'sed -n "/^user temperature-01$/,/^user /p" /tmp/broker-auth/acl'
```

Trong block `user temperature-01` phải có:

```text
# SOAR managed containment
topic deny #
```

Kiểm tra audit:

```powershell
$audit = 'F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT\evidence\local\soar\audit.ndjson'
Get-Content $audit -Tail 20 | Select-String 'sensor_quarantine|temperature-01|verified'
```

Phải thấy:

```json
{
  "event_type":"shuffle_response_executed",
  "payload":{
    "adapter_action":"sensor_quarantine",
    "target":"temperature-01",
    "verified":true,
    "response":"broker_identity_restricted"
  }
}
```

Ý nghĩa:

```text
Kali gửi telemetry giả
→ Collector chuẩn hóa sự kiện
→ Wazuh tạo rule 110104
→ Shuffle gọi workflow cô lập
→ Adapter chèn deny vào đúng identity temperature-01
→ Adapter đọc lại ACL và xác nhận verified=true
```

### 4.5. Khôi phục sau bài test

Sau khi trình diễn xong, khôi phục ACL về baseline để simulator hoạt động bình thường:

```powershell
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
& .venv\Scripts\python.exe -c "from soar.broker_policy import DockerBroker,digest; b=DockerBroker(); c,a=b.read(); n=a.replace('# SOAR managed containment'+chr(10),'',1).replace('topic deny #'+chr(10),'',1); b.replace(c,digest(a),n); print(digest(n))"
```

Kết quả baseline đúng:

```text
835214f8e55b636bd27ca63a944484219fcc4df1ab51578035641b1c182291b9
```

Kiểm tra không còn marker cô lập:

```powershell
docker exec hybrid-iot-security-mosquitto-1 sh -lc 'sed -n "/^user temperature-01$/,/^user /p" /tmp/broker-auth/acl'
```

## Kịch bản 4 — Chiếm phiên MQTT của ổ cắm ảo

Chi tiết: [Hướng dẫn từng bước](kich-ban-4-mqtt-session-takeover.md). 

Trong Kali chạy `python attack.py netburst --execute`. Phiên bản hiện tại tạo tối đa 24 phiên MQTT ngắn, xác thực bằng danh tính lab `plug-01` trên cổng TLS 8883. Do Mosquitto dùng username làm Client ID, mỗi phiên mới đẩy phiên simulator cũ ra. Simulator gửi LWT OFFLINE rồi tự nối lại; lần kiểm chứng stack hiện tại cho thấy gián đoạn khoảng 1 giây. Chỉ ổ cắm ảo bị ảnh hưởng, không gửi lệnh ON/OFF và không đụng ESP32 thật.

Trên Wazuh lọc `rule.id:110172` để xem burst; tìm thêm `rule.id:110108 AND data.device_id: plug-01` để xác nhận thông báo OFFLINE, rồi đối chiếu heartbeat ONLINE mới. Shuffle workflow `IOT Shuffle - MQTT Connection Burst Cooldown` ghi `mqtt_rate_limit` / `cooldown_recorded`. Đây là marker audit, không phải giới hạn kết nối thật; simulator tự khôi phục, không cần lệnh reset.

`verified=true` chỉ xác nhận Shuffle ghi marker thành công. Kịch bản chứng minh được ngắt phiên và hụt dữ liệu ngắn hạn, không chứng minh broker sập hay DoS. Gói Kali phải có thông tin đăng nhập lab `plug-01` trong `config.private.json`.

---
## Kịch bản 3 — Flooding lệnh điều khiển vào smart plug ảo

Đây là kịch bản **flooding ở tầng lệnh điều khiển**, không phải DoS mạng. Attacker gửi một loạt lệnh hợp lệ tới `plug-01` để kiểm tra việc giới hạn tần suất của Command Gateway. Mọi lệnh đều đi vào thiết bị ảo; board ESP32 thật không bị chạm tới.

### 3.1. Chạy từ Kali

Trong thư mục bundle Kali:

```bash
python attack.py cmdflood --execute
```

Script gửi 25 lệnh `set_state` tới topic `lab/requests/lab-rate-test/plug-01`, cách nhau 0,2 giây. Mặc định lệnh đặt ổ cắm ảo thành ON để người xem thấy trạng thái OFF chuyển sang ON; vẫn có thể chọn `--cmdflood-state off`. Chỉ chạy khi plug ảo đang OFF nếu muốn thấy chuyển trạng thái rõ nhất. Có thể chạy thử ít hơn nhưng không vượt quá 25:

```bash
python attack.py cmdflood --execute --count 25 --interval 0.2
```

Sau demo, chờ ít nhất 11 giây rồi khôi phục ổ cắm ảo về OFF bằng một lệnh: `python attack.py cmdflood --execute --count 1 --cmdflood-state off`.

Đồng hồ Kali và máy chạy Docker cần gần nhau. Riêng tuyến thử nghiệm plug ảo chấp nhận timestamp đi trước tối đa 15 giây để chịu lệch đồng hồ VM; request cũ hơn TTL vẫn bị từ chối. `PUBACK reason_code=0` chỉ xác nhận Mosquitto nhận publish, không chứng minh Gateway đã chấp nhận lệnh.

### 3.2. Hệ thống phải làm gì

1. Broker ghi nhận principal `lab-rate-test` publish vào đúng request topic.
2. Command Gateway chuyển tiếp tối đa **20 lệnh trong 10 giây** tới `lab/devices/plug-01/commands`.
3. Từ lệnh thứ 21, Gateway từ chối với `reason=rate_limited`.
4. Smart plug ảo chỉ phát `command_executed` cho các lệnh được chuyển tiếp.
5. Wazuh đọc audit Gateway tại `/gateway/events.ndjson`. Khi Gateway từ chối yêu cầu với `payload.reason=rate_limited` cho `plug-01`, rule `110107` phát cảnh báo và gọi workflow Shuffle `IOT Shuffle - Command Flood Response` (workflow ID `42c1f097-cf40-4180-ac2e-3291f0337b30`). Rule giới hạn lặp cảnh báo trong 60 giây.
6. Workflow ghi nhận cooldown/rate-limit cho `plug-01`; đây là phản ứng phần mềm, không phải lệnh điều khiển board thật.

Đối chiếu kết quả: `110192` chỉ là Gateway đã xếp hàng lệnh; `110106` là bằng chứng smart-plug ảo đã thực thi. Trong cửa sổ 60 giây, `110107` chỉ nâng cấp lần vượt ngưỡng đầu tiên; các lần từ chối tiếp theo vẫn có thể hiện dưới rule tổng quát `110191`.

### 5D.3. Kiểm chứng

Trên Wazuh Dashboard lọc:

```text
rule.id: 110107 AND data.device_id: plug-01
```

Trong log Gateway cần thấy cả hai loại record:

```text
command_forward_enqueued      actor_id=lab-rate-test  device_id=plug-01
gateway_request_rejected      reason=rate_limited     device_id=plug-01
```

Trong Shuffle → **Executions**, execution của `IOT Shuffle - Command Flood Response` phải kết thúc `FINISHED`, action là `mqtt_rate_limit`, target là `plug-01`. Không dùng `PUBACK` của attacker để kết luận lệnh đã chạy: PUBACK chỉ xác nhận broker nhận gói; bằng chứng thực thi là `command_executed` từ simulator.

Sau bài test, chờ cửa sổ 10 giây hết hạn rồi trạng thái rate-limit tự trở về bình thường. Không cần sửa ACL và không cần thao tác trên ESP32.

## 5A. Kịch bản physical01 — Shuffle điều khiển ESP32 thật

Kịch bản này dùng cho cử chỉ và GPIO thật trên `esp32-s3-01`, không dùng thiết bị ảo.

1. Arm board trong Thonny bằng luồng `lab_physical01.run_remote(arm_seconds=180, gesture_to_mqtt=True)`. Phải thấy `PHYSICAL01 SESSION ...` và RTC UTC hợp lệ.
2. Mở workflow `IOT Shuffle - Physical01 Safe Response` (ID `c558758e-c743-43dd-9836-b0537f39418b`) và bảo đảm webhook đang **Running**.
3. Wazuh rule `110130` gọi webhook `webhook_bf0b0bb3-6318-5fd5-b2aa-82abf0fe7aa7`. Workflow gọi adapter với action `physical_set_fan`, target `esp32-s3-01`, Fan 1 → OFF.
4. Adapter tự đọc state retained để lấy `session_id`/`boot_id`, gửi request qua topic ACL `lab/physical01/esp32-s3-01/forward`, rồi chờ `fan_control` hoặc `fan_command_executed` có cùng correlation ID.
5. Chỉ khi event thật từ ESP32 xuất hiện, Shuffle mới trả `verified=true` với `verification_basis=esp32_iot_event`. Thonny phải hiện `Fan 1: OFF`/`IOT_EVENT`; dashboard/Collector ghi nhận cùng correlation ID.

Nếu board chưa ARM hoặc phiên hết hạn, kết quả phải là `physical_session_not_armed`; đó là lỗi fail-closed, không phải xử lý thành công.

## 5B. Kịch bản board thật 1 — Gateway pivot / confused deputy

- Wazuh rule: `110140` (`gateway_privilege_escalation_forwarded`).
- Shuffle workflow: `IOT Shuffle - Physical01 Gateway Pivot Response`.
- Phản ứng: gửi `physical_set_light_mode` với `mode=manual` tới ESP32, đưa đèn GPIO5 về chế độ an toàn.
- Kiểm chứng: nhận `IOT_EVENT` `light_mode`/`light_mode_changed` cùng correlation ID và trả `verified=true`.

## 5C. Kịch bản board thật 2 — Replay lệnh bật quạt

- Wazuh rule: `110150` (`replay_attempt_detected`, gateway yếu đã chuyển tiếp lại).
- Shuffle workflow: `IOT Shuffle - Physical01 Replay Response`.
- Phản ứng: gửi `physical_set_fan` với `fan=1, on=false` để đưa quạt về trạng thái an toàn.
- Kiểm chứng: nhận `IOT_EVENT` `fan_control`/`fan_command_executed` cùng correlation ID và trả `verified=true`.
- Rule `110190` là replay đã bị chặn; chỉ cần ghi nhận bằng chứng, không coi là replay đã tác động vật lý.


## 6. Bảng kết quả cần ghi vào báo cáo

| Giai đoạn | Kịch bản cửa | Kịch bản cảm biến | Command flooding (plug) | Connection burst | Gateway pivot (board) | Replay (board) |
|---|---|---|---|---|---|
| Attacker | `python attack.py door --execute` | `python attack.py sensor-spoof --execute` | `python attack.py cmdflood --execute` | `python attack.py netburst --execute` | `kich-ban-demo-live.md` | `kich-ban-replay.md` |
| Wazuh rule | `110210` | `110104` | `110107` | `110172` | `110140` | `110150` |
| Alert quan sát | Smart-door reported UNLOCKED | Telemetry violates configured bounds | High executed-command frequency on `plug-01` | MQTT connection burst | Gateway forwarded privileged light request | Gateway replayed a captured fan command |
| Shuffle workflow | Door Lock Response | Temperature Quarantine | Command Flood Response | MQTT Connection Burst Cooldown | Physical01 Gateway Pivot Response | Physical01 Replay Response |
| Hành động | Gửi `set_lock=true` | Thêm `topic deny #` cho `temperature-01` | Giới hạn 20 lệnh/10 giây, từ chối phần dư | Ghi nhận cooldown marker | Ép đèn về `manual` | Tắt Fan 1 |
| Kiểm chứng | `observed_locked=true` | ACL có marker containment | `gateway_request_rejected` với `rate_limited` | `response=cooldown_recorded` | `IOT_EVENT light_mode` | `IOT_EVENT fan_control` |
| Kết luận | `verified=true` | `verified=true` | 20 lệnh được chuyển tiếp, lệnh dư bị chặn | `verified=true`, chưa khẳng định DoS bị chặn | `verified=true` theo event thật | `verified=true` theo event thật |

## 7. Các lỗi thường gặp

### Không thấy alert trên Wazuh

Kiểm tra Kali có tới được broker:

```bash
nc -vz -w 3 192.168.42.1 8883
```

Kiểm tra lại thời gian chờ 15–30 giây. Không chạy lại liên tục vì mỗi lượt có thể tạo nhiều alert.

### Wazuh có alert nhưng Shuffle không chạy

Kiểm tra:

```powershell
Invoke-RestMethod http://127.0.0.1:8787/health
docker service ls
```

Trong Shuffle, workflow phải là **Running** và execution phải có trạng thái `FINISHED` hoặc hiển thị lỗi rõ ràng.

### Workflow chạy nhưng `verified=false`

Đọc `evidence/local/soar/audit.ndjson` để xem adapter đã gửi lệnh chưa. Với cửa, chờ thêm vài giây để Collector đọc state mới rồi kiểm tra lại. Với cảm biến, kiểm tra đúng container broker và đúng block `user temperature-01`.

### Không dùng `mqtt_rate_limit` để kết luận đã chặn DoS

Action này hiện chỉ ghi nhận cooldown marker trong audit. Mosquitto lab chưa có limiter theo client; muốn trình diễn chặn DoS thật cần bổ sung limiter ở broker/proxy.



