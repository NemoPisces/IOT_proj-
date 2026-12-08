## Physical negative command tests - 2026-10-30

Executed scripts/test_esp32_negative.py --execute: all four cases passed on
physical board: valid fan1 OFF executed; repeated command ID ignored with
command_duplicate; string-valued on field rejected; timestamp 120 seconds old
rejected. Negative cases produced no fan_control or command_executed within
the bounded observation windows. No ON commands sent. Gateway temporarily
stopped to avoid MQTT identity collision, then restored in finally; running
confirmed afterwards. All test publishes were non-retained QoS1.
Evidence: docs/examples/phase-4-negative-results.json and
docs/examples/phase-4-negative-events.ndjson. Rejection events currently do
not retain request IDs; rejection attribution uses sequential isolated windows
and matching boot ID, whereas valid/duplicate use exact correlation IDs.
Wi-Fi outage test explicitly deferred because it interrupts user's chat link.
Do not claim that test passed. Retained-command rejection has host coverage
only. No Phase 5 work started.

## Broker outage recovery - 2026-10-30

Broker was stopped by user. Read-only authenticated board HTTP status during
outage returned sensor=true, gesture=DOWN and fans OFF. User subsequently
confirmed gesture control worked while broker remained stopped. Agent started
broker without resetting board. Fresh ONLINE heartbeat collected at
06:41:35.325476Z retains boot_id 1a0ddf5589d035f12c52ce25, proving reconnect
in same board session. Heartbeat reports dropped_events=25, dropped_commands=0:
bounded offline queue overflow occurred; do not claim lossless event delivery.
Post-reconnect fan1 OFF command: 95dc0bf105f34df599df4b3801f2887b.
Application execution confirmed from collector: True.
Evidence: docs/examples/phase-4-broker-recovery.ndjson.
Remaining: explicit Web control and PIR operation during outage confirmation,
all six gesture mapping acceptance, Wi-Fi loss/recovery and physical negative
command tests. Phase 4 not yet fully accepted.

## User physical fan confirmation - 2026-10-30

User explicitly confirmed fan 1 physically switches ON/OFF via MQTT, then
reported success after the fan 2 ON/OFF instructions. Both fan control tests
are recorded as user-observed hardware results. Recent matching MQTT events
exported to docs/examples/phase-4-fan-command-events.ndjson (bounded history).
Broker outage/reconnection and complete gesture/Web/PIR acceptance remain
separate pending tests; user success reply is not evidence of outage recovery.
Phase 4 remains in progress.

## First confirmed physical MQTT command execution - 2026-10-30

After user changed Thonny RTC configuration, new boot
1a0ddf5589d035f12c52ce25 reported heartbeat device timestamp 06:35:31Z,
collected 06:35:31.682670Z (0.68s difference including transport/rounding).
Fan-1 OFF request 1d2fa98cffe9479dbdb048232316ee1a produced broker ACK,
state source=mqtt, fan_control source=mqtt actor=node-red on=false changed=false,
and command_executed collected 06:35:42.350562Z with matching correlation ID.
Evidence: docs/examples/phase-4-command-success.ndjson.
This verifies application command handling after ASCII validation fix on actual
board. Fan was already OFF; physical ON/OFF transition, full gesture acceptance,
and reconnect/fault tests remain pending. Phase 4 not complete.

## RTC root cause identified - 2026-10-30

Latest physical boot 17d9968adbc73bccb76f8245 publishes timestamps ~7 hours ahead
of UTC again. No further command sent. Read-only inspection of installed Thonny
configuration confirmed [ESP32] sync_time=True and local_rtc=True. Installed
mp_front.py labels these settings "Synchronize device's real time clock" and
"Use local time in real time clock". User must leave sync enabled and disable
local RTC in interpreter configuration, reconnect and rerun. Earlier advice
that manual stop/upload would preserve UTC was insufficient with this setting.
Firmware is designed for UTC; do not compensate by subtracting 7h in code.
command_policy.py ASCII fix still awaits successful physical command test.

## MicroPython command validation fix - 2026-10-30

User supplied hardware traceback: messages task stopped in command_policy.py
because this firmware has no str.isalnum(). This explains transport PUBACK
without application execution/rejection. Replaced isalnum with explicit ASCII
allowlist A-Z/a-z/0-9/hyphen/underscore; no TTL or authorization relaxation.
Added accepted/boundary/invalid/Unicode identifier regression cases.
Host suite: 47 passed in 0.91s. Modified esp32/command_policy.py and
tests/test_esp32_integration.py. Physical retest pending manual upload of only
command_policy.py, clearing cached command_policy/mqtt_bridge imports, and
restart. No automatic board upload/reset. Original hardware source unchanged.
User logs also show gesture UP setting fan1 GPIO7 HIGH and PIR light ON/OFF;
these are software output reports, not independent physical fan feedback.

## Physical command delivery check - 2026-10-30 06:28 UTC

New board boot 8c34f93f65a9a0ce22a44639 confirmed after user rerun.
Heartbeat collected 06:27:36.574Z with device timestamp 06:27:33Z (~3.6s gap).
Sent only fan-1 OFF, command_id 019d5a0aca4b4317b312990742de730b.
Broker PUBACK 0; gateway forward enqueued. Broker logs confirm subscription at
06:27:26Z and command delivery to esp32-s3-01 at 06:27:50Z with device PUBACK
(Mid 1 RC0). No matching application execution/rejection event observed in
collector during bounded polling. MQTT transport delivery is verified, but
application handling is unresolved. Request Thonny traceback/task exception
output; do not claim command executed or keep asking for RTC resets.

## Gateway recovery fix - 2026-10-30

After user set RTC again, collection minus device timestamp was about 7-8 seconds
(previous seven-hour offset resolved). Sent one fan-1 OFF request only:
781708402e874faca5a0ea8ae69de7a4, broker PUBACK 0 and gateway forward enqueued.
No command_executed or command_rejected was found in inspected recent events,
so execution and rejection are both unconfirmed.
Gateway logs exposed AttributeError on OFFLINE LWT device_timestamp=null. Fixed
collector/gateway.py to clear boot and accept offline without parsing timestamp;
ONLINE requires object payload, string timestamp and explicit timezone. Added
five regression cases. Host tests: 39 passed in 0.35s. Rebuilt and restarted only
command-gateway successfully. No board files uploaded or thresholds relaxed.
Next: UTC synchronization with minimal copy delay, then verify heartbeat and
retry OFF command with correlation evidence before ON/OFF hardware testing.



## First physical board MQTT evidence ? 2026-10-29

User uploaded integration as main.py (board previously only had boot.py) and ran it
manually after setting RTC. User log reports PAJ7620U2 READY, Web at 10.33.162.27,
and fan GPIO outputs OFF. Collector independently received matching boot ID
5637f5967980e2d27f2756c5, ONLINE heartbeats, state/health, PIR motion and light
events, simulated=false and validation_status=valid. Evidence saved in
docs/examples/phase-4-first-board-events.ndjson. This confirms board-to-broker-to-
collector delivery; physical fan rotation, all gestures, Web controls, MQTT
commands and recovery are not yet accepted.

Observed collection timestamps approximately 27 seconds later than device time.
This may include RTC offset and transport delay; resynchronize RTC before command
testing because board validation permits only 5 seconds future clock skew.
Do not relax validation to hide the discrepancy. Phase 4 remains in progress.



## LAN listener checkpoint ? 2026-10-29

User ran enable_esp32_lan.ps1 successfully. Read-only host inspection confirmed
both named firewall rules enabled (Inbound Allow and Block). Laptop Wi-Fi remains
10.33.162.2. Compose was started with all four overlays and MQTT_LAN_IP=10.33.162.2.
Docker confirms 10.33.162.2:8883 and 127.0.0.1:1884; broker and collector healthy,
five simulators and gateway running.

TLS tests now accept MQTT_TLS_TEST_HOST (default 127.0.0.1). Command:
```powershell
$env:MQTT_TLS_TEST_HOST = '10.33.162.2'
.\.venv\Scripts\python.exe -m pytest tests/test_mqtt_tls.py -q
```
Actual result: 4 passed in 0.24s (trusted TLS, wrong hostname, untrusted CA,
authenticated test publish and denied protected publish). These are laptop-origin
tests, not proof of ESP32 reachability or effective blocking from another host.
No board files uploaded, no firmware flashed, no authorized fan commands sent.
Next: user backs up board, uploads trial files using INSTALL.md, sets UTC RTC,
and reports Thonny output. Phase 4 hardware acceptance remains pending.

# Phase 4 — Chuẩn bị tích hợp, chờ hardware test

Ngày2026-10-29. **Không ghi nhận hoàn thành nghiệm thu Phase4**: code và kiểm thử host/TLS đã sẵn sàng, cần người dùng mở firewall có scope, upload thủ công và cung cấp kết quả phần cứng. Không bắt đầu Phase5.

## Evidence hiện có

- Người dùng xác nhận chạy source `smart_home_2fans_pir_gesture_fixed.py` trong Thonny, board IP10.33.162.27.
- Đọc HTTP GET `/status` từ board gốc (không gửi lệnh control) trả fans `[false,false]`, selected1, gesture NONE, sensor false, motion false, light false, light_mode auto, pir_warmup false. Không coi PAJ là đang hoạt động khi sensor false.
- Baseline source SHA256 `415BAC35405A22898AF87FC2BE778A217A819B72D252C6C1F2BEAB1B52C4E25F`; file gốc không sửa.
- Wi-Fi laptop10.33.162.2/24, network profile Public. Docker Desktop ban đầu tắt, đã khởi động lại.
- Bản tích hợp riêng giữ GPIO7/6, SDA8/SCL9, PIR4, đèn5; HIGH-confirm800ms, auto-off3s, rearm3000ms theo source hiện hành.
- Driver mqtt_as0.8.5 được vendor từ commit4dbce9ba8df169b1c1356deba14aec0bf7cde664, MIT. `LocalFriendlyClient` giữ Wi-Fi khi broker mất kết nối; runtime này chưa chạy trên firmware thật.

## Commands và kết quả thực tế

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe -m pip install -r scripts/requirements-phase4.txt
# Already performed; refuses to overwrite local config/certificates.
.\.venv\Scripts\python.exe scripts/prepare_esp32.py --server-ip 10.33.162.2
$dc = @('-f','infrastructure/docker-compose.yml','-f','infrastructure/compose.simulators.yml','-f','infrastructure/compose.collector.yml','-f','infrastructure/compose.esp32.yml')
docker compose @dc up -d --build --wait
.\.venv\Scripts\python.exe -m pytest tests/test_esp32_integration.py tests/test_mqtt_tls.py -q --tb=short
.\.venv\Scripts\python.exe scripts/esp32_command.py set_fan off --fan 1
```

Suite cuối cùng: **38 passed in0.29s**:

-34 host tests: validation TTL/boot/actor/type/retained/size, replay guard, gateway freshness/rate/actor binding, pin polarity độc lập, sáu gestures, PIR timing/manual, Web POST/token/IP và event schema tương thích collector.
-4 live TLS tests tại127.0.0.1:8883: valid chain/hostname/protocol, wrong hostname bị reject, untrusted CA bị reject, authenticated publish vào topic lab riêng và ACL deny protected command.

GPIO/I2C là mock. Không có test host nào chứng minh GPIO thật, cảm biến thật, latency hoặc MicroPython ssl API hoạt động. TLS live dùng CPython/Paho; chưa phải ESP32 TLS. CLI board command mới chỉ chạy dry-run, không gửi lệnh control thật.

Firewall script đã parse cú pháp PowerShell thành công, **chưa chạy**. Kiểm tra process `Administrator=False`; không có quyền thay đổi firewall từ phiên này. Listener TLS vẫn localhost-only; rule LAN phải do người dùng chạy Administrator theo [INSTALL](../esp32/INSTALL.md).

## Lỗi đã xử lý

Lần TLS đầu33 pass/2 fail do chứng chỉ thiếu Authority Key Identifier theo strict verification của Python3.14. Đã bổ sung Subject/Authority Key Identifier và KeyUsage cho CA/server, reissue bằng cùng private keys, cập nhật ca.der và restart broker. Không giảm verification flags, không dùng CERT_NONE. Sau đó suite35 tests đạt; thêm kiểm thử gateway và schema đưa suite cuối lên38 đạt.

## Secrets và vận hành

- Local `esp32/config.py` chứa cấu hình thật, Git ignored và giới hạn NTFS quyền user/SYSTEM. Config mẫu chỉ có placeholder. Không ghi lại Wi-Fi password/token vào docs.
- Broker private keys trong ignored `infrastructure/secrets/tls`; board chỉ nhận public ca.der và credential MQTT riêng.
- Command gateway mới dùng account command-gateway; CLI simulator Phase2 cùng identity sẽ tranh session. Dừng gateway trước khi chạy các CLI/test cũ dùng account đó.
- Không chạy live suites Phase1–3 khi test board MQTT thật: chúng dùng giả device identities và Compose cũ có thể đưa broker về cấu hình không TLS. Các suite Phase4 nêu trên không authenticate bằng account ESP32 và không publish command được phép tới board.
- HTTP local có token/IP allowlist nhưng chưa HTTPS; không dùng trên mạng không tin cậy. MQTT LAN dùng TLS verified.
- Chưa có NTP tự động, cần đặt RTC UTC thủ công; sau mất nguồn có thể cần đặt lại. Command từ chối khi clock/TTL sai. Queue/replay cache có giới hạn RAM, không hứa zero-loss hoặc replay prevention vô hạn.

## Gate còn chờ

1. Firewall LAN có scope và IP/certificate/config đúng.
2. Backup board, upload trial `lab_main.py` cùng modules qua Thonny; không ghi đè main.py gốc ở lần thử đầu.
3. RTC/CA/TLS, Web, gestures và PIR thực tế; xử lý PAJ sensor=false.
4. Command/state/heartbeat/source/correlation ở collector, thử disconnect/reconnect và lệnh invalid/duplicate.
5. Người dùng gửi kết quả phần cứng; chỉ sau đó mới nghiệm thu Phase4 và xin tiếp tục Phase5.
