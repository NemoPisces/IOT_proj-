## Research document completed - 2026-10-30

User paused implementation to request detailed attack scenarios and response
playbooks as DOCX. Delivered 22-page Vietnamese handbook covering SC01-SC08,
5 response playbooks, capture verification, proposed Wazuh thresholds/rule,
approval/rollback, AI fallback, demonstration and evidence requirements.
Path: docs/deliverables/Hybrid_IoT_Attack_Scenarios_and_Response_Playbooks_VI.docx
Official sources S1-S10 were researched online. Actual Phase 4 evidence is
separated from unimplemented Suricata/Wazuh/SOAR/AI. No new attack execution,
no board upload and no Phase 5 deployment during this document task.
Builder and QA record: docs/document-build/.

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

## Network restored - 2026-10-30

Laptop Wi-Fi confirmed 10.33.162.2/24. Existing eight project containers running;
broker and collector healthy. TLS tests: 4 passed in 0.54s against LAN IP.
Collector received fresh physical board heartbeat at 06:19:19Z, boot ID
25cc88162375ac1b2ea06a16, sensor=true and gesture RIGHT in state.
Board timestamp was 13:19:17Z: approximately seven hours ahead of host UTC,
consistent with local time being labeled UTC. Cause not yet confirmed.
Need user to stop program, set UTC using rtc_snippet.py and execute main.py
without another soft reboot before MQTT command testing. No control sent.

## Resume check - 2026-10-30

User requested resuming Phase 4. Previous session: board MQTT telemetry verified;
user reported Web working after entering the local token. Full gesture/fan/PIR
acceptance, MQTT control and reconnect tests remain pending.
Current laptop Wi-Fi address is 192.168.1.17/24, different from configured
broker address 10.33.162.2 and previous board 10.33.162.27. Docker engine pipe
was unavailable at initial check. Requested Docker Desktop startup.
Awaiting user's network choice and current board IP before changing LAN bind,
board config or firewall. No board control commands or uploads performed.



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

# Checkpoint — tạm dừng theo yêu cầu người dùng

**Điểm tiếp tục mới2026-10-29:** Phase4 đã được người dùng cho phép; bản tích hợp riêng trong esp32/, verified-TLS listener localhost8883 và command gateway đã triển khai.38 host/TLS tests đạt. Chưa upload/reset/flash board. Chưa đổi firewall vì phiên không Administrator; user cần chạy script rồi bật MQTT_LAN_IP10.33.162.2. Board10.33.162.27 trả `/status` với sensor=false; phải test PAJ. Xem [INSTALL](../esp32/INSTALL.md), [Phase4 report](phase-4-verification.md). Bước tiếp: chờ hardware-test results, hỗ trợ lỗi nếu có; không tự chuyển Phase5. Không echo secrets người dùng đã gửi. Hash source gốc vẫn415BAC35405A22898AF87FC2BE778A217A819B72D252C6C1F2BEAB1B52C4E25F. Nội dung checkpoint cũ phía dưới chỉ là lịch sử.

**Cập nhật2026-10-28:** người dùng đã yêu cầu tiếp tục. Các mục còn lại của Phase3 bên dưới đã hoàn tất: example pair thực, báo cáo, regression18 tests, checklist và hướng dẫn. Unit chạy lại34/34 đạt; broker/collector healthy. Xem [báo cáo Phase3](phase-3-verification.md). Nội dung sau là checkpoint lịch sử, không phải việc còn tồn đọng. Điểm tiếp tục mới: chờ người dùng cho phép Phase4; không tự flash board.

Ngày: 2026-10-27. Người dùng yêu cầu tạm dừng do hết token, lưu tiến trình và chờ yêu cầu tiếp tục. **Không tự tiếp tục hoặc chuyển Phase 4.**

## Trạng thái

- Phase 0–2 đã hoàn thành, có báo cáo trong docs.
- Phase 3 đã có implementation collector và kiểm thử đạt, nhưng **chưa hoàn tất tài liệu/nghiệm thu và chưa báo hoàn thành phase**.
- Workspace `F:\iot\hybrid-iot-security`; Python host dùng `.venv\Scripts\python.exe`.
- Repo đã git init, chưa commit. Không commit secrets hoặc mã ESP32 có cấu hình Wi-Fi.
- Broker project ở localhost1884, broker lab khác ở1883; không tác động lab khác.

## Đã làm trong Phase 3

- `collector/{__init__,schema,storage,broker,monitor,main,healthcheck,inspect_events}.py`.
- `collector/Dockerfile`, `.dockerignore`, `requirements.txt`; Python3.11 base pin digest, Paho2.1.0.
- `infrastructure/compose.collector.yml`: read-only broker log volume, persistent collector_data, credential riêng, non-root UID1883, healthcheck.
- `scripts/prepare_collector.py`, `scripts/show_events.py`.
- `tests/test_collector_unit.py`, `tests/test_collector_live.py`, `tests/conftest.py`.
- `docs/phase-3-collector.md` đã viết hướng dẫn nhưng còn liên kết tới báo cáo/examples chưa tạo.
- Export password collector vào `infrastructure/secrets/collector_password`, ignored; không in password.

Collector nhận bốn suffix MQTT cho sáu device allowlist, chuẩn hóa topic identity và timestamps, redact sensitive keys, bounded payload/queue, NDJSON rotate5MiB ×6 files, fsync trước manual QoS1 ACK. MQTT session expiry3600s và reconnect. Đọc broker rejection/auth logs qua cursor inode/offset. Monitor local tạo timeout35s và plausible-range/inconsistent-power observations, không kết luận attack. Chưa có Wazuh/Suricata/SOAR.

## Kết quả test thực tế

- Unit ban đầu31 pass/1 fail do sort rotation bằng mtime bị trùng; sửa thứ tự backup .3/.2/.1/current.
- Unit sau cùng: **34 passed in 0.28s** (gồm manual ACK chỉ sau durable write và không ACK old connection generation).
- Live lần đầu6 pass/1 fail: test gửi command ngay sau container start trước khi subscription sẵn sàng. Sửa test đợi telemetry mới và xác minh command_executed theo correlation ID.
- Live sau cùng: **8 passed in 76.04s**. Bao gồm đủ năm simulator, malformed/identity/redaction, broker deny, anomaly/history, auth reject, recreate giữ log, broker reconnect, timeout/recovery.
- Image collector đã rebuild gồm sửa rotation và inspect_events. Thay đổi sau rebuild chỉ là test/docs; runtime container đã là bản hiện hành.
- Chưa chạy lại regression Phase1/2 với `tests/conftest.py` mới. Fixture này tạm stop collector trong các module live cũ để tránh chiếm identity, rồi restore.

## Trạng thái lúc tạm dừng

Lượt live test đã kết thúc bình thường, không còn test nền. Docker ps: broker và collector healthy, cả năm simulator Up; temperature vừa được cleanup khởi động lại. Không dừng Docker services vì người dùng chỉ yêu cầu tạm dừng công việc. Collector vẫn ghi log có rotation.

## Công việc còn lại khi được yêu cầu tiếp tục

1. Đọc checkpoint, kiểm tra trạng thái và source hiện tại; không làm lại implementation.
2. Tạo cặp input/output thực từ một event simulator và bản normalized khớp `device_event_id` trong `docs/examples/phase-3-input.json`, `phase-3-output.json`. Không bịa evidence; input simulated phải giữ nhãn simulated.
3. Tạo `docs/phase-3-verification.md` với các kết quả trên, giới hạn và ví dụ; kiểm tra CLI show_events và liên kết docs.
4. Cân nhắc chạy regression MQTT18 tests vì conftest mới thay đổi lifecycle. Không chạy tests song song hoặc mở subscriber dùng account collector khi service đang chạy.
5. Cập nhật README/checklist/deployment sang Phase3 sau khi hoàn tất các mục còn lại. Hiện checklist Phase3 vẫn chưa tick, README vẫn Phase2.
6. Kiểm tra hash ESP32 so với hash **đầu Phase3** bên dưới, chỉ báo quan sát. Không sửa hoặc flash.
7. Báo Phase3 bằng tiếng Việt theo format người dùng, dừng trước Phase4. Phase4 cần bản tích hợp riêng và kết quả hardware test của người dùng.

## Lệnh tham chiếu

```powershell
Set-Location F:\iot\hybrid-iot-security
$dc = @('-f', 'infrastructure/docker-compose.yml', '-f', 'infrastructure/compose.simulators.yml', '-f', 'infrastructure/compose.collector.yml')
docker compose @dc ps
.\.venv\Scripts\python.exe scripts/show_events.py --last 5
.\.venv\Scripts\python.exe -m pytest tests/test_collector_unit.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_collector_live.py -v --tb=short
```

Không chạy `subscribe_telemetry.py` hoặc `mqtt_client.py sub --user collector` khi service collector hoạt động: username được dùng làm client ID nên sẽ ngắt service. Dùng `show_events.py` đọc log qua Docker exec. Không mount Docker socket vào collector; Docker exec chỉ là công cụ người vận hành ở host.

## File phần cứng

Nguồn `F:\iot\smart_home_2fans_pir_gesture_fixed.py`. Hash đầu Phase3: `415BAC35405A22898AF87FC2BE778A217A819B72D252C6C1F2BEAB1B52C4E25F`, khác baseline Phase2 vì file ngoài repo đã thay đổi giữa các phase. Agent không chỉnh sửa file. Phải đọc lại bản hiện hành ở Phase4, giữ quạt GPIO7/6, PAJ GPIO8/9, PIR GPIO4 và đèn GPIO5 theo baseline đã biết, đối chiếu source thật trước tích hợp.
