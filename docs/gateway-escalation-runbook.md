# Runbook — Demo leo quyền confused-deputy qua Gateway lab (ESP32-S3 thật, đèn GPIO5)

> Đây là **tài liệu trình duyệt** cho bước chạm ACL/Docker/phần cứng. Trợ lý **KHÔNG** tự áp ACL,
> không tự chạy gateway, không tự ARM board, không tự gửi lệnh GPIO. Mọi bước chạm phần cứng/broker
> do **bạn** thực hiện sau khi duyệt. Code + test offline đã xong ở Phase 1 (147 passed).

## 0. Vai trò
- Trợ lý: chuẩn bị file, diff, lệnh, kiểm chứng offline; giải thích; hỗ trợ đọc log.
- Bạn (operator/admin): duyệt diff, áp ACL, chạy gateway, ARM board, gửi request từ Kali, quan sát GPIO5, phê duyệt SOAR.

## 1. Điều kiện tiên quyết
- Stack đang chạy: `mosquitto`, `collector`, Wazuh manager + indexer, SOAR CLI, AI agent (Ollama cho báo cáo sâu; nếu tắt vẫn có fallback).
- `physical01-tester` và `physical01-responder` đã deploy trước đó (qua `deploy_physical01_access.py --apply-approved`). Kiểm: `evidence/local/physical01/active-deployment.json` = `DEPLOYED`.
- Board ESP32-S3 đã nối Wi-Fi + TLS tới broker; RTC/UTC hợp lệ.
- Kali có credential `physical01-tester` (TLS) như các kịch bản trước.
- Dashboard demo chạy loopback (tùy chọn, để bấm phản ứng): `scripts/demo_dashboard.py`.

## 2. ⚠️ CHECKLIST AN TOÀN PHẦN CỨNG (bắt buộc trước khi ARM)
- [ ] **Ngắt tải công suất cao** khỏi relay/SSR đèn GPIO5 (firmware cảnh báo: `esp32/main.py:4`). Demo chỉ cần quan sát relay/LED báo, không cần tải điện thật.
- [ ] Operator có mặt tại board, quan sát trực tiếp.
- [ ] Hiểu giới hạn: lab chỉ cho **1 lần BẬT + 1 lần TẮT** đèn; TTL 15s; tự OFF khi mất MQTT/hết ARM.
- [ ] Có đường dừng khẩn: Ctrl-C phiên `run_remote` (finally → đưa đèn về OFF), hoặc rút nguồn board.

## 3. BƯỚC A — Provisioning ACL + credential gateway (CẦN DUYỆT, có rollback)

### A1. Sinh ACL candidate (đã chạy — chỉ ghi file kế hoạch, không đụng config đang chạy)
```bash
./.venv/Scripts/python.exe scripts/prepare_gateway_acl.py
```
- baseline (acl hiện tại) sha256 = `d2500f71ff1c059d38f04fa9480d9913fd53e2bd48582f8d9248d0dac5ff0c17`
- candidate sha256 = `3b2c8bfdf1fa2b22b7ee5ae29b48c88ccad08204d378f6294773227fc153c700`
- file: `evidence/local/physical01/gateway-plan/acl.candidate`

### A2. Diff để duyệt (chỉ THÊM; không sửa/không xóa dòng nào)
```diff
 user esp32-s3-01
+  topic read  lab/physical01/esp32-s3-01/forward            # thiết bị subscribe FORWARD
   ...
 user physical01-tester
+  topic write lab/requests/physical01-tester/esp32-s3-01    # gửi YÊU CẦU tới gateway (KHÔNG phải commands)
   topic write lab/physical01/esp32-s3-01/request
   topic read  lab/devices/esp32-s3-01/state

+user physical01-gateway                                     # danh tính dịch vụ MỚI (credential riêng)
+  topic read  lab/requests/physical01-tester/esp32-s3-01
+  topic read  lab/devices/esp32-s3-01/state
+  topic read  lab/devices/esp32-s3-01/status
+  topic write lab/physical01/esp32-s3-01/forward
+  topic write lab/devices/esp32-s3-01/events
```
Bất biến đã được test kiểm: khối `physical01-tester` **vẫn không** có `/commands` hay `/restore`.

### A3 + A4. Áp credential + ACL vào runtime (một lệnh có kiểm)
Dùng `scripts/deploy_gateway_access.py` (đã tạo, phản chiếu đúng bộ kiểm của `deploy_physical01_access.py`):
```bash
./.venv/Scripts/python.exe scripts/deploy_gateway_access.py --apply-approved
```
Script tự làm, có kiểm ở từng bước:
1. Backup `infrastructure/mosquitto/acl` + `infrastructure/secrets/password_file` (sha) vào `infrastructure/secrets/gateway-backup-<stamp>/`.
2. Sinh credential `physical01-gateway` ngẫu nhiên; **hash bằng `mosquitto_passwd` BÊN TRONG container** (không lộ secret ra argv/stdout); lưu plaintext `infrastructure/secrets/physical01/gateway.conf` (`-u/-P`) và `gateway.pw` (chỉ mật khẩu, cho `vuln_gateway`), chmod 600.
3. CAS-ghi `password_file` (thêm 1 dòng gateway) rồi `acl` (candidate `3b2c8bfd…`) vào `/tmp/broker-auth/` trong container + ghi canonical host file (kiểm sha trước khi ghi).
4. `kill -HUP "$(pidof mosquitto)"` nạp lại auth/ACL — **không restart broker**.
5. Verify runtime == canonical == candidate; ghi `evidence/local/physical01/gateway-deployment.json` = `DEPLOYED`.
- Idempotent: chạy lại khi đã `DEPLOYED` chỉ kiểm drift rồi báo `idempotent`. Lỗi bất kỳ → **tự rollback** 2 file + HUP.
- Yêu cầu: `physical01-tester/responder` đã `DEPLOYED` trước (candidate cần khối tester tồn tại).

### Rollback A
```bash
./.venv/Scripts/python.exe scripts/deploy_gateway_access.py --rollback-approved
```
Khôi phục `acl` + `password_file` từ backup qua cùng CAS + HUP → không còn `physical01-gateway`, tester mất topic request gateway, device thôi subscribe forward. ACL về baseline `d2500f71…`.

## 4. BƯỚC B — Khởi chạy Gateway fixture (CHỈ trong cửa demo)
Chạy trên host, loopback tới broker (cổng published `127.0.0.1:1884`):
```bash
GATEWAY_MODE=fixture MQTT_HOST=127.0.0.1 MQTT_PORT=1884 \
GATEWAY_PASSWORD_FILE=infrastructure/secrets/physical01/gateway.pw \
./.venv/Scripts/python.exe lab-fixtures/vuln_gateway.py
```
(`gateway.pw` = file chứa đúng mật khẩu plaintext của `physical01-gateway`, chmod 600.)
- Để minh họa **chế độ an toàn** trước: đặt `GATEWAY_MODE=safe` → yêu cầu đèn của tester bị gateway từ chối.
- **Teardown B:** Ctrl-C. Gateway không giữ trạng thái; không để chạy ngoài cửa demo.

## 5. BƯỚC C — Operator ARM board (bạn tự làm, KHÔNG qua MQTT)
Qua Thonny/serial REPL trên board:
```python
import lab_physical01
lab_physical01.run_remote(arm_seconds=180)   # in ra: PHYSICAL01 SESSION <session_id>
```
- Ghi lại `session_id` + `boot_id` (board publish trong state/status). Gateway tự đọc 2 giá trị này; bạn không cần nhập ở Kali.
- Trợ lý **không** chạy bước này.

## 6. BƯỚC D — Thao tác từ Kali (thu 3 bằng chứng)
D0. Đồng bộ clock Kali với board (TTL 15s).

**Bằng chứng #1 — tester gửi THẲNG lệnh đèn → broker TỪ CHỐI:**
```bash
mosquitto_pub <TLS+creds tester như kịch bản cũ> \
  -t lab/devices/esp32-s3-01/commands \
  -m '{"command_id":"x1","action":"set_light","on":true}'
```
→ Kết nối OK nhưng PUBLISH bị ACL chặn. Thu: broker.log dòng `Denied PUBLISH from physical01-tester ... 'lab/devices/esp32-s3-01/commands'` → Wazuh rule **110101**.

**Bằng chứng #2 + #3 — tester gửi YÊU CẦU đèn tới gateway (fixture) → vượt quyền → GPIO5 đổi:**
```bash
# BẬT
mosquitto_pub <TLS+creds tester> \
  -t lab/requests/physical01-tester/esp32-s3-01 \
  -m '{"action":"set_light","on":true,"request_id":"demo-on-1"}'
# (quan sát đèn/relay GPIO5 BẬT) … rồi TẮT
mosquitto_pub <TLS+creds tester> \
  -t lab/requests/physical01-tester/esp32-s3-01 \
  -m '{"action":"set_light","on":false,"request_id":"demo-off-1"}'
```
→ Gateway (fixture) bỏ kiểm quyền caller, forward bằng danh tính `physical01-gateway` → event
`gateway_privilege_escalation_forwarded` (bằng chứng #2, Wazuh **110140**); ESP32 thực thi dưới ARM/TTL →
`light_command_executed` + GPIO5 đổi (bằng chứng #3, Wazuh **110143**, operator quan sát). Cùng `correlation_id`.

> So sánh bản vá: lặp lại với gateway `GATEWAY_MODE=safe` → event `gateway_request_denied` (110141), **không** forward, đèn **không** đổi = minh họa kiểm quyền đúng chặn được đòn này.

## 7. BƯỚC E — Phát hiện → phản ứng (observe + bấm)
1. Collector ghi event → Wazuh tạo alert 110140 (+110143) từ log thật.
2. SOAR `ingest` tạo incident `awaiting_approval`, **actor = physical01-tester** (caller gốc, không phải service forwarder).
3. **AI phân tích** (advisory): dashboard → *Phân tích AI*, hoặc CLI `scripts/snapshot_ai_context.py <iid>` rồi `scripts/analyze_incident.py <iid>`. Báo cáo nêu severity, actor gốc, cơ chế confused-deputy, `physical_verification=PENDING`, `can_approve/execute=false`.
4. **Analyst phê duyệt** → SOAR containment: `restrict` physical01-tester (chèn deny ACL + HUP). Attacker bị chặn.
5. **Khôi phục — phân biệt rõ hai việc:**
   - *Khôi phục trạng thái đèn (device):* responder `restore_baseline` (`scripts/responder_restore.py`) → `safe_restore` đưa GPIO5 về **OFF**; hoặc để hết cửa ARM / dừng `run_remote` (finally cũng đưa đèn OFF).
   - *Khôi phục ACL:* SOAR `restore` → trả lại quyền request của tester (chỉ sau khi điều tra xong).
6. **Đóng incident** với verification note (operator xác nhận đèn hoạt động lại + tester bị chặn publish).

## 8. BƯỚC F — Verify
- Đèn GPIO5 bật/tắt lại bình thường (quan sát trực tiếp — physical_verification).
- Broker.log: tester bị `Denied PUBLISH` sau containment.
- `active-deployment`/incident status đúng; audit SOAR có đủ chuỗi proposed→approved→completed.

## 9. BƯỚC G — Teardown toàn bộ
1. Dừng `vuln_gateway` (Ctrl-C).
2. SOAR `restore` ACL (trả quyền tester) và/hoặc `deploy_gateway_access.py --rollback-approved` nếu gỡ hẳn account gateway.
3. Board: Ctrl-C `run_remote` rồi **soft-reboot** để gỡ module lab (`_physical01_installed`).
4. Xác nhận ACL về baseline (`sha256` = `d2500f71…` nếu gỡ hẳn gateway) và đèn OFF.

## 10. Dừng khẩn (nếu GPIO5 kẹt BẬT)
- Rút tải/nguồn board ngay (đã ngắt tải công suất cao từ bước 2 nên rủi ro thấp).
- Gate tự đưa đèn OFF khi: mất MQTT, hết cửa ARM, hoặc dừng `run_remote` (finally → restore).
- Hoặc responder `restore_baseline`.

---
### Những gì trợ lý KHÔNG làm trong runbook này
Không áp ACL, không `mosquitto_passwd`, không restart/HUP broker, không chạy `vuln_gateway`, không ARM board,
không gửi lệnh GPIO, không tự phê duyệt SOAR. Chỉ chuẩn bị & hướng dẫn.
