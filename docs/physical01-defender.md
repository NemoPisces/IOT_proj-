# SC-PHYSICAL-01 — Runbook demo tự chạy (attacker → Wazuh → AI → SOAR)

Bạn tự gõ từng lệnh và tự ra quyết định. 3 vai tách bạch:
- **ATTACKER** — gõ trên **Kali**.
- **DEFENDER** (điều tra + quyết định) — gõ trên **laptop** (PowerShell, trong `F:\iot\hybrid-iot-security`), xem Wazuh trên trình duyệt.
- **TARGET** — board ESP32 (chỉ cần arm trước).

Nguyên tắc: Defender độc lập; mọi phản ứng của SOAR cần **bạn (analyst) duyệt**; log là bằng chứng mức lệnh, hiệu ứng vật lý (đèn) do bạn quan sát.

Điều kiện trước: Docker (broker, collector, gateway, Wazuh) đang chạy; laptop và board cùng mạng; broker bind `10.34.239.2:8883` (đổi mạng thì phải trỏ lại — xem cuối trang).

---

## Bước 0 — Arm board  *(khâu serial, cần hỗ trợ)*
Arm nạp qua serial (reset board + đặt RTC + chạy `run_remote` với web tắt). Gõ tay trong Thonny dễ lỗi (cổng 80 / event loop / trùng client MQTT), nên **nhờ AI arm** rồi AI báo `session_id`. Nếu tự làm trong Thonny:
1. Ctrl-D (soft reboot) → chờ `WEB UI READY` → Ctrl-C về `>>>`.
2. Dán:
   ```python
   import main, asyncio
   asyncio.new_event_loop()
   async def _no_web(*a,**k):
       class _S:
           def close(self): pass
       return _S()
   main.asyncio.start_server=_no_web
   import lab_physical01
   lab_physical01.run_remote()
   ```
   Thấy `PHYSICAL01 SESSION <hex>` là arm xong. **Có 180 giây** để publish.

---

## Bước 1 — ATTACKER tấn công (Kali)
Chọn 1 trong 2 hành động: `suppress_light` (vô hiệu hóa đèn) hoặc `invert_near_far` (đảo NEAR/FAR).
```bash
cd ~/iot-lab
XDG_CONFIG_HOME=$HOME/iot-lab mosquitto_sub --cafile ca.crt -h iot-broker.lab -p 8883 -i physical01-kali-01 -t lab/devices/esp32-s3-01/state -C 1 -W 10 > state.json
TS=$(python3 -c 'import json;print(json.load(open("state.json"))["device_timestamp"])')
sudo date -u -s "@$(( $(date -u -d "$TS" +%s) + 3 ))"
python3 physical01_request.py --state state.json --output request.json --action suppress_light
XDG_CONFIG_HOME=$HOME/iot-lab mosquitto_pub --cafile ca.crt -h iot-broker.lab -p 8883 -i physical01-kali-01 -t lab/physical01/esp32-s3-01/request -f request.json && echo PUBLISHED
```
Phải thấy JSON `request_id` rồi `PUBLISHED`. Vẫy tay trước PIR → đèn không sáng (tùy chọn).
Ghi chú: `sudo date ... +3` đồng bộ đồng hồ Kali theo board (lệch >30s thì builder báo `fresh_device_state_required`). Chậm quá 180s thì arm hết hạn (`local_admin_arm_required`) — arm lại.

---

## Bước 2 — DEFENDER: Wazuh phát hiện (laptop)
**Dashboard (trực quan):** trình duyệt `https://localhost:8443`, user `admin`, mật khẩu ở `infrastructure\wazuh\local\credentials.json` (khóa `admin`). Vào **Discover** → lọc `rule.id: 110130` (hoặc 110131/110132). Thấy alert "SC-PHYSICAL-01 ... request accepted", level 9.

**CLI (nhanh):**
```
.\.venv\Scripts\python.exe -m soar sync
.\.venv\Scripts\python.exe -m soar list
```
Tìm dòng `rule=110130  actor=physical01-tester  eligible=1  status=awaiting_approval` → copy `id` (gọi là `<INC>`). (Các incident 110108 `review_required` là thiết bị OFFLINE do reset — bỏ qua.)

Xem chi tiết + timeline:
```
.\.venv\Scripts\python.exe -m soar show <INC>
```

---

## Bước 3 — DEFENDER: AI phân tích (read-only)
```
.\.venv\Scripts\python.exe scripts\analyze_incident.py <INC>
```
Nó in đường dẫn 2 file trong `evidence\local\ai\reports\`; mở file `.md` để đọc `summary`, `suspected_causes`, `recommended_actions`, `confidence` (`malicious_intent: undetermined`). AI chỉ tư vấn (`can_execute=false`).
Muốn AI dùng mô hình thật thay vì fallback: chạy `scripts\start_ai_portable.ps1` trước (model `qwen3:1.7b`).

---

## Bước 4 — DEFENDER tự quyết định
Bạn đọc bằng chứng (Wazuh + AI) rồi quyết. Nếu chọn **chặn attacker**:
```
.\.venv\Scripts\python.exe -m soar approve <INC> --action restrict --confirm-target physical01-tester --reason "Reviewed physical01 evidence"
```
Lệnh in ra `approval_file`. Dùng đúng đường dẫn đó:
```
.\.venv\Scripts\python.exe -m soar execute <INC> --action restrict --approval-file "<approval_file>"
```
Kết quả `contained_pending_verification`. SOAR chèn `topic deny #` vào ACL của `physical01-tester` và HUP broker.

**Xác minh (Kali) — attacker giờ bị chặn:**
```bash
XDG_CONFIG_HOME=$HOME/iot-lab mosquitto_pub -d --cafile ca.crt -h iot-broker.lab -p 8883 -i physical01-kali-01 -t lab/physical01/esp32-s3-01/request -m '{"x":1}'
```
Trên laptop, xem broker từ chối:
```
docker logs --since 60s hybrid-iot-security-mosquitto-1 2>&1 | findstr "Denied"
```
Thấy `Denied PUBLISH from physical01-kali-01 ... /request` là containment thành công.

---

## Bước 5 — Khôi phục đèn + đóng + reset

**(a) Khôi phục đèn** (tài khoản responder, phía Defender)  *(khâu session, cần hỗ trợ dựng lệnh)*: publish `restore_baseline` qua `physical01-responder` với đúng `session_id`/`boot_id` hiện tại (lấy từ state). Nhờ AI dựng lệnh hoặc dùng mẫu: đọc `session_id`,`boot_id` từ state mới nhất, tạo JSON `{scenario_id,session_id,boot_id,request_id,issued_at_epoch,ttl_seconds:30,action:"restore_baseline"}`, rồi `docker exec hybrid-iot-security-mosquitto-1 mosquitto_pub -h 127.0.0.1 -p 1883 -i physical01-responder -u physical01-responder -P <pass ở infrastructure/secrets/physical01/responder.conf> -t lab/physical01/esp32-s3-01/restore -m <JSON>`. Xong: state `light_suppressed=false`.

**(b) Roll back ACL (trả quyền attacker) + đóng incident** — cũng là reset cho lần sau:
```
.\.venv\Scripts\python.exe -m soar approve <INC> --action restore --confirm-target physical01-tester --reason "Threat handled; reset lab"
.\.venv\Scripts\python.exe -m soar execute <INC> --action restore --approval-file "<approval_file_restore>"
.\.venv\Scripts\python.exe -m soar close <INC> --verification-note "Attacker ACL contained then rolled back; device restored; operator observed light"
```

**(c) Reset board:** soft reboot (Ctrl-D trong Thonny) để về `main.py` chuẩn. Lần demo sau bắt đầu lại từ Bước 0.

---

## Nếu đổi mạng (IP laptop khác)
Board/firewall/broker gắn IP cố định. Khi IP Wi-Fi laptop đổi: phải trỏ lại `esp32/config.py` (MQTT_HOST, WEB_ALLOWED_CLIENTS), rule firewall `HybridIoT-ESP32-MQTT-TLS*`, và bind broker (`MQTT_LAN_IP=<ip> docker compose ... up -d --no-deps --force-recreate mosquitto`). Cert verify theo hostname `iot-broker.lab` nên không cần cấp lại; Kali chỉ cần `/etc/hosts`: `<ip> iot-broker.lab`. Khâu này nhờ AI làm cho chắc.

## Tham chiếu nhanh
- Rule Wazuh: 110130 (request accepted, trigger containment), 110131 (light suppressed), 110132 (mapping changed), 110133 (rejected), 110134 (recovery failed), 110135 (restored).
- SOAR: `soar/engine.py` (RULES, ingest actor cho 110130), `soar/broker_policy.py` (TARGETS có physical01-tester).
- AI: `ai-agent/ai_agent/{context,analysis}.py` (rule 110130, quan sát trung lập).
- Test offline: `.\.venv\Scripts\python.exe -m pytest tests/test_soar.py tests/test_ai_agent.py -q`.
