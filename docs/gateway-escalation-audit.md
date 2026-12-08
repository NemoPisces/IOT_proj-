# Phase 0 — Báo cáo AUDIT (chỉ đọc) + Kiến trúc đề xuất

> Trạng thái: **AUDIT XONG — chưa thay đổi gì.** Dừng chờ duyệt kiến trúc trước khi đụng ACL/Docker/phần cứng.
> Phạm vi: chỉ kịch bản leo quyền qua Gateway lab cho ESP32-S3 thật (tester fan-only → đèn GPIO5).

## A. Nguồn đã đọc
`infrastructure/mosquitto/acl`, `collector/gateway.py`, `collector/main.py`, `collector/schema.py`,
`collector/broker.py`, `esp32/command_policy.py`, `esp32/mqtt_bridge.py`, `esp32/physical01_policy.py`,
`esp32/physical01_bridge.py`, `esp32/lab_physical01.py`, `esp32/main.py`, `detections/wazuh/hybrid_iot_rules.xml`,
`soar/engine.py` + `soar/broker_policy.py`, `ai-agent/ai_agent/context.py`. Không giả định thành phần nào đang chạy live.

## B. Trả lời 5 câu hỏi audit

**1. ACL hiện cấp gì cho `physical01-tester`** (`infrastructure/mosquitto/acl:78`):
```
user physical01-tester
topic write lab/physical01/esp32-s3-01/request
topic read  lab/devices/esp32-s3-01/state
```
→ KHÔNG có write `commands`/`restore`, KHÔNG có topic quạt riêng.
→ **Phát hiện quan trọng (lệch so với giả định của spec):** hệ hiện tại **chưa có** khái niệm "tester điều khiển quạt".
Đường duy nhất tester có hôm nay là `lab/physical01/.../request` với action `suppress_light`/`invert_near_far`,
đi **thẳng** tới ESP32 (không qua Gateway), và đã bị ARM/session/TTL chặn. "Tester chỉ được quạt" là một
**chính sách mức Gateway cần tạo mới**, không phải trạng thái ACL hiện có.

**2. Gateway nào là điểm confused-deputy:**
- `collector/gateway.py` (`command-gateway`) **đã là confused-deputy về thiết kế**: nhận request → forward sang
  `lab/devices/esp32-s3-01/commands`, **gán cứng `actor_id="node-red"`, không kiểm người gọi, không giới hạn action**
  (`gateway.py:94-96`). NHƯNG chỉ subscribe `lab/requests/node-red/esp32-s3-01`, mà ACL chỉ cho `node-red` ghi → tester không chạm tới.
- Đường lệnh thiết bị này **KHÔNG ARM-gated** và `command_policy.validate` **bắt buộc `actor_id=="node-red"**
  (`command_policy.py:24`). Dùng nó cho đèn = điều khiển relay thật không cổng ARM → **không an toàn, loại bỏ.**
- → **Đề xuất:** KHÔNG tái dùng đường command production. Dựng **Gateway lab riêng** (2 chế độ), forward vào
  **đường lab `physical01_policy.Gate`** — là đường DUY NHẤT có ARM/session/boot/TTL/action-budget (`physical01_policy.py:46-103`).

**3. Danh tính dịch vụ Gateway dùng để phát lệnh:**
- Production: `command-gateway` (ACL `write lab/devices/esp32-s3-01/commands`, `acl:59`).
- Cho đường lab: Gateway lab cần một danh tính dịch vụ có ACL ghi vào topic request lab mà ESP32 Gate đọc. Hiện
  `physical01_policy.ROLES` chỉ map `REQUEST→physical01-tester`, `RESTORE→physical01-responder`. Cần thêm một
  topic/vai trò "gateway-forwarded" (chi tiết ở mục C) — đây là thay đổi ACL phải trình diff & duyệt.

**4. Bảo đảm tester chỉ có quyền fan ở policy ban đầu:**
- Broker ACL là **mức topic**, không diễn tả được "chỉ action set_fan". Vì vậy "fan-only" phải được **thực thi ở
  tầng policy của Gateway**: bảng `caller → allowed_actions` (`physical01-tester → {set_fan}`); yêu cầu đèn → **từ chối**.
- Chế độ **fixture** cố ý **bỏ** kiểm này (confused deputy) → forward đèn bằng danh tính dịch vụ.
- Broker ACL vẫn chặn tester ghi thẳng `commands`/`restore` (bằng chứng #1 vẫn có giá trị độc lập).

**5. Bằng chứng gắn actor gốc với yêu cầu tới ESP32 (điểm khó nhất):**
- Giống confused-deputy thật, Gateway forward bằng **danh tính dịch vụ** → ở phía thiết bị, actor là *dịch vụ*,
  **danh tính người gọi bị mất**. Nên không thể dựa vào actor tại ESP32.
- Cách gắn: **Gateway phải tự phát một event quyết định** chứa `actor_origin=physical01-tester`
  (suy từ ACL topic nguồn, KHÔNG từ payload), `requested_action`, `gateway_mode`, `gateway_decision`,
  `forwarded_service_identity`, `scenario_id`, `run_id`, `correlation_id`. Event thực thi của ESP32 mang **cùng
  `correlation_id`** → Wazuh/SOAR/AI tương quan theo đó.
- **Rào kỹ thuật phát hiện khi audit:** `collector/schema.normalize` **chỉ** nhận topic `lab/devices/<dev>/{telemetry,events,state,status}`
  (`schema.py:56`); traffic topic request **không** được collector thu. Event quyết định của `collector/gateway.py`
  hiện chỉ `print` stdout, **không vào `events.ndjson`**, nên Wazuh không thấy. ⇒ Muốn bằng chứng #2 vào pipeline,
  Gateway lab phải **publish event quyết định lên một topic device-namespace** mà collector thu (cần ACL) — xem mục C.
- Bằng chứng #1 (tester ghi thẳng `commands` bị từ chối) ĐÃ có đường sẵn: broker log → `normalize_broker` →
  `mqtt_publish_denied` + actor_id + topic (`broker.py:6-13`) → Wazuh rule **110101** (level 7).

## C. Kiến trúc đề xuất (chờ duyệt — CHƯA áp dụng)

### C1. ESP32 — thêm action lab `set_light` vào Gate (module lab tách biệt, KHÔNG sửa main.py)
- Trong `physical01_policy.Gate.apply`: thêm nhánh `action == 'set_light'` trên topic request lab, **chỉ** khi
  `armed` + đúng `session_id`/`boot_id` + TTL ngắn + trong cửa ARM. Thêm **action-budget cứng: tối đa 1 lần ON + 1 lần OFF**,
  không nhận lệnh lặp (replay theo `request_id` đã có ở `seen`).
- Thực thi: gọi `app.set_light(on)` thật (GPIO5) qua wrapper trong `lab_physical01.install` — thêm một đường
  `routed_light` cho lệnh lab hợp lệ (phân biệt với `suppress_light`). **Tuyệt đối không** mở `set_fan`/`set_all`/
  arbitrary GPIO qua đường lab.
- MQTT-disconnect / hết ARM / quá TTL / chưa ARM / retained → không đổi GPIO (đã có trong `Gate`/`Mapping`).

### C2. Gateway lab (tiến trình RIÊNG, ví dụ `lab-fixtures/vuln_gateway.py` — KHÔNG sửa `collector/gateway.py`)
- Đọc **request của tester** (topic tester đang có quyền ghi). Hai chế độ:
  - **safe**: `physical01-tester → {set_fan}`. Yêu cầu `set_light` → **từ chối**, phát event `gateway_request_denied`.
  - **fixture** (cố ý lỗi): bỏ kiểm per-caller → forward `set_light` bằng danh tính dịch vụ, phát event
    `gateway_privilege_escalation_forwarded`.
- Mọi event quyết định publish lên **topic device-namespace** để collector thu (cần ACL cho danh tính Gateway).
- Forward tới ESP32 bằng cách publish request lab đã ký danh tính dịch vụ vào topic Gate đọc.

### C3. Collector / Wazuh / SOAR / AI (bổ sung, không phá cái cũ)
- Collector: không đổi normalize (giữ allowlist); Gateway đưa evidence qua device-namespace như trên.
- Wazuh: thêm rule leo-quyền **chỉ** fire khi có **cả** event `gateway_privilege_escalation_forwarded` **và** event
  ESP32 xác nhận `set_light` executed cùng `correlation_id`. Request bị từ chối (safe-mode / ACL deny) **không** được
  tính là escalation thành công (map sang rule access_denied mức thấp).
- SOAR: thêm event_type mới vào `RULES`; `ingest` gắn actor = `physical01-tester` **chỉ** theo điều kiện chặt
  (source=device, device_source, identity_basis, action, test_fixture≠true). Containment chỉ nhắm `physical01-tester`
  (đã nằm trong `broker_policy.TARGETS`); recovery phân biệt **khôi phục ACL** vs **khôi phục trạng thái đèn**.
- AI: dùng context chỉ đọc, trích `correlation_id`/event IDs, `advisory_only`, `can_approve=false`, `can_execute=false` (giữ nguyên).

## D. Thay đổi cần DUYỆT trước khi chạm ACL/Docker/phần cứng (sẽ trình diff chính xác ở bước gate)
1. **ACL**: (a) danh tính dịch vụ Gateway lab + quyền ghi topic forward-request của Gate; (b) quyền cho Gateway ghi
   topic device-namespace chứa evidence; (c) (tuỳ chọn) topic request "fan" cho tester nếu muốn baseline fan chạy thật.
   → Tất cả **thêm mới, gỡ được**; không sửa dòng hiện có, không nới quyền tester ghi commands/restore.
2. **Docker/Broker**: thêm service Gateway lab (chạy fixture mode chỉ trong cửa demo). KHÔNG restart broker tự động.
3. **ESP32**: nạp module lab qua `run_remote` (local arm thủ công) — KHÔNG sửa `main.py`/GPIO/firmware, KHÔNG tự ARM, KHÔNG tự nạp.

## E. Rủi ro & rollback
- Rủi ro điện: `set_light` lab đóng/mở relay GPIO5 thật → chỉ chạy khi operator có mặt + **ngắt tải công suất cao**
  (`main.py:4`) + quan sát. Giới hạn 1 ON/1 OFF, TTL ngắn, action-budget, auto-restore khi mất MQTT/hết ARM.
- Rollback: dừng tiến trình Gateway lab; gỡ các dòng ACL thêm mới (HUP broker); incident/ACL khôi phục qua SOAR có audit;
  ESP32 soft-reboot để gỡ module lab. Mọi thay đổi additive.
- NOT_RUN: chưa kiểm phần cứng → không tuyên bố GPIO/đèn đã hoạt động cho tới khi chạy thật có quan sát.

## F. Trạng thái hiện tại các thành phần (chỉ từ source, chưa xác minh live)
- Đường lab physical01 (suppress/invert) + detection 110130–110135 + SOAR 110130 + AI context: **có trong source**, chưa xác minh đang chạy.
- Action `set_light` lab, Gateway lab 2 chế độ, rule leo-quyền tương quan, SOAR event_type mới: **CHƯA tồn tại** — cần implement (Phase 1 offline).
