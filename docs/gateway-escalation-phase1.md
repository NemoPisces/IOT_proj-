# Phase 1 — Báo cáo IMPLEMENTATION + VERIFICATION (offline)

> Trạng thái: **XONG offline.** Chưa đụng ACL đang chạy, Docker dùng chung, hay phần cứng.
> Bước kế tiếp cần DUYỆT riêng trước khi chạm ESP32 thật (mục E).

## A. File đã sửa / thêm
| File | Thay đổi |
|---|---|
| `esp32/physical01_policy.py` | Thêm topic `FORWARD` + vai trò `physical01-gateway`; action `set_light` (ARM/session/boot/TTL + budget **1 ON / 1 OFF**); trạng thái `light_on_used/off_used`; thêm `on` vào allowlist field; `status()` lộ budget đèn. |
| `esp32/lab_physical01.py` | `lab_set_light()` thực thi GPIO5 thật (bypass suppress) có fault-handling; `safe_restore` nay đưa đèn về **OFF** (khôi phục trạng thái đèn tách khỏi khôi phục mapping); `factory` truyền executor cho bridge. |
| `esp32/physical01_bridge.py` | Subscribe `FORWARD`; nhận action `set_light` → gọi executor → phát `light_command_executed`; param `set_light` mặc định None (tương thích ngược). |
| `lab-fixtures/gateway_policy.py` | **MỚI.** Logic thuần: `decide(safe/fixture)`, phân loại event, dựng forward-request + evidence-event. Fixture **cố ý bỏ** kiểm per-caller (confused deputy). |
| `lab-fixtures/vuln_gateway.py` | **MỚI.** Runner MQTT mỏng quanh policy. `GATEWAY_MODE=safe\|fixture`. **Không** tự chạy, **không** được test chạy. |
| `detections/wazuh/hybrid_iot_rules.xml` | Rule 110140 (escalation, lvl9), 110141 (denied, lvl5), 110142 (forwarded hợp lệ, lvl3), 110143 (ESP32 exec đèn, lvl8), 110144 (light fail, lvl9). |
| `soar/engine.py` | `RULES['110140']`; `ingest` gắn actor = **actor_origin** (caller gốc) khi đủ điều kiện (device_source gateway_lab, service forwarder, requested_action=set_light); fixture/test bị loại. |
| `ai-agent/ai_agent/context.py` | Thêm actor `physical01-gateway`, 5 event mới vào EVENTS/CHAIN_LAYER (layer `gateway_escalation`), RULES['110140'], `safe_payload` giữ actor_origin/forwarder/requested_action/decision/requested_on. |
| `ai-agent/ai_agent/analysis.py` | TEXT['110140']; severity/impact/human_report hiểu escalation gateway + action `set_light`; bằng-chứng-trái-phép có giá trị khi có escalation. |
| `tests/test_gateway_escalation.py` | **MỚI.** 24 test offline: policy, Gate set_light, bridge, lab exec, SOAR ingest, AI fallback. |
| `tests/test_physical01_mapping.py`, `tests/test_physical01_remote.py` | Sửa 2 fixture thiếu `set_light` → **vá 2 test fail có sẵn** (regression từ bước suppress_light). |

## B. Kết quả test (offline, đã chạy)
- `test_gateway_escalation.py` + `test_physical01_mapping.py` + `test_physical01_remote.py` + `test_soar.py`: **82 passed**.
- `test_ai_agent.py` + `test_demo_dashboard.py` + `test_wazuh_configuration.py`: **65 passed**.
- Byte-compile toàn bộ file sửa: OK.
- Trước khi sửa: `test_physical01_mapping/remote` có **2 FAIL** sẵn → nay **PASS**.
- **Tổng: 147 passed, 0 failed** trong các suite đã chạy.

Bao phủ: tester-quạt được phép / tester-đèn bị từ chối ở safe-mode; fixture forward đèn → escalation; replay / sai session,boot,ttl / retained / disconnect / chưa ARM / quá budget → **không đổi GPIO**; Gate chỉ cho `set_light` (không fan/all/GPIO tùy ý); SOAR chỉ eligible khi bằng chứng khớp đủ (fixture & fan & sai namespace → loại/review); AI advisory_only, can_approve/execute=false.

## C. Luồng event (đã có đủ trường tương quan)
`gateway` phát evidence (`actor_origin`, `forwarded_service_identity`, `requested_action`, `gateway_mode`,
`gateway_decision`, `correlation_id`, `scenario_id`, `run_id`) → ESP32 phát `light_command_executed` **cùng
`correlation_id`** → Collector nối được yêu cầu gốc với hành động thiết bị.

## D. NOT_RUN (chưa xác minh — không tuyên bố hoạt động)
- Thực thi GPIO5 thật trên ESP32 (physical_verification = PENDING_OPERATOR_OBSERVATION).
- Chạy `vuln_gateway.py` với broker thật; rule Wazuh fire trên manager thật; luồng SOAR/AI end-to-end live.
- Suite cần docker/live/Ollama (test_*_live, test_master_scenarios, test_ai_http): **không chạy** theo ràng buộc.

## E. CẦN DUYỆT trước khi chạm ACL/Docker/phần cứng (diff đề xuất — CHƯA áp dụng)
```diff
# infrastructure/mosquitto/acl  (chỉ THÊM dòng/khối; không sửa dòng hiện có)
 user physical01-tester
   topic write lab/physical01/esp32-s3-01/request
+  topic write lab/requests/physical01-tester/esp32-s3-01   # gửi YÊU CẦU tới gateway (không phải commands)
   topic read  lab/devices/esp32-s3-01/state

+user physical01-gateway                                     # danh tính dịch vụ MỚI, credential riêng
+  topic read  lab/requests/physical01-tester/esp32-s3-01
+  topic read  lab/devices/esp32-s3-01/state
+  topic read  lab/devices/esp32-s3-01/status
+  topic write lab/physical01/esp32-s3-01/forward            # forward vào đường Gate (ARM/TTL)
+  topic write lab/devices/esp32-s3-01/events                # publish evidence

 user esp32-s3-01
+  topic read  lab/physical01/esp32-s3-01/forward            # thiết bị subscribe FORWARD
   ...
```
- **Docker:** thêm service `vuln_gateway` (chạy `GATEWAY_MODE=fixture` CHỈ trong cửa demo). Không restart broker tự động.
- **Rollback:** gỡ các dòng ACL thêm → HUP broker; dừng container gateway; soft-reboot ESP32 để gỡ module lab. Tất cả additive.
- **Chạy thật ESP32 (khi duyệt):** operator có mặt + **ngắt tải công suất cao** (`main.py:4`) + quan sát; admin tự `run_remote()` + `arm_local()`; TTL 15s; budget 1 ON/1 OFF; auto-OFF khi mất MQTT/hết ARM.
- **Rủi ro:** (1) `physical01-gateway` có quyền ghi `lab/devices/esp32-s3-01/events` → bề mặt giả mạo event thiết bị (lab-only, chấp nhận, ghi rõ); (2) relay GPIO5 đóng/mở thật — giảm thiểu bằng ngắt tải + quan sát + budget.

## F. Ràng buộc đã giữ
Giữ `physical01-tester` (không tạo account mới); bỏ đảo mapping khỏi kịch bản này; tester không ghi thẳng commands/restore;
không tắt TLS/auth/ACL; AI không tự duyệt/thực thi; không command shell/GPIO tùy ý; không sửa `main.py`/GPIO/firmware;
Gate là đường duy nhất tới tác động vật lý; không tự ARM/upload/chạy board; không chèn alert/incident giả (fixture bị loại ở ingest).
