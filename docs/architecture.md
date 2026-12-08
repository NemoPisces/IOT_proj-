# Kiến trúc đề xuất — chưa triển khai

Baseline mới có PIR GPIO4, đèn GPIO5 và device ID esp32-s3-01. Phase 4 giữ cả motion/light và auto/manual. PIR thật khác motion-01 giả lập; vẫn triển khai đủ năm simulator. Tên esp32-fans-01 bên dưới là đề xuất cũ.

## Luồng logic

```mermaid
flowchart LR
  ESP[ESP32-S3: gesture + local HTTP] <-->|MQTT authenticated| MQ[Mosquitto + topic ACL]
  SIM[5 Python simulators] <-->|MQTT authenticated| MQ
  UI[Node-RED dashboard] <-->|Authorized request and telemetry| MQ
  MQ --> COL[Collector and command gateway]
  COL -->|Validated device commands| MQ
  COL --> APP[Rotated NDJSON application events]
  MQ --> BROKER[Broker security logs]
  NET[Verified Linux capture interface] --> IDS[Suricata]
  IDS --> EVE[EVE JSON]
  APP --> AG[Wazuh agent log ingestion]
  BROKER --> AG
  EVE --> AG
  AG --> W[Wazuh manager + indexer + dashboard]
  W -->|Validated alerts| SOAR[SOAR incident store and playbooks]
  SOAR --> AI[Deterministic analysis or optional local model]
  AI -->|Advice only| SOAR
  SOAR --> APPROVAL[Approval and allowlisted identity action]
  APPROVAL -->|Scoped revoke or restore| MQ
  SOAR --> AUDIT[Append-only audit events + incident timeline]
  AUDIT --> AG
```

`Collector and command gateway` dự kiến cùng codebase Python để giảm số service: collector phát triển Phase 3, gateway kích hoạt khi tích hợp MQTT command ở Phase 4. Cần hai credentials riêng và phân tách chức năng; read-only collector không tự có quyền điều khiển. Không mount Docker socket cho collector, Node-RED, SOAR hoặc AI.

## Danh tính và lệnh

MQTT subscriber không nhận được username đã xác thực của publisher. Vì vậy **không tin `actor` hoặc `device_id` do payload tự khai báo** để khóa tài khoản. ACL ràng buộc từng username với đường topic riêng. Device ID chuẩn lấy từ topic đã được kiểm tra, giữ payload ID như dữ liệu cần đối chiếu.

Kế hoạch topic:

| Topic | Writer | Reader | Retain |
|---|---|---|---|
| `lab/devices/<device_id>/telemetry` | Chỉ thiết bị tương ứng | Collector, dashboard | No |
| `lab/devices/<device_id>/events` | Chỉ thiết bị tương ứng | Collector, dashboard | No |
| `lab/devices/<device_id>/state` | Chỉ thiết bị tương ứng | Collector, dashboard | Yes, có timestamp |
| `lab/devices/<device_id>/status` | Thiết bị/LWT tương ứng | Collector, dashboard | Yes |
| `lab/requests/<actor_id>/<device_id>` | Chỉ actor tương ứng | Gateway | No |
| `lab/devices/<device_id>/commands` | Chỉ gateway được cấp quyền | Chỉ thiết bị tương ứng | No |

Username, client ID và device ID riêng cho `temperature-01`, `door-01`, `motion-01`, `plug-01`, `smoke-01`, `esp32-fans-01`; danh tính riêng cho Node-RED, collector, gateway và các test client. Không chia sẻ password. MQTT username/password + TLS ở kết nối LAN; listener localhost lab dùng credential test riêng. Nếu TLS MicroPython không tương thích phải kiểm tra/công bố giới hạn, không âm thầm bỏ xác minh chứng chỉ.

Gateway kiểm tra JSON schema, target allowlist, `command_id`, TTL và rate; tạo event accepted/rejected, gắn actor từ topic ACL. Device chỉ nhận `set ON/OFF` xác định thay vì toggle, deduplicate command ID (QoS 1 có thể giao lại), không nhận retained command. Event/state không được đăng lại vào command topic. Gesture/Web cũng gọi cùng điểm chuyển trạng thái với source `gesture`, `web`, `mqtt`.

SC02 cố ý publish thẳng vào command topic bằng tài khoản test thiếu quyền. SC03 dùng tài khoản lab có quyền request nhưng vượt ngưỡng; không suy actor từ IP NAT. Rate thấp và thử trên target mô phỏng trước khi chạm relay thật.

## Event contract dự kiến

Các trường: `schema_version`, `event_id`, `collected_at` UTC, `device_timestamp` (nullable, giữ thời gian thiết bị), `device_id`, `source`, `event_type`, `result`, `correlation_id`, `simulated`, `payload`. Thêm `identity_basis`, `device_timestamp_trusted`, `validation_errors` khi cần. Không tự tạo thời gian thiết bị khi thiếu; dùng thời gian collector cho cửa sổ detection. Không lưu password hoặc raw payload không giới hạn. Bounded queue, giới hạn kích thước, rotation và báo dropped-event là bắt buộc; không tuyên bố exactly-once.

LWT và heartbeat timeout biểu thị availability, không khẳng định tấn công. Giá trị GPIO là output được yêu cầu, không phải tốc độ quạt. Các số đo simulator luôn có nhãn mô phỏng.

## Trách nhiệm từng khối

- Mosquitto xác thực và ACL; log từ file broker là nguồn SC02. Không mặc định `$SYS` chứa đầy đủ các publish bị từ chối. Cần kiểm tra định dạng rejection theo phiên bản đã pin.
- Collector chuẩn hóa, giữ lịch sử gần và báo anomaly/timeout; broker log được agent hoặc parser riêng ingest, không giả thành telemetry từ device.
- Suricata quan sát packet thật, xuất EVE. TLS vẫn cho metadata nhưng không cho nội dung MQTT plaintext; dùng log ứng dụng cho detection nội dung.
- Wazuh tương quan các nguồn với rule/threshold có fixture và test logtest, rồi test ingestion thật.
- SOAR kiểm tra rule ID, severity, nguồn alert và target allowlist; lưu incident SQLite cùng audit NDJSON trên volume. Mặc định dry-run, phê duyệt cho revoke/restore; idempotency, thời hạn containment, rollback và xác minh session cũ bị ngắt. Cách quản trị Mosquitto sẽ chọn ở Phase 7; thay password/ACL đơn thuần không bảo đảm ngắt client đang kết nối.
- AI đọc evidence đã giới hạn và redact; output schema cố định, không có tool shell, không quyết định quyền. Fallback theo rule hoạt động offline.

## Lưu trữ và giao diện

Compose dùng network đặt tên rõ `iot_net`, `management_net`; chỉ service cần thiết nối hai mạng. Volumes tách broker config/data/logs, Node-RED data, collector logs, SOAR incidents/audit, Wazuh index/config. Log ingestion chỉ mount read-only. Docker network không thay thế MQTT ACL. Node-RED editor/dashboard chỉ localhost hoặc management network, có admin authentication. Wazuh API/indexer không công khai LAN; dashboard quản trị qua kết nối giới hạn.
