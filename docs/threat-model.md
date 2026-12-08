# Threat model ban đầu

Phạm vi: thiết bị và tài khoản lab do người dùng quản lý. Không scan hoặc phát tải sang mạng ngoài. Tài sản: quyền điều khiển quạt, credential MQTT, tính toàn vẹn telemetry, availability, incident/audit history.

| Nguy cơ | Kiểm soát dự kiến | Giới hạn phải công bố |
|---|---|---|
| Publish trái quyền | Username riêng, ACL topic, negative tests, broker rejection log | Client disconnect không tự chứng minh publish đã bị ACL chặn |
| Giả actor/device trong payload | Danh tính gắn namespace topic qua ACL, validate mismatch | Credential bị chiếm vẫn có thể giả dữ liệu của chính identity đó |
| Flood lệnh | Rate per actor, gateway, bounded scenario, revoke đúng account | Không block IP Docker NAT chung |
| Replay/duplicate | No retained commands, TTL, command ID cache, idempotent set | RTC board chưa chắc đồng bộ; giới hạn cache cần test |
| Trộm password trên LAN | TLS + xác minh certificate, secrets ignored | Plaintext chỉ cho listener local lab; PCAP có thể nhạy cảm |
| Web bypass MQTT | Cô lập mạng; bảo vệ HTTP trong bản tích hợp riêng | HTTP gốc không auth và dùng GET điều khiển |
| Sensor lỗi hoặc offline | Plausibility checks + history + availability classification | Anomaly không đủ kết luận tấn công |
| AI prompt injection | Untrusted evidence, output schema, no tools, analyst approval | AI có thể giải thích sai; fallback deterministic |
| SOAR làm gián đoạn | Allowlist test identities, approval, dry-run, audit, rollback | Revocation phải test session hiện hữu và client hợp lệ |
| Log chứa dữ liệu độc hại/đầy disk | Size limits, escaping JSON, rotation, disk monitoring | Mất event phải ghi nhận; không hứa zero loss |

Ranh giới tin cậy: ESP32/simulator → broker → gateway/collector → Wazuh → SOAR; AI không nằm trong đường cấp quyền. Suricata cần quyền capture trên Linux nhưng không được dùng quyền này cho AI. Không mount Docker socket làm lối tắt quản trị. Không gửi secret qua payload hoặc ghi vào Git. Thư mục bằng chứng local/PCAP bị ignore; chỉ xuất bằng chứng đã redact.
