# PHASE 0 — Audit bộ 5 kịch bản mới, 01/11/2026

Đây là bộ kịch bản mới theo master prompt: SC01 Ghost in the Wire, SC02 Evil
Twin simulation, SC03 Lazy Botnet, SC04 Gateway Pivot, SC05 Covert Communication.
Các tài liệu SC01–SC06 cũ là lịch sử, không dùng tên cũ để đánh dấu nghiệm thu bộ mới.

## Hiện trạng đã quan sát

| Thành phần | Bằng chứng audit | Kết luận |
|---|---|---|
| Repository | Git báo source hiện hữu chưa được track/commit; không có AGENTS.md tìm thấy trong repo | Giữ nguyên, không tự commit/xóa |
| Mosquitto | 2.0.22, healthy; namespace broker 172.20.0.5/16; localhost 1884 và LAN 8883 được publish | Có thật, SC01 dùng loopback riêng |
| ACL và auth | Anonymous false, use_username_as_clientid true, mỗi identity/topic; account lab-denied-test chỉ write topic lab/test riêng | Tái sử dụng account lab có sẵn, không đổi password/ACL |
| TLS LAN | Bind 10.33.162.2:8883, laptop hiện Wi-Fi 192.168.1.17 | NOT_READY cho đường LAN cũ; không tự sửa IP/firewall/cert |
| Simulators | Năm container Up; credentials/device IDs riêng; simulated=true | Cần freshness probe trước mỗi run |
| ESP32 | Integration source còn GPIO7/6, SSR5, PIR4, PAJ8/9; bằng chứng phần cứng ở phases cũ | Không thử firmware hoặc actuator trong bộ SC01 này; không giả board đang online |
| Collector | Healthy; schema_version1, source binding, IDs, collection/device time, broker log tail + offsets/hash | Có thể lấy auth rejection và publish denial thật |
| Gateway | Node-red request route tới ESP32, TTL/boot/type/dedup/rate; actor gán từ route được bảo vệ ACL | Chưa có cơ chế multi-actor simulator gateway cho SC03/04; không làm yếu gateway thật |
| Suricata | Sensor container Exited(0), có PCAP/EVE lịch sử | NOT_READY live IDS; endpoint-broker capture không thấy mọi peer traffic |
| Wazuh | Manager/Indexer/Dashboard Up; logcollector/analysisd chạy; log mounts read-only; existing rules110101/110102 | Có hệ thống thật; cần alert mới để xác nhận mỗi run |
| SOAR | SQLite chung, actor allowlist, dry-run, one-use approval, CAS ACL, rollback | Tái sử dụng; trạng thái cũ là lowercase, chưa đúng state machine mới đầy đủ |
| AI | Ollama localhost version0.40.13, qwen3:1.7b có trong cache; phase8 có bằng chứng tool loop | READY prerequisites; mỗi run phải ghi backend thực tế/fallback |
| Dashboard | infrastructure/node-red chỉ .gitkeep; ESP32 Web chỉ là giao diện thiết bị; web container của lab khác không thuộc repo này | Dashboard thống nhất NOT_READY, làm ở Phase6 integration |
| Scenario runner | Chỉ .gitkeep | Cần runner chung, run_id, readiness, stop, evidence và report |

## Topology và nguồn log

```mermaid
flowchart LR
  R[Windows scenario runner: loopback only] --> B[127.0.0.1:1884 Mosquitto]
  V[Five simulator containers] --> N[iot_net 172.20.0.0/16]
  N --> B
  B --> L[broker_logs volume]
  L --> C[Collector normalization]
  V --> C
  C --> D[collector_data events.ndjson]
  D --> W[Wazuh Manager read-only input]
  W --> I[Indexer on siem_net]
  I --> S[Existing SOAR incident store]
  S --> A[Read-only local AI Agent]
  S --> P[Specific operator approval]
  P --> E[Allowlisted response and recovery]
```

SIEM network `hybrid-iot-siem_siem_net` và IoT network tách biệt. Windows đọc
Indexer qua Docker exec/curl với TLS CA verify, không publish Indexer/API.
Dashboard bind localhost8443. Ollama host bind localhost11434, không cloud.
Các container `iot-*` thuộc lab khác không được dừng/sửa/reuse làm endpoint demo.

## Khoảng thiếu so với master prompt

- Event gốc chưa có scenario_id/run_id. Runner phải lưu envelope có đầy đủ các
  trường yêu cầu và tham chiếu event gốc; không sửa event SIEM đã phát sinh.
- Auth thất bại có thể không có actor đáng tin: phải để trusted_actor=null và
  ghi phương pháp tương quan thời gian, không tin username client tự khai.
- Command ID/run_id trong payload bị ACL từ chối không tới device/Collector.
  Dùng PUBACK, broker log hash/offset, topic/actor và cửa sổ cô lập để liên kết;
  không giả source log có correlation ID khi nó không có.
- Rule110101 vẫn có mô tả SC02 của bộ cũ. Bộ mới map nó vào SC01 trong report;
  chưa đổi rule text/reload Wazuh khi chưa phê duyệt hạ tầng chung.
- SOAR thiếu trạng thái NEW/TRIAGED/CONTAINED/RECOVERED chính xác theo master.
  Dùng view có khai báo trạng thái gốc cho SC01; không giả hash-only verification
  là containment/recovery đã kiểm chứng. Migration chung để Phase6 integration.
- SC03 cần detector theo thời gian/actor/tổng tải; SC04 cần route simulator test;
  SC05 cần endpoint/capture đúng traffic path; SC02 chỉ mô phỏng network,
  không Evil Twin Wi-Fi thực. Các phần này chưa triển khai ở Phase1.

## Rủi ro và quyết định trước thay đổi

Không chạy toàn bộ pytest vì các test phases cũ có fixture dừng Collector hoặc
tranh identity. Chỉ chạy test mới và unit thích hợp. Không restart broker,
Collector, gateway hoặc Wazuh; không đổi credentials, volumes, ACL, firmware.
Tài khoản test riêng đã có nên không cần provision mới.

Cho phép tiếp tục code runner và chạy SC01 bounded: 2 auth failures với identity
giả cố định, 1 lệnh OFF bị từ chối vào plug mô phỏng, probe client hợp lệ và đọc
telemetry. Không gửi command tới ESP32. Containment hoặc thay cấu hình chung
phải chờ phê duyệt cụ thể sau khi có incident/plan reviewable.
