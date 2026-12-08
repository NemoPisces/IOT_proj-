# Tiến độ triển khai

Nguồn Phase 4: smart_home_2fans_pir_gesture_fixed.py. Bổ sung PIR GPIO4, đèn GPIO5, auto/manual, motion/light events và Web vào nghiệm thu. Không thay motion simulator bằng PIR thật.

Quy tắc: hoàn thành một phase → lưu bằng chứng → báo kết quả → chờ người dùng đồng ý. Phase 4 còn bắt buộc nhận kết quả test phần cứng. Không tick mục chưa có bằng chứng.

## Phase 0 — Hoàn thành khảo sát và thiết kế

- [x] Kiểm tra OS, RAM/CPU/disk, Docker/Compose, Python, Git, WSL.
- [x] Kiểm kê interface, route, port listeners, serial và capture tooling.
- [x] Đọc mã hiện có với credential redaction, ghi SHA256 và lỗi parse.
- [x] Tạo cấu trúc repository, architecture, topology, prerequisites và threat model.
- [x] Ước lượng tài nguyên, nêu blockers, chưa triển khai service.

## Phase 1 — MQTT

- [x] Docker Engine hoạt động, pin Mosquitto image; Compose network/volume rõ ràng.
- [x] Localhost bind mặc định, anonymous disabled, password provisioning không lộ secret.
- [x] ACL mỗi identity/topic; phân biệt request và device command.
- [x] Healthcheck authenticated, log rotation/persistence và operational guide.
- [x] Test pub/sub, denied publish và device không nhận; test restart/recreate giữ cấu hình.
- [x] Báo bằng chứng và dừng.

## Phase 2 — Năm simulator

- [x] Common Paho client, unique IDs/users, heartbeat/LWT, reconnect/backoff, graceful shutdown.
- [x] Temperature: normal/high/unrealistic/spoof; door: normal/unauthorized/rapid.
- [x] Motion: normal/nighttime/frequent; plug: normal/abnormal/inconsistent; smoke: normal/alarm/offline.
- [x] Config interval/mode/seed; simulated=true; bounded rate và structured logs.
- [x] Compose chạy riêng/together, subscription script, test reconnect và cleanup; báo rồi dừng.

## Phase 3 — Collector

- [x] Schema version, UTC collection/device time riêng, ID/source/result/correlation.
- [x] Topic identity binding, size limit, malformed/missing-field tests, unknown device policy.
- [x] Bounded buffer, reconnect, rotating NDJSON và read-only ingestion path.
- [x] Sample input/output, telemetry plausibility và heartbeat monitor; báo rồi dừng.

## Phase 4 — ESP32

- [x] Bản tích hợp riêng từ source hiện hành, config example và backup/install/rollback guide.
- [x] Giữ GPIO/I2C/polarity/Web/gesture/PIR trong code; MQTT command gateway + validation + source (host tests đạt).
- [x] Triển khai async reconnect, heartbeat, TTL/dedup và tách command/event; latency/local control khi mất mạng còn cần test board.
- [ ] Hoàn tất TLS trên board/LAN và HTTP access boundary thực tế; localhost TLS đã test, firewall script cần admin; không tự flash.
- [ ] Nhận kết quả hardware test của người dùng trước khi tiếp tục.

## Phase 5 — Visibility và Suricata

Đã được người dùng cho phép bắt đầu ngày 31/10/2026. Xem `phase-5-visibility.md`.
Phase 4 còn các mục nghiệm thu chưa đạt; việc tiếp tục không tự đánh dấu chúng hoàn tất.
Đang kiểm chứng capture trong network namespace broker trước khi triển khai IDS.

- [x] Chốt traffic path: eth0 namespace broker cho container/TLS; Wi-Fi host đối chiếu physical, NAT được ghi nhận.
- [x] tcpdump PCAP có packet thật, tshark verify, hash/capture metadata; xem phase-5-verification.md.
- [x] Sau capture gate: Suricata 8.0.8 config/test, live flow/stats/alert và rule marker vô hại; TLS metadata kiểm thử replay riêng.
- [x] Lưu báo cáo capture/EVE; sensor dừng sau thử, không bắt đầu Phase 6.

## Phase 6 — Wazuh

31/10/2026: Wazuh 4.14.9 hoạt động; 3 pytest và 8 logtest đạt.
SC02–SC05 và Suricata marker có alert thật trong Indexer; Dashboard API có xác thực
trả 200 với TLS verification bật. Xem phase-6-verification.md. Chưa thao tác UI login.

- [x] Kiểm tra tài nguyên/phiên bản và triển khai stack single-node riêng.
- [x] Ingest EVE, application NDJSON, broker rejection chuẩn hóa; SOAR chỉ có input path, chờ Phase 7.
- [x] SC02–SC05 rules: source, threshold, severity, sample, false positives, procedure.
- [x] Logtest tách fixture và live ingestion/indexing, Dashboard API; UI login/screenshot chưa thao tác.
- [x] Lưu báo cáo và dừng trước Phase 7 theo phase gate.

## Phase 7 — SOAR

- [x] TLS-verified Indexer input, SQLite incident store, strict rule/target allowlist.
- [x] Dry-run default, one-use scoped approvals và ACL restrict/restore cho hai lab identity; không xóa password.
- [x] Idempotency, SQLite lock, CAS policy, timeout/error reconciliation, audit outbox và rollback có approval riêng.
- [x] 26 tests đạt; sandbox chứng minh chặn existing-session publish, control client vẫn hoạt động và restore. Main pipeline chỉ dry-run, chưa có approval live.
- [x] Lưu phase-7-verification.md và dừng; không bắt đầu Phase 8.

## Phase 8 — AI

- [x] Deterministic fallback và Ollama local agent qua structured tool decisions; Qwen3 1.7B portable CPU đã kiểm chứng thật 01/11/2026.
- [x] Evidence/history/rule inputs; summary/cause/evidence/confidence/uncertainty/recommendations và JSON/Markdown report.
- [x] Read-only tools, không executor/approval, input minimization, timeout, bounded loop và malformed-output fallback.
- [x] 41 tests, fallback trên 4 incident thật và một ca model thật với 3 tool đạt; real_model_passed=true, SOAR state/ACL không đổi. Xem phase-8-verification.md. Dừng trước Phase 9.

## Phase 9 — Demo

- [ ] Runner SC01–SC06 có allowlist lab, bounded rate/time, prechecks và cleanup.
- [ ] Exact commands, expected events, actual evidence, screenshot guidance và recovery.
- [ ] Reproducible full sequence; báo và dừng trước Phase 10.

## Phase 10 — Tổng nghiệm thu

- [ ] Cập nhật docs theo implementation thực tế: diagrams, pins, deployment, topics, rules/playbooks.
- [ ] Test report, troubleshooting, final demo script, limitations/future work.
- [ ] Audit secrets, service exposure, disk retention, restore procedure và evidence completeness.
