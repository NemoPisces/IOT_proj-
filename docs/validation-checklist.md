# Gate nghiệm thu

Mỗi test lưu: thời gian UTC, version/commit, command, exit code, expected/actual, evidence path và cleanup. Evidence nhạy cảm chỉ ở `evidence/local/` ignored. Hiện xem [Phase 0 report](phase-0-verification.md).

- [ ] Broker: anonymous denied; mỗi identity chỉ đúng namespace; test negative protected topic; restart/recreate persistence.
- [ ] Simulator: đủ năm, unique identity/client ID, simulated label, tất cả modes, reconnect và offline.
- [ ] Collector: malformed/oversized/unknown topic/missing timestamp, identity mismatch, log rotation/full queue, correlation.
- [ ] Hardware: backup, GPIO/polarity, sáu gestures, Web, MQTT, duplicate/invalid/expired command, broker loss/recovery.
- [ ] Network: live PCAP riêng ESP32 và simulator, interface metadata, packet counts, hash/tshark, EVE.
- [ ] SIEM: fixture logtest và ingestion thật tách riêng; SC02–SC05 đúng threshold/severity/device/actor.
- [ ] SOAR: dry-run, approval, allowlist, idempotency, failure/timeout, revoke session và restore, không ảnh hưởng client khác.
- [ ] AI: fallback không cần Internet, bounded evidence, uncertainty, prompt-injection text không thành action.
- [ ] E2E: đủ SC01–SC06, timeline/outcome/rollback, không nhận anomaly là attack thiếu evidence.
