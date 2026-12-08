# SC-NET-01 — Dồn dập kết nối MQTT (Kịch bản 4)

## Phạm vi và trạng thái

Đã chạy live trên stack Docker thật ngày 13/11/2026. Nguồn probe là một container tạm trên cùng mạng Docker của broker (`hybrid-iot-security_iot_net`), không phải máy Kali vật lý — về mặt Suricata/Wazuh thì không khác gì traffic từ Kali thật, vì cảm biến chỉ thấy gói TCP tại veth của broker, không quan tâm hệ điều hành nguồn. Alert Suricata sid `2000001`, Wazuh rule **110170**, document `ztBR1aEBGdiKiuf39EMp`, incident SOAR `3f83699b87944a2d863b436a84a7e92d` (giữ lại làm minh chứng, trạng thái `review_required`).

Đây là **IDS thụ động** (Suricata quan sát lưu lượng TCP SYN tới cổng MQTT), không có tác động vật lý, không đụng ACL hay firmware ESP32. Không chặn IP: broker nằm sau Docker NAT nên IP nguồn có thể là một gateway mạng, chặn sẽ ảnh hưởng cả mạng chứ không riêng kẻ tấn công.

## Hai lỗi phát hiện và sửa trong lần chạy live đầu tiên

1. **`HOME_NET` sai subnet (hạ tầng, có từ trước).** `infrastructure/suricata/suricata.yaml` hardcode `172.18.0.0/16`, nhưng mạng Docker thật của stack là `172.20.0.0/16` (một project khác trên máy chiếm `172.18.0.0/16` trước, Docker đẩy mạng IoT sang dải khác khi khởi động lại). Hậu quả: **rule 110170/110171 không bao giờ bắn được**, bất kể cấu hình AI/SOAR đúng tới đâu. Sửa thành `172.16.0.0/12` (khớp quy ước `classify_address()` đã dùng trong `collector/brokerlog.py`), khởi động lại container Suricata.
2. **Model AI bịa "ACL đã chặn" cho cảnh báo không liên quan ACL.** `FIELD_GUIDE` trong `ai-agent/ai_agent/soc_report.py` là một template cứng viết riêng cho rule 110101, áp dụng cho mọi rule. Lần chạy đầu, model viết đúng theo chỉ dẫn sai này. Sửa: tách `field_guide(rule_id)` — chỉ 110101 còn dùng khung ACL — và thêm validator `acl_narrative_outside_scope` chặn mọi rule khác nói "ACL"/"PUBACK"/"đăng nhập...PUBLISH". Chạy lại live cho kết quả đúng.

Cả hai lỗi không do rule mới gây ra; chúng có từ trước và chỉ lộ ra vì đây là lần đầu 110170 chạy hết đường ống AI/SOAR.

## Luồng SIEM

```text
Kali (hoặc container cùng mạng broker): 24 kết nối TCP tới cổng 8883, mỗi kết nối đóng ngay, không gửi MQTT CONNECT
→ Suricata (netns container của broker, đọc rules/lab.rules sid:2000001/2000002)
→ eve.json → Wazuh Manager decoder → rule 110170 (SYN burst) / 110171 (plaintext MQTT trong vùng lệnh)
→ Indexer qua TLS
→ SOAR Monitor.sync_once() ingest, ANALYZE_RULES có 110170/110171
→ Agent (Layer A facts + Layer B qwen3:4b qua Ollama) — ai_agent/investigation.py:_network()
→ SOAR soar/network_response.py:collect() — chỉ đọc, chụp health 3 container, không chặn IP
→ Dashboard /soar hiển thị "Kịch bản 4 · Dồn dập kết nối MQTT (SYN burst)"
```

## Các file triển khai

| Thành phần | File |
|---|---|
| Rule Suricata | `detections/suricata/lab.rules` (sid 2000001/2000002) |
| Cấu hình HOME_NET | `infrastructure/suricata/suricata.yaml` |
| Rule Wazuh | 110170/110171 trong `detections/wazuh/hybrid_iot_rules.xml` |
| Chuẩn hóa alert | `soar/network.py`, `ai-agent/ai_agent/network.py` |
| Investigation (AI) | `ai-agent/ai_agent/investigation.py:_network()` |
| Fast pipeline | `ai-agent/ai_agent/fast.py` (`LIVE_PLAN['110170'/'110171']`) |
| Prompt theo rule | `ai-agent/ai_agent/soc_report.py:field_guide()` |
| SOAR monitor | `soar/monitor.py` (`ANALYZE_RULES`) |
| SOAR collector | `soar/network_response.py` |
| Playbook | `soar/playbooks.py` (`collect_network_evidence`) |
| Script Kali | `attacker/kali/attack.py netburst`, hướng dẫn trong `attacker/kali/README.md` |
| UI | `scenario-runner/demo/soar.js`, `scenario-runner/demo/physical01.js` |
| Tests | `tests/test_network_scenario.py` (8 bài) |

## Chạy lại có kiểm soát

Trên Kali, dùng gói đã chuẩn bị (xem `attacker/kali/README.md`):

```bash
python attack.py netburst --execute | tee kali-netburst.jsonl
```

Không cần tài khoản MQTT. 24 kết nối TCP, không gửi MQTT CONNECT, không publish, không bật/tắt đèn/quạt. Nếu `elapsed_seconds` ≥ 5 giây trong log, ngưỡng Suricata (20 SYN/5s) có thể không đạt — chạy lại trên đường mạng ít trễ hơn, **không** tăng số lần thử để ép alert.

Trên Windows, theo dõi qua `/soar` (mở sau khi chạy `scenario-runner/demo/server.py`), hoặc kiểm tra thủ công từng bước:

```powershell
# 1. Xác nhận alert Suricata (eve.json dưới evidence/local/phase5/live/)
# 2. Xác nhận Wazuh đã lên rule 110170/110171 (Wazuh dashboard, filter rule.id:110170)
# 3. Monitor nền (soar.monitor.Monitor) tự ingest + chạy Agent + SOAR nếu đang chạy;
#    hoặc chạy thủ công: snapshot_ai_context.py, analyze_incident.py, collect_defense_evidence.py --from-agent
```

Script cũ `lab-fixtures/kali/mqtt_connection_burst.py` (không nằm trong gói Kali, không ghi JSON log, không tích hợp AI/SOAR) vẫn chạy được nhưng đã được thay bằng `attack.py netburst` — dùng bản mới để có log nhất quán với 3 kịch bản khác.

## Điều kiện PASS end-to-end

Có alert Suricata thật (eve.json, sid khớp), Wazuh document ID khớp rule 110170/171, incident SOAR được ingest, báo cáo AI có `backend` khác `deterministic_fallback` và không chứa "ACL"/"PUBACK" (trừ khi rule là 110101), evidence mạng của SOAR (`evidence/local/soar/network/*.json`) có `ip_block_executed: false` và health snapshot của 3 container. Thiếu mắt nào thì ghi NOT_RUN/FAIL, không thay bằng log offline.

Đã PASS đủ các mắt trên trong lần chạy live 13/11/2026 (xem incident `3f83699b87944a2d863b436a84a7e92d`).

## Lỗi đã gặp và cách phân biệt

- **Alert cũ (172.18.x) khác alert mới (172.20.x) trong `eve.json`.** Trước khi sửa `HOME_NET`, alert cũ từ 11–12/11 vẫn còn trong log; đừng lấy chúng làm bằng chứng cho lần chạy mới — luôn đối chiếu timestamp và document ID.
- **Model nói "ACL đã chặn" hoặc "PUBACK"** cho rule không phải 110101 → báo lỗi, không coi là báo cáo hợp lệ; validator mới (`acl_narrative_outside_scope`) sẽ tự loại field đó và thay bằng template an toàn, nhưng nếu thấy câu đó lọt ra giao diện thì có nghĩa `field_guide()`/validator đã bị sửa lại sai.
- **`elapsed_seconds` ≥ 5 giây** trong log Kali → không đủ điều kiện ngưỡng Suricata, không phải lỗi script; chạy lại trên đường mạng nhanh hơn.

## Kết quả kiểm thử

`tests/test_network_scenario.py`: 8/8 pass (investigation builder, guard field_guide theo rule, validator chặn ACL ngoài phạm vi, tích hợp fast pipeline, ANALYZE_RULES). Chạy toàn bộ bộ test offline liên quan AI/SOAR: 186/187 pass (1 fail có sẵn từ trước, không liên quan — đồng hồ fixture `test_monitor_groups_same_batch_without_losing_alerts`).
