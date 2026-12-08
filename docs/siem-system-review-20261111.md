# Rà soát SIEM – 11/11/2026

## Phạm vi và kết quả thực tế
Đọc và sửa trên dự án FULL hiện có, không thay bằng project mẫu. Không chạy lại tấn công hoặc nạp firmware vào board trong lượt rà soát này. Các bằng chứng cô lập/khôi phục là của lần chạy thật trước đó; marker Suricata được kiểm chứng riêng, không phải tấn công.

Luồng tampering: USB host đọc lại main.py, mqtt_bridge.py, command_policy.py → SHA256 so với manifest được duyệt → envelope HMAC → Collector xác minh → Wazuh rule 110160 → incident SOAR → analyst đọc bằng chứng từ Wazuh Indexer → phê duyệt phản hồi → SOAR đổi MQTT ACL → probe kiểm tra → khôi phục mã tin cậy qua USB → xác minh hash → khôi phục ACL → đóng incident. Đây là kiểm tra toàn vẹn mã ứng dụng MicroPython, chưa phải Secure Boot hoặc đo toàn bộ flash. Khôi phục firmware qua USB chưa phải OTA tự động của SOAR.

## Lỗi đã sửa
- Agent dùng Wazuh Indexer làm nguồn log duy nhất cho phân tích mới; lưu provenance tài liệu gốc và truy vấn liên quan. Metadata incident vẫn từ SQLite SOAR.
- Không gán báo cáo AI của incident khác cho case đang chọn.
- Không suy diễn gateway replay đồng nghĩa thiết bị đã thực thi hay đèn đã tác động vật lý.
- Giao diện đọc đúng health/state firmware thường; hiển thị sự kiện toàn vẹn.
- Bổ sung thống kê Wazuh thật theo aggregation 24 giờ, rule, alert cụ thể; tách audit, recovery, marker khỏi số phát hiện tấn công.
- Hiển thị journal SOAR, hash ACL và bằng chứng MQTT probe đã lưu.
- Case nhập từ FULL quá hạn không còn hiện khả dụng để cô lập. Engine vẫn kiểm tra điều kiện thực thi.
- Tách tác vụ AI chỉ đọc khỏi tác vụ SOAR để LLM chậm không khóa phản hồi; cache thống kê nền 10 giây.
- Sửa HOME_NET Suricata theo subnet broker thực tế 172.18.0.0/16; kiểm tra cấu hình và khởi tạo lại sensor. Thống kê không cộng bằng chứng cũ trước thời điểm container hiện tại.
- Chỉ bỏ qua lỗi client ngắt kết nối HTTP, không che lỗi nghiệp vụ.

## Bằng chứng
- Wazuh tampering 110160: 2026-11-11 16:50:10 +07, document YCQDyqEBmraajmFW29YX.
- Suricata SID1000001: 17:32:12 +07 → Wazuh 110110: 17:32:13 +07. Chỉ marker kiểm tra pipeline.
- Incident 0876b04d8f5e4bf7a836941d9a55ed5b đã closed.
- SOAR đổi ACL sang hash khác; MQTT PUBACK135 Not authorized, command marker không được nhận. ACL hiện khớp trước cô lập, cùng broker container. Đây là cô lập MQTT, không phải firewall/IP isolation hoặc tắt đèn.
- Bản phân tích mới dùng Ollama thành công, evidence_source=wazuh_indexer. Báo cáo lịch sử giữ nguyên, không thay nguồn bằng chứng hồi tố.
- 197 kiểm thử đạt; JavaScript syntax check đạt. 8 container đang chạy; Collector/Mosquitto healthy. API trả thống kê ready, trạng thái board mới, chế độ auto; không thực hiện lại tấn công trên board.

## Giới hạn cần trình bày trung thực
Suricata hiện chỉ có rule marker SID1000001, chưa có rule phát hiện tấn công mạng thực tế. Nó là IDS thụ động trong namespace broker: không quan sát USB và không giải mã payload MQTT TLS. Không thể tuyên bố Suricata phát hiện tampering hoặc tự chặn thiết bị. Muốn mở rộng phải xác định kịch bản mạng và vị trí capture, viết rule và kiểm thử cả lưu lượng lành lẫn tấn công.
PAJ sensor vẫn báo false do lỗi cảm biến/nhận dạng đã có; chưa sửa phần cứng. PIR đã được người dùng xác nhận tác động đèn ở lần chạy trước. GPIO telemetry không thay thế bằng chứng vật lý.
SOAR hiện có bước phê duyệt; analyst không tự ý phát lệnh. Khôi phục mã qua USB và xác nhận đèn vẫn cần thao tác vận hành.
Nhiều alert OFFLINE không phải nhiều cuộc tấn công; Wi-Fi/MQTT chập chờn cần phân tích riêng, không tự gán nguyên nhân ác ý.

## Mã tấn công và mã hỗ trợ
lab-fixtures/attack_tamper.py có 15 dòng: backup, thay đúng nhánh PIR và nạp lại. Chỉ được kiểm thử offline trong đợt này.
scripts/tamper_lab.py là điều phối baseline/thử nghiệm/recovery; check_device_integrity.py là đo lường; tamper_response.py và tamper_watchdog.py hỗ trợ phản hồi/khôi phục; tamper_evidence.py và verify_tamper_quarantine.py thu và xác minh bằng chứng. Không nên xóa các phần này vì nhầm là mã tấn công dư thừa.

## Truy cập
http://127.0.0.1:8765/tamper
https://127.0.0.1:8443 — chọn Last 24 hours, truy vấn rule.id:110160 hoặc rule.id:110120 hoặc rule.id:110110.

## Snapshot kiểm tra cuối (UTC)
```json
{
  "checked_at": "2026-11-11T10:47:40.402600+00:00",
  "counts": {
    "110108": 28,
    "110120": 22,
    "110105": 9,
    "110101": 2,
    "110161": 2,
    "110110": 1,
    "110160": 1,
    "110162": 1
  },
  "suricata": {
    "packets": 3754,
    "drops": 0
  },
  "policy": {
    "incident": "0876b04d8f5e4bf7a836941d9a55ed5b",
    "status": "closed",
    "current_sha256": "835214f8e55b636bd27ca63a944484219fcc4df1ab51578035641b1c182291b9",
    "before_sha256": "835214f8e55b636bd27ca63a944484219fcc4df1ab51578035641b1c182291b9",
    "contained_sha256": "503ad99211be6f3653313a4853232456380c93f1bbb93b888149f68bdbb0919e",
    "matches_pre_containment": true,
    "matches_contained": false,
    "same_broker_container": true
  },
  "probe": {
    "device_publish_reason": 135,
    "command_marker_received": false,
    "verified": true,
    "probe_source": "collector_network_mqtt_v5_using_device_identity"
  }
}
```
