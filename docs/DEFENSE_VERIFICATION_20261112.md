# Kết quả phần phòng thủ — 12/11/2026 (giờ Việt Nam)

Phạm vi: triển khai phòng thủ ba kịch bản, giữ chương trình điều khiển IoT và để người vận hành chạy tấn công từ Kali sau.

| Kiểm chứng | Kết quả |
|---|---|
| Docker | 8 container chạy; broker và Collector healthy; các dịch vụ còn lại không có healthcheck Docker nên không gắn nhãn healthy tùy tiện |
| Sensor | Suricata gắn đúng namespace broker hiện tại; kiểm tra cấu hình `suricata -T` thành công |
| Gateway → Wazuh | Event kết nối thật rule110193 đã vào Indexer từ `/gateway/events.ndjson` |
| Rule mới | 8 hợp đồng logtest thành công, gồm producer giả không được nhận thành replay và fixture bị loại; đây là offline, không phải alert tấn công live |
| Kiểm thử phòng thủ hiện tại | 154 passed, không lỗi. Kiểm tra đồng bộ UI/Thonny được tách khỏi lượt này do người dùng xác nhận đang sửa Smart Home UI riêng |
| Suite rộng trước thay đổi UI riêng | 220 passed; giữ receipt XML theo thời điểm chạy, không coi đây là kiểm chứng UI mới đang sửa |
| Adapter ACL | 1 kiểm thử Mosquitto Docker cô lập thành công: restrict có hiệu lực, tài khoản đối chứng vẫn hoạt động, restore đúng; không thao tác ACL broker chính |
| Agent thật | qwen3:4b local đọc incident bundle, tự chọn `get_live_history` và `get_response_options`; 1 truy vấn Wazuh trực tiếp, có trích dẫn alert chính; không fallback |
| Độ trễ mô hình | Lượt cuối 140.461 giây trên CPU; monitor Wazuh chạy riêng chu kỳ 10 giây. Đây là số đo một lượt, không phải SLA |
| SOAR thật | Nhận đề xuất đọc hợp lệ, thu alert mạng và trạng thái broker/Collector/gateway, lưu artifact và audit đã được Wazuh index |
| IoT | Telemetry mới; main.py, mqtt_bridge.py, command_policy.py khớp bộ chuẩn bị. Không gửi lệnh actuator hoặc nạp firmware trong lượt phòng thủ |
| UI Smart Home | Người dùng xác nhận sửa riêng; file mới được giữ nguyên, không đồng bộ đè lên bộ nạp hoặc nạp board |

Nguồn dùng kiểm tra Agent là alert Suricata có sẵn lúc **23:51:02 ngày 11/11/2026**, không phải một lượt Kali mới. Agent chỉ kết luận đạt ngưỡng rule; không biến ngưỡng 20 SYN/5 giây thành số gói đo được hoặc quy IP NAT thành người tấn công. Báo cáo cuối được tạo khoảng **00:32:06 ngày 12/11/2026**.

Bằng chứng theo máy:

- `.local-deploy/validation/defense/backend-current-results.xml`
- `.local-deploy/validation/defense/unit-results.xml`
- `.local-deploy/validation/defense/wazuh-rule-contracts.json`
- `.local-deploy/validation/defense/readiness.json`
- `.local-deploy/validation/defense/indexed-soar-audit.json`
- `.local-deploy/validation/defense/verification.json`
- `evidence/local/ai/reports/324ece632dda491ea819eb5ed15694c5-20261111T173206684044Z.json`
- `evidence/local/soar/network/324ece632dda491ea819eb5ed15694c5-20261111T173207707074Z.json`

## Phần chưa được xác nhận live

Ba kịch bản Kali mới đều **NOT_RUN**: vượt quyền MQTT, replay ứng dụng và kết nối dồn dập. Chưa xác nhận đường mạng Kali tới host, ngưỡng IDS dưới tải Kali hoặc chuỗi lệnh thực thi/từ chối trên board từ lượt tấn công mới.

SOAR mạng hiện thu bằng chứng và kiểm tra dịch vụ; không có tuyên bố chặn DoS/IP NAT. Việc broker/gateway tự từ chối không được ghi thành SOAR đã cô lập. UI mới đang sửa riêng chưa được kiểm thử hoặc nạp trong phạm vi bàn giao phòng thủ này.
