# Kiến trúc hiện tại — chuẩn hóa theo yêu cầu 11/11/2026

## Phạm vi
Đề tài: Hệ thống phân tích, phát hiện và phản hồi tấn công trên thiết bị IoT sử dụng Suricata, Wazuh, AI Agent và SOAR.
Giữ nguyên mã chương trình điều khiển ESP32. Không dùng sửa file trên ESP32 làm kịch bản mạng chính. Không thêm AI/SIEM/SOAR vào vi xử lý. Không xóa bằng chứng hoặc dữ liệu cũ; code và tài liệu cũ được giữ để truy xuất lịch sử, không coi là hướng dẫn triển khai hiện tại.

## Trách nhiệm
- ESP32: đọc PIR/PAJ, điều khiển đèn/quạt, phục vụ web cục bộ và MQTT TLS. Bộ nạp duy nhất: deployment/thonny. Các file sao chép nguyên byte, SHA256 đối chiếu với esp32/. Không nạp arm_now.py, lab_physical01.py, physical01_bridge.py hoặc physical01_policy.py trong bộ chuẩn này. Không thay chương trình trên board trong đợt chuẩn hóa.
- Kali VM: máy thử nghiệm độc lập, không phải nút trên dashboard. Tấn công/probe vào dịch vụ broker/gateway trong phạm vi lab đã cho phép. Không mặc định truy cập được plaintext loopback từ Kali.
- Suricata: IDS thụ động tại interface broker Docker, chỉ capture TCP1883/8883. Không quan sát HTTP80 của board nếu lưu lượng không đi qua interface này. Không giải mã MQTT TLS, không nhìn USB, không trực tiếp chặn. Đọc TCP metadata và MQTT plaintext. HOME_NET phải khớp subnet broker hiện tại.
- Wazuh: thu EVE, log broker, event Collector và audit SOAR; áp dụng rule và lưu alert. Rule 110180 mới lưu telemetry vận hành thật phục vụ tương quan; không gọi telemetry/audit là tấn công.
- Agent: công cụ đọc Wazuh Indexer qua TLS; metadata incident từ SQLite SOAR. Mô hình tự chọn thứ tự điều tra, đọc incident/rule/activity rồi sinh kết luận, giả thuyết, điểm chưa rõ và đề xuất. Không khóa summary theo rule và không dùng bảng rule để giả làm suy luận của mô hình. Feature extractor tính số sự kiện theo loại, thời gian quan sát và tần suất của mẫu alert; không tạo điểm rủi ro hoặc xác suất tùy tiện. Không có mẫu không có nghĩa thiết bị không hoạt động. Fallback có nhãn, không coi là suy luận LLM.
- SOAR: mở incident idempotent, kiểm tra bằng chứng, danh tính và thời hạn; mô hình chỉ đề xuất. Cô lập MQTT cần đề xuất Agent hợp lệ trên web, phê duyệt một lần, và kiểm tra độc lập của engine. Adapter hiện có restrict/restore ACL. Không sửa firmware hoặc tự chặn IP NAT. Tác vụ read-only collect_network_evidence truy vấn Wazuh cùng nguồn/cửa sổ, lưu bằng chứng và audit; Agent đề xuất thu bằng chứng cho case mạng mới thì monitor có thể thực thi tác vụ đọc này.

## Luồng tự động
Dashboard server chạy monitor nền chu kỳ 10 giây, đọc alert Wazuh trong cửa sổ lặp 120 giây, chống tạo trùng incident. Incident an ninh mới vào hàng đợi Agent độc lập. LLM không khóa đồng bộ SIEM hoặc thao tác SOAR. Không tự phê duyệt hoặc tự cô lập. Sai truy vấn SIEM không dùng snapshot cũ một cách im lặng. Case đã nhập từ FULL nhưng không còn alert gốc có thể không phân tích lại được; hiển thị lỗi, không bịa dữ liệu.

## Hai giao diện tự xây
1. http://127.0.0.1:8765/ — tổng quan vai trò, số liệu thật, phát hiện và audit.
2. http://127.0.0.1:8765/defender — chọn case, xem nguồn bằng chứng, tính toán mẫu, kết luận Agent, đề xuất và duyệt phản hồi.
/physical01 và /tamper giữ alias để link cũ không hỏng. Màn mô phỏng plug-01 không còn là trang chủ. Web ESP32 giữ nguyên; Wazuh chính thức tại https://127.0.0.1:8443/.

## Phát hiện mạng mới
- SID2000001: 20 SYN/5s trên mỗi nguồn quan sát tới1883/8883 → Wazuh110170. Là điều kiện kết nối dồn dập, chưa chứng minh DoS hay ý đồ ác ý; NAT hoặc client reconnect lỗi có thể gây báo động.
- SID2000002: PUBLISH plaintext vào lab/devices/.../commands →110171. Chứng minh topic xuất hiện trên wire, chưa chứng minh broker chấp nhận hay thiết bị thực thi.
- SID1000001/110110 chỉ kiểm tra đường truyền log, giữ riêng khỏi phát hiện mạng.

## Kịch bản từ Kali — phân tách attacker/defender
Kali VM là nơi duy nhất chạy script tấn công. Windows không chạy thay Kali; dashboard không có nút phát sinh tấn công. ESP32 giữ firmware vận hành bình thường, không cài module tấn công hoặc tạo log giả.

```text
Kali VM ── TCP/MQTT TLS:8883 ──> Broker Docker ──> Command Gateway ──> ESP32
                                     │                  │               │
                               Suricata EVE       log gateway      event MQTT
                                     └──────────────────┴───────────────┘
                                                        ↓
                                                  Wazuh Indexer
                                                        ↓
                                              AI Agent đọc bằng chứng
                                                        ↓
                                             SOAR kiểm tra và thực thi
                                                        ↓
                                              audit / kiểm chứng lại
```
Suricata ở interface broker: nhìn thấy metadata TCP của TLS, không đọc nội dung lệnh được mã hóa. Event MQTT của board đi qua Collector. Log gateway được ghi NDJSON và mount read-only riêng vào Wazuh; stdout container không được coi là alert SIEM.

| Kịch bản | Hành động tại Kali | Bằng chứng cần có | Trạng thái |
|---|---|---|---|
| 1. Vượt quyền MQTT | Tài khoản lab quyền thấp publish vào topic request được bảo vệ | Broker từ chối, Wazuh 110101, kết luận Agent và audit phản hồi thực tế | Chưa chạy Kali trong đợt này |
| 2. Replay lệnh ứng dụng | Tài khoản node-red được cấp cho lab gửi lại cùng command_id trong hạn | Lượt đầu và lượt trùng được tương quan; gateway hiện đã chống trùng; log gateway đã vào Wazuh, rule 110190 đã kiểm thử offline | Phòng thủ đã triển khai, chưa chạy Kali |
| 3. Kết nối dồn dập có giới hạn | Tối đa 25 kết nối TCP tới broker TLS | Suricata SID2000001 → Wazuh110170 → Agent → SOAR thu bằng chứng | Mới kiểm thử offline; chưa chạy Kali |

Kịch bản 2 giả định tài khoản điều khiển đã bị lộ/được cấp trong lab; không gọi đây là bẻ TLS hoặc tấn công không cần tài khoản. Không bỏ chống replay để ép demo thành công. Kịch bản 3 kiểm chứng phát hiện ngưỡng, không mặc định là DoS thành công.

SOAR phải ghi rõ hành động: thu bằng chứng/kiểm tra bảo vệ là thao tác đọc; restrict/restore ACL là thay đổi cần phê duyệt và adapter hiện thực. Broker tự từ chối không được ghi thành SOAR đã chặn. Không gán IP NAT thành danh tính Kali hay tự chặn IP đó.

Mỗi lượt thử có thời gian UTC, command_id/run_id nếu phù hợp, bằng chứng Kali và document ID Wazuh riêng. Thiếu mắt xích ghi NOT_RUN/FAIL, không dùng log mô phỏng hoặc kết quả offline thay kết quả thật. Phần phòng thủ đã triển khai và cách kiểm chứng: docs/DEFENSE_CURRENT.md. Hướng dẫn Kali hiện có: docs/KALI_CURRENT.md.

## Giới hạn
Mô hình local qwen3:4b cần đánh giá chất lượng ngữ nghĩa theo từng báo cáo; schema/citation đúng không chứng minh suy luận đúng. Không cam kết độ chính xác tuyệt đối. Độ trễ LLM tách riêng khỏi thời gian nhận alert. PAJ đã sửa khởi tạo chọn bank 0 và kiểm tra trên board thật; không cần thay chân GPIO. MQTT/Wi-Fi có log mất kết nối, không tự quy kết là tấn công. Chưa có adapter chặn IP/gateway rate-limit; phải thiết kế điểm thực thi và kiểm chứng NAT trước khi thêm.
