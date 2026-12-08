# SC03 — bảo vệ chức năng chiếu sáng theo PIR

Thay thế burst mạng trong ba bài thử chính. Lịch sử IDS vẫn giữ nguyên.
Firmware ESP32, GPIO, PAJ7620U2 và giao diện board không thay đổi.

## Giả định và phạm vi

Kali dùng tài khoản điều khiển MQTT `node-red` đã lộ trong lab. Đó là giả định
xâm phạm tài khoản, không phải khai thác hay vượt ACL. Hai lệnh hợp lệ đổi đèn
sang manual và OFF làm PIR không còn tự bật đèn. Không thay dữ liệu cảm biến.

Chỉ cảnh báo trong phiên có người bật chính sách yêu cầu AUTO, có baseline AUTO
từ Wazuh còn mới. Không coi thao tác manual bình thường là tấn công.
Suricata thụ động không giải mã nội dung MQTT TLS; Wazuh lấy bằng chứng nghiệp vụ
từ telemetry thiết bị do Collector chuẩn hóa, Gateway audit và audit policy host.

## Flow và tiêu chí

1. Trên Defender, kiểm tra telemetry hiện tại. Đèn phải ở AUTO. Đi trước PIR và
   nhìn thấy đèn bật/tắt đúng; ghi nhận quan sát, không dùng GPIO thay cảm biến đèn.
2. Bấm **Bật bảo vệ 30 phút**, nhập tên và phê duyệt. Server đọc baseline thật
   từ Wazuh; không gửi lệnh thay đổi board. Trạng thái `armed` mới được test.
3. Trên Kali dùng attack.py mới: `python attack.py light --execute | tee kali-light.jsonl`.
   Có đúng hai request, command_id riêng, không vòng lặp. PUBACK 0 chỉ chứng minh
   broker nhận; đối chiếu lệnh thực thi và trạng thái board trong Wazuh.
4. Đi trước PIR, giữ chuyển động khoảng 15–20 giây để có ít nhất hai snapshot thật.
   Quan sát đèn không tự bật. Detector cần hai producer event khác nhau, cùng boot
   baseline, cách nhau 2–30 giây; manual, motion=true, light=false. Snapshot auto,
   đèn ON hoặc đổi boot ngắt chuỗi. PIR LOW giữa các xung không xóa hai quan sát
   chuyển động vì đèn vẫn manual/OFF; không yêu cầu người đứng yên giữ PIR HIGH.
   Dữ liệu phải mới, không retained,
   không duplicate, không fixture, không mô phỏng; hai mốc device/collector/indexer
   được đối chiếu. Quét vượt giới hạn thì báo lỗi, không suy luận thiếu dữ liệu.
5. Detector host phát sinh `light_policy_violation`, chứa tham chiếu baseline và
   hai document gốc, vào journal SOAR thật. Wazuh thu `/soar/audit.ndjson` và tạo
   **110200, level 9**. Đây là detector tương quan có quy tắc, không phải kết luận AI.
6. Monitor tạo incident. Agent dùng mô hình Ollama và công cụ truy vấn Wazuh,
   tự phân tích và chọn đề xuất. Không hardcode Agent phải đề xuất recovery.
   Fallback không đủ điều kiện thực thi. LLM dùng CPU nên không phải phản hồi tức thì.
7. SOAR đọc lại chính xác ba document được journal ghi nhận để kiểm chứng.
   Nếu Agent đề xuất `restore_light_auto`, UI cho duyệt. Server kiểm lại report,
   live-query trace, alert ref, phiên bảo vệ còn hạn tối đa 30 phút, cùng boot và
   bằng chứng gốc. Trước khôi phục phải có state mới dưới 45 giây vẫn MANUAL/OFF;
   không khôi phục dựa vào alert lịch sử khi thiết bị đã về AUTO.
8. Sau người duyệt, SOAR cài `light-hold.json`: Gateway chặn set_light và chuyển
   manual; vẫn cho AUTO, quạt/cử chỉ không bị khóa. SOAR gửi một lệnh AUTO qua broker
   loopback bằng credential hiện có (không ghi mật khẩu ra argv/log). Chỉ báo
   `restored_software_verified` khi Wazuh có command_executed cùng ID và state
   AUTO mới sau lệnh. Timeout ghi lỗi, giữ khóa tới khi kết thúc hoặc hết phiên.
   Nếu Agent chỉ đề xuất điều tra hoặc báo cáo không qua kiểm tra, analyst có thể
   chọn đường **Analyst quyết định khôi phục AUTO**, ghi lý do 20–300 ký tự và
   phê duyệt riêng. SOAR vẫn kiểm chứng độc lập toàn bộ bằng chứng/state; audit
   ghi `approval_basis=analyst_override`, tuyệt đối không ghi là AI đề xuất.
9. Đi trước PIR và xác nhận đèn bật/tắt thực tế. Nút xác nhận ghi rõ human observation.
   Cuối bài bấm **Kết thúc phiên & gỡ khóa MQTT đèn**. Khóa tự hết hạn theo phiên.

## Giới hạn phải công bố

- Chưa cô lập HTTP trực tiếp trên ESP32. Attacker cùng LAN vẫn có thể dùng web;
  hold chỉ bảo vệ đường Gateway MQTT. Không tuyên bố cô lập toàn thiết bị.
- node-red là danh tính dịch vụ chung: không quy kết người dùng hay IP Kali chỉ
  từ tài khoản hoặc trạng thái. Không khóa toàn tài khoản này, tránh mất recovery.
- Telemetry và RTC/firmware được tin trong bài này; không chống firmware giả mạo.
- Đèn thật cần người quan sát; chưa có cảm biến quang phản hồi độc lập.
- Chỉ khi phát hiện, báo cáo Agent, audit thực thi, software confirmation và human
  confirmation đều có bằng chứng mới kết luận test toàn luồng đạt.

## CLI phòng thủ

`scripts/light_defense.py status` chỉ đọc; `arm`, `recover --incident ID`, `release`,
`confirm-physical --incident ID` đều yêu cầu `--approve --operator TEN`.
Không gọi script responder_restore.py legacy cho SC03 này.

## Kiểm thử

`tests/test_light_defense.py` chạy offline, dữ liệu test không đưa vào SIEM thật.
Kết quả test hardware ghi riêng sau khi người dùng chạy Kali và quan sát board.
