# Kết quả SC03 đèn PIR — 12/11/2026

Case: `0ae5e3eab8354f6a8ddec2150bdfef9f`, Wazuh 110200 level 9, đã đóng.
Firmware và giao diện board không được nạp/sửa trong bài thử này.

| Mốc giờ Việt Nam | Bằng chứng thực tế |
|---|---|
| 16:00:56 | Bật chính sách 30 phút, baseline AUTO từ Wazuh; người dùng xác nhận PIR/đèn bình thường |
| 16:05 | Lượt Kali đầu: manual/OFF có thực thi; detector bỏ lỡ do xóa chuỗi giữa xung PIR LOW. Lượt này KHÔNG PASS. Bằng chứng được giữ nguyên |
| 16:06:04 | Người vận hành đổi lại AUTO qua web, chưa phải SOAR |
| 16:08:52–55 | Lượt Kali lại, command IDs `c1babc025f5b4265898c8a86b603c2ee-mode` và `-off`, board thực thi |
| 16:09:02 | Wazuh 110200, document `i9oEz6EBghhSO-txkiVY`; hai trạng thái nguồn cách nhau 4,098 giây báo manual/motion=true/light=false |
| 16:09–21 | SOAR kiểm chứng ba document gốc. Hai báo cáo mô hình thật còn diễn đạt sai số đo; guard chặn dùng để thay đổi chính sách. Không sửa nội dung AI để giả đạt |
| 16:24:18 | Người dùng duyệt nhánh analyst; SOAR cài hold MQTT và gửi AUTO một lần |
| 16:24:19 | Wazuh có command_executed và state AUTO cùng mã `37a54edc0c2c416989a6a3ae930cea6b` |
| 16:24:28 | SOAR ghi software recovery verified |
| 16:25:19 và 16:25:21 | Kali thử lại; cả hai CID `182164697e954bf18c1280c6d494cc80-mode` và `-off` bị Gateway từ chối `light_protection_hold`, Wazuh 110191. Truy vấn hai CID: không có forward/execution |
| Sau kiểm thử lại | Người dùng xác nhận đèn tự bật/tắt bình thường theo PIR; audit ghi rõ human observation |

## Kết luận có giới hạn

Đạt nhánh phát hiện → kiểm chứng SIEM → analyst duyệt → SOAR khóa lệnh MQTT đèn,
khôi phục AUTO → xác minh software → người dùng xác nhận đèn → thử lại bị chặn.
Audit ghi `approval_basis=analyst_override`, không nhận là AI đề xuất khôi phục.
Case được đóng sau kiểm chứng.

**Chưa đạt nhánh Agent tự đề xuất recovery có báo cáo chính xác.** Mô hình CPU
mất 224–236 giây và có diễn đạt sai giữa ngưỡng/khoảng cách mẫu/thời gian liên tục.
Báo cáo gốc giữ nguyên, được đánh dấu không đạt validation; cần cải thiện trước
khi chấp nhận nhánh phản hồi từ mô hình. Agent đã truy vấn Wazuh và đề xuất tác vụ
điều tra, SOAR đã thực hiện kiểm chứng chỉ đọc; không được coi đó là chặn.

HTTP trực tiếp ESP32 chưa bị khóa. Không tuyên bố cô lập toàn thiết bị. Chỉ khóa
lệnh đèn qua Gateway MQTT; quạt/cử chỉ không bị khóa. Hold của phiên này hết hạn
16:30:56; có thể kết thúc phiên sớm bằng nút tương ứng. Đèn giữ AUTO sau khi hold
hết hạn, nhưng Gateway cho phép điều khiển đèn bình thường trở lại.

187 kiểm thử phần mềm và 9 hợp đồng Wazuh offline đạt. Không đưa fixture vào
luồng SIEM thật. Evidence theo máy: `.local-deploy/validation/defense/light-*`;
journal và artifact gốc ở `evidence/local/soar`, báo cáo mô hình ở `evidence/local/ai`.

Kết quả Agent mới nhất lúc bàn giao: deterministic_fallback; lý do local_model_unavailable_or_timeout; thời gian 300.005 giây. Fallback không có quyền kích hoạt khôi phục và không được tính là AI đạt.
