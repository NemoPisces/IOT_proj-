# SC-PHYSICAL-01 — Chuyển bài thử sang đảo NEAR/FAR

> Cập nhật bước5: account/ACL đã được triển khai, ba file lab đã có trên ESP32
> và import được trên MicroPython thật. Board vẫn chạy main.py chuẩn, chưa arm
> hoặc đảo mapping. Xem physical01-step5-report.md; trạng thái chưa-upload phía
> dưới mô tả thời điểm chuẩn bị trước bước5.

Theo yêu cầu mới, không dùng đảo LEFT/RIGHT làm tình huống chính.

| Trạng thái | Đưa gần / NEAR | Đưa xa / FAR |
|---|---|---|
| Baseline | Bật cả hai quạt | Tắt cả hai quạt |
| Phiên lab can thiệp | Tắt cả hai quạt | Bật cả hai quạt |
| Khôi phục | Bật cả hai quạt | Tắt cả hai quạt |

Action lấy từ source thực tế: poll_gesture gọi set_all cho NEAR/FAR, vì thế có
thể quan sát ảnh hưởng trực tiếp trên hai quạt. LEFT/RIGHT/UP/DOWN, PAJ register
table, GPIO7/6, SSR5 và relay polarity không đổi.

## Bản phần mềm chuẩn bị

`esp32/lab_physical01.py` là entry lab riêng, không sửa mapping chuẩn trong main.py.
Import module không tự arm. Người quản trị phải gọi run_inverted tại local REPL.
Chỉ kích hoạt khi MQTT đã kết nối; nếu không có MQTT trong30s thì hủy phiên.
Mặc định lease60s, tối đa120s; tối đa4 hành động NEAR/FAR trong chế độ đảo.
Timeout, mất MQTT hoặc dừng phiên khôi phục mapping và gửi OFF hai quạt một lần.
Khởi động lại board chạy main.py chuẩn, không tự arm lại.

Các event mới: gesture_mapping_changed, gesture_mapping_evaluated và
gesture_mapping_restored. Trace có raw_gesture, expected_action, executed_action,
mapping version/checksum và correlation ID. Fan-control events cùng lượt có thể
liên kết correlation ID qua wrapper. physical_verification luôn chờ người quan sát.

Đây là mô phỏng can thiệp được quản trị viên cho phép; chưa phải khai thác lỗ hổng.
Đã chuẩn bị Gate/Bridge cho request từ Kali, nhưng chưa upload hoặc triển khai
account/ACL nên đường Kali→mapping chưa hoạt động live. Xem physical01-remote-deployment-plan.md.
Chưa đổi ACL hoặc mở endpoint. Wazuh/SOAR/AI cho
mapping chưa được triển khai đầy đủ; không dùng alert/response SC01 cũ để nghiệm thu.

## Trạng thái kiểm chứng

- Mapping chuẩn và đảo, TTL, mất kết nối, giới hạn hành động: test offline.
- GPIO fake xác minh FAR chỉ ghi ON một lần, không ghi OFF rồi ON để tạo hiệu ứng.
- Chưa upload module lab lên board hoặc kích hoạt đảo mapping trong lượt này.
- Chưa xác minh fan quay thật, detection mapping hoặc recovery vật lý: NOT_RUN.

## Thao tác local sau khi được chọn triển khai bản lab lên board

Giữ main.py chuẩn. Chỉ thêm lab_physical01.py, giữ bản sao chương trình đang chạy.
Sau khi dừng ứng dụng và kiểm tra tải/quạt sẵn sàng, người quản trị có thể chủ động
gọi tại Shell Thonny:

```python
import lab_physical01
lab_physical01.run_inverted(seconds=60, max_actions=4)
```

Đây là hướng dẫn chuẩn bị, không phải lệnh đã chạy trên board. Khi MQTT ONLINE,
đưa xa một lần, quan sát fan, rồi đưa gần một lần để tắt. Không vẫy tay liên tục.
Sau TTL quẹt lại theo baseline để kiểm chứng recovery. Cần log và người quan sát
trước khi ghi PASS. Ctrl+C kết thúc lab và đưa hai quạt OFF; reboot chạy baseline.
