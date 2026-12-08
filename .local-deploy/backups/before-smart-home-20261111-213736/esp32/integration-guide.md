# ESP32 — Kiểm kê và kế hoạch tích hợp Phase 4

**Hướng dẫn hiện hành Phase 4:** [INSTALL.md](INSTALL.md). Đã tạo bản tích hợp riêng và kiểm thử trên host; chưa upload hoặc nghiệm thu board. Các ghi chú phía dưới là lịch sử Phase 0–3; timing đúng của baseline hiện tại là HIGH800ms, LOW3s và rearm3000ms, không phải các giá trị cũ bên dưới.

**Cập nhật cuối Phase 2:** file baseline ngoài repository đã thay đổi so với hash lịch sử bên dưới; agent không sửa file. Hash quan sát mới là `F8963BAC40636B3B7EDBFDF961929C54AC1B3CD5008A791B5B1CDECC9ED1EC0D`. Phải đọc lại source hiện hành trước khi tích hợp Phase 4. Xem [báo cáo Phase 2](../docs/phase-2-verification.md).

Baseline Phase 4: `F:\iot\smart_home_2fans_pir_gesture_fixed.py`. Giữ PIR GPIO4, đèn GPIO5, LIGHT_ACTIVE, auto/manual và /light/*; xác nhận HIGH 400 ms, tắt sau LOW 5 giây, warmup cấu hình 0 giây. Có local IOT_EVENT, chưa có MQTT. Dùng device ID esp32-s3-01. SHA256: `2e88a2fb9a9446a1a1960ab58afde840803ab18612bbd27286ed357648a14b1c`. Nội dung nguồn cũ dưới đây chỉ là lịch sử.

**Chưa tạo `main.py` tích hợp, chưa flash, chưa chạy board.** Nguồn ứng viên: `F:\iot\smart_home_2_fans_gesture.py`. File `F:\iot\main.py` có lỗi parse ở dòng 1 tại lần đọc đầu, nhưng không còn ở workspace tại lần kiểm tra cuối. Agent không xóa/di chuyển file và không tự khôi phục. Hash main.py bên dưới là baseline ban đầu; hash file gesture đã xác minh lại không đổi.

| Chức năng | Cấu hình giữ nguyên |
|---|---|
| Fan 1 | GPIO7, `FAN1_ACTIVE` độc lập |
| Fan 2 | GPIO6, `FAN2_ACTIVE` độc lập |
| PAJ7620U2 | SDA GPIO8, SCL GPIO9, I2C 0x73 |
| LEFT / RIGHT | Chọn Fan 1 / Fan 2 |
| UP / DOWN | Bật / tắt quạt đã chọn |
| NEAR / FAR | Bật / tắt cả hai |
| Web | Trang `/`, status `/status`, endpoints fan/all |

SHA256 baseline:

```text
main.py
98EF83D6C369DAC5AC7096A7382CA6067591E86083E8FA1256BD8D12E0E39B89
smart_home_2_fans_gesture.py
29D0BB3639BBA1E6A48F2BE7267ACBBDEA6F49A41D328EBDC5DF3B8A1616DB6A
```

Phase 4 sẽ tạo bản riêng trong thư mục này, dùng `config.example.py` không có secret và local `config.py` ignored. Giữ driver/initialization PAJ và gesture mapping. Bọc `set_fan`/`set_all` để thêm source và event; state publication không tạo lại command. MQTT polling/reconnect có backoff, không chặn gesture/Web khi broker mất kết nối; Wi-Fi startup hiện chờ rồi raise nên phải xử lý degraded mode trong bản mới. HTTP handler hiện có thể block đến 3 giây; cần giới hạn thời gian khi tích hợp.

Thêm validation fan ID, boolean state, command ID, TTL, deduplication, heartbeat và LWT. Quy định boot OFF theo code hiện tại; mất MQTT không tự động đổi quạt mà giữ điều khiển local, trừ policy được người dùng chọn sau. Không coi trạng thái GPIO là feedback cơ khí.

Quy trình phần cứng ở Phase 4: người dùng backup file từ board → đối chiếu bản chạy thật → điền secrets local → upload thủ công bản tích hợp theo guide → test polarity và sáu gesture → test Web → test MQTT/reconnect/duplicate/invalid commands → cung cấp kết quả trước Phase 5. Khôi phục bằng bản backup nếu lỗi. Hiện chưa có cổng serial được liệt kê; không tự đoán cổng COM hoặc IP board.
