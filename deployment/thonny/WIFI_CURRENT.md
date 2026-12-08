# Wi-Fi hiện tại

Đã cập nhật SSID và mật khẩu trong config.py; MQTT broker: 10.217.38.2:8883, tên TLS iot-broker.lab. Không đổi mã điều khiển hay GPIO.

## Nạp cấu hình qua Thonny
1. Mở deployment/thonny/config.py trên máy Windows.
2. Lưu một bản lên MicroPython device, đường dẫn /config.py ở GỐC. Không lưu vào /physical01_backup/config.py vì chương trình chính không dùng cấu hình backup đó. Giữ bản sao cấu hình đang chạy trước khi ghi đè.
3. Khởi động lại board để main.py nạp cấu hình mới. Kiểm tra Shell có địa chỉ Wi-Fi mới và kết nối MQTT. Chạy riêng config.py bằng F5 không khởi động ứng dụng.

Chỉ cần thay config.py nếu board đã có đúng runtime. Không nạp lại main.py, thư viện hay firmware để đổi Wi-Fi. Chưa xác nhận upload hoặc kết nối board trong lượt sửa này do Thonny không cấp quyền điều khiển.

## Kali
Gói riêng đã cập nhật: PROJECT/.local-deploy/kali-private/config.private.json.
Đặt host_ip=10.217.38.2 trong config riêng trên Kali; sửa dòng iot-broker.lab trong /etc/hosts thành:

    10.217.38.2 iot-broker.lab

Không giữ ánh xạ cũ trùng tên. Giữ xác minh TLS bằng CA hiện có. Trước kịch bản, kiểm tra kết nối từ Kali:

    openssl s_client -connect 10.217.38.2:8883 -servername iot-broker.lab -CAfile ca.pem -verify_return_error </dev/null

Đây chỉ là kiểm tra TLS, không gửi lệnh thiết bị. Kịch bản 1 leo quyền Gateway cần kiểm tra đúng runtime/cấu hình Gateway đang dùng; script attack.py acl chỉ là phần publish bị chặn, không phải toàn bộ kịch bản leo quyền. Không dùng việc TLS thông làm bằng chứng kịch bản đã thành công.

## Đã kiểm tra trên Windows
Broker và Collector healthy; TLS broker xác minh được CA/tên máy chủ; Suricata cùng namespace với broker. Bộ nạp có manifest hợp lệ. Chưa kiểm tra upload, telemetry mới của ESP32 hoặc đường kết nối từ Kali.

Cấu hình Docker hiện chỉ publish TLS trên địa chỉ LAN. Hai binding non-loopback cùng container port đã gây lỗi khởi động trên máy này; có báo cáo tương tự tại https://github.com/docker/desktop-feedback/issues/845. Không mở cổng trên mọi interface để xử lý lỗi.
