# Bộ nạp Thonny — ESP32-S3
Chỉ nạp 6 file runtime ở gốc và mqtt_as/__init__.py, giữ nguyên đường dẫn trên board. Không nạp README hay MANIFEST.
main.py: điều khiển PIR/đèn/quạt/cử chỉ và web thiết bị.
web_ui.py: giao diện điều khiển cục bộ.
mqtt_bridge.py: kết nối MQTT TLS, phát telemetry và nhận lệnh.
command_policy.py: kiểm tra lệnh/TTL/chống trùng; cần giữ để bảo vệ thiết bị.
config.py: cấu hình cục bộ có mật khẩu, không công khai.
ca.der: CA xác minh broker; mqtt_as: thư viện MQTT MicroPython.
Không có AI, SOAR, Suricata, script tấn công hoặc module arm/lab trong bộ nạp.
Từng file được sao chép nguyên byte từ esp32/ và có SHA256 trong MANIFEST.json.
Không tự nạp lại lên board trong đợt chuẩn hóa này. Không xóa file trên board khi chưa kiểm kê và sao lưu.

Không nạp mã lab_physical01/physical01_bridge/physical01_policy/arm_now. Những file lịch sử trong esp32/ vẫn được giữ để bảo toàn dự án gốc; deployment/thonny là bộ nạp hiện tại.
