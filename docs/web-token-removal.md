# Bỏ token HTTP theo yêu cầu người vận hành

Ngày 01/11/2026. Người dùng yêu cầu bỏ token Web sau khi gặp HTTP403.
Đã sửa `esp32/main.py` và `esp32/web_ui.py` trên laptop và trên ESP32 thật COM3.
Đã bỏ placeholder token khỏi `esp32/config.example.py`. Giá trị cũ trong config.py
local/board nếu còn tồn tại không còn được dùng bởi HTTP handler; không công bố giá trị.

HTTP status và điều khiển tiếp tục kiểm tra WEB_ALLOWED_CLIENTS. Không đổi IP
allowlist, GPIO, gesture mapping, MQTT credentials, TLS hoặc broker ACL.
Đây là thay đổi ứng dụng MicroPython được yêu cầu riêng, không flash firmware runtime.

## Bằng chứng

- Board báo WEB_TOKEN_REMOVED; IP_ALLOWLIST_PRESERVED; BACKUPS_SAVED.
- Khởi động lại main.py có sẵn sau khi reload module web_ui.
- GET http://10.33.162.27/status từ laptop, không có X-Control-Token: HTTP200.
- Response sensor=true, fans=[false,false], selected=1; đây là trạng thái GPIO.
- HTML nhận từ board không còn prompt Local control token hoặc iotControlToken.
- `pytest tests/test_esp32_web_access.py -q`: 4 PASS, kiểm tra handler thật bằng
  stream giả, gồm allowed IP không token, denied IP không được điều khiển, và UI.
- Snapshot HTTP: `evidence/local/web-token-removal/verification.json`.

## Backup và rollback

Laptop lưu originals tại `evidence/local/web-token-removal/main.py.before` và
`web_ui.py.before`. Board lưu `main.py.before_web_token_removal` và
`web_ui.py.before_web_token_removal`. Các bản sao không ghi đè nếu đã tồn tại.

Muốn khôi phục, dừng ứng dụng và chép hai file backup về tên gốc trên đúng
môi trường. Reload module web_ui trước khi chạy lại main.py. Khi phục hồi bản
token cũ, phải nhập đúng token của cấu hình trên board; không bỏ IP allowlist.

Không dùng checksum source baseline trước thay đổi để khẳng định main.py và
web_ui.py vẫn nguyên bản. Audit physical01 trước đó là snapshot lịch sử;
mapping/driver và hai file MQTT policy/bridge không bị thay đổi trong lượt này.
