# Phase 0 — Báo cáo kiểm tra

Sau xác nhận người dùng: đã kiểm tra smart_home_2fans_pir_gesture_fixed.py, AST PASS; không sửa hoặc chạy trên board. SHA256: `2e88a2fb9a9446a1a1960ab58afde840803ab18612bbd27286ed357648a14b1c`. Các kiểm tra file cũ sau đây là snapshot trước cập nhật.

Không có runtime IoT tests trong Phase 0. Không dùng AST pass để khẳng định MicroPython/board hoạt động.

| Command/check đã chạy | Kết quả thực tế |
|---|---|
| `Get-ChildItem -Force` ở `F:\iot` | Hai file ESP32, không có project khác |
| `git status --short --branch` ở `F:\iot` trước tạo project | Fail: not a git repository |
| `docker version` | CLI 29.6.1; Server fail missing named pipe |
| `docker compose version` | Pass: v5.3.0 |
| `docker info --format '{{json .}}'` | Fail daemon; object rỗng không có giá trị xác minh server |
| `py -0p`, `py -3 --version`, `git --version` | Python 3.14.6, Git 2.55.0 |
| CIM OS/CPU, `Get-PSDrive -Name C,F` | Snapshot tài nguyên trong environment-assessment |
| `wsl --status`, `wsl --list --verbose` | WSL2; Ubuntu-24.04 và docker-desktop stopped |
| `Get-NetAdapter`, `Get-NetIPAddress -AddressFamily IPv4`, `Get-NetRoute` | Wi-Fi + VMware/Hyper-V + VPN; chưa xác minh capture path |
| TCP listener filter cho 1883/8883/1880/443/1514/1515/55000/9200 | Không trả record tại thời điểm khảo sát |
| `Get-CimInstance Win32_SerialPort` | Không trả record, chưa test board |
| `tshark.exe --version` bằng full path | Pass 4.6.4, PATH không có tshark |
| `ast.parse` mã gốc (không import/chạy code) | main.py fail dòng 1; smart_home_2_fans_gesture.py pass |
| `Get-FileHash -Algorithm SHA256` | Baseline ở esp32/integration-guide.md |

Lỗi công cụ khi khảo sát: đọc mã lần đầu bị AST error ở file main.py; lần tiếp theo stdout CP1252 không in được tiếng Việt. Đã chạy lại bằng `py -3 -X utf8` và redact dòng liên quan credential. Không sửa file gốc để xử lý lỗi đọc.

## Giới hạn

Kiểm tra bảo toàn cuối phiên: file gesture có SHA256 trùng baseline. `main.py` không còn ở đường dẫn gốc; kiểm tra hash cho file đó thất bại `FileNotFoundError`. Agent không xóa/di chuyển file, không suy đoán tác nhân và không tự khôi phục. Script xác minh đầu tiên dừng vì file thiếu, nên các kiểm tra tài liệu được chạy lại riêng.

Đã khởi tạo Git tại `F:\iot\hybrid-iot-security`, chưa commit. `git check-ignore` xác nhận `.env`, `esp32/config.py`, `secrets/test.key`, `evidence/local/test.json` và `infrastructure/mosquitto/password_file` bị ignore. Các thư mục implementation chỉ chứa `.gitkeep`.

Kiểm tra chạy lại đạt: UTF-8 và liên kết local của 11 file Markdown; SHA256 file gesture không đổi; chưa tạo Compose service hoặc firmware integration của phase sau.

Chưa khởi động Docker/WSL/VM, chưa cài package, chưa có broker/pub-sub, chưa xác minh certificate, không capture packet, không chạy Suricata/Wazuh/SOAR. Không kiểm tra firmware/PSRAM/relay vật lý. Những phần này giữ trạng thái chưa kiểm thử.

## Nguồn thiết kế

- [Docker Desktop networking](https://docs.docker.com/desktop/features/networking/networking-how-tos/): giới hạn bridge và port forwarding.
- [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html): sizing all-in-one.
- [Suricata Quickstart](https://docs.suricata.io/en/latest/quickstart.html): xác định interface trước capture. Trang latest có thể là development; chọn stable release và pin ở Phase 5.

Các nguồn được tra ngày 2026-10-27; chưa chọn hoặc cài version Wazuh/Suricata từ tài liệu này.
