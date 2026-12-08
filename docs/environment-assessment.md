# Phase 0 — Khảo sát môi trường

Baseline hiện hành: `F:\iot\smart_home_2fans_pir_gesture_fixed.py`. Đã kiểm tra AST và giữ nguyên SHA256. PIR GPIO4, đèn GPIO5; PAJ GPIO8/9; quạt GPIO7/6. Thông tin file cũ dưới đây là lịch sử Phase 0.

Ngày khảo sát: 2026-10-27, múi giờ Asia/Bangkok. Chỉ kiểm tra local, không scan thiết bị LAN, không truy cập board, không thay đổi firewall hoặc VPN.

| Hạng mục | Quan sát thực tế | Kết luận |
|---|---|---|
| Workspace | `F:\iot`, hai file Python, chưa có Git repository | Tạo repository riêng ở `hybrid-iot-security/` |
| OS | Windows 11 Pro, 10.0.26200, 64-bit | Phù hợp host phát triển |
| CPU | i7-11850H, 8 cores / 16 logical processors | Đủ cho lab nhỏ, cần giới hạn tài nguyên |
| RAM | 31.71 GiB tổng, 16.54 GiB trống tại khảo sát | Khả thi; cần đóng ứng dụng nặng khi chạy toàn bộ |
| Disk | C: trống 133.18 GiB; F: trống 319.25 GiB | Theo dõi riêng Docker VHDX và disk VM |
| Docker CLI | 29.6.1, context `desktop-linux` | Có client |
| Docker Compose | v5.3.0 | Có CLI; chưa kiểm tra deployment |
| Docker Engine | Không tìm được named pipe `dockerDesktopLinuxEngine` | Chưa thể chạy container; không diễn giải output rỗng của `docker info` thành trạng thái daemon |
| WSL | WSL2; Ubuntu-24.04 và docker-desktop đều Stopped | Có đăng ký distro, chưa xác minh khả năng khởi động |
| Virtualization | `VirtualizationFirmwareEnabled=False`, `HypervisorPresent=True` | Kết quả cần đối chiếu lúc khởi động Docker/VM; không kết luận BIOS tắt chỉ từ một trường WMI |
| Python | `py -3`: 3.14.6; `python.exe` trên PATH là WindowsApps alias | Dùng launcher `py`; dự kiến runtime container Python 3.11, pin dependency và kiểm thử sau |
| Git | 2.55.0.windows.3 | Có thể quản lý repository mới; không tự commit |
| Wireshark | `C:\Program Files\Wireshark\tshark.exe`, 4.6.4 | Binary chạy được; chưa kiểm tra driver capture hoặc quyền bắt gói |
| tcpdump | Không tìm thấy trên Windows PATH | Chuẩn bị trên Ubuntu ở Phase 5 |
| Serial | Truy vấn Win32_SerialPort không trả về cổng | Chưa chứng minh board đang kết nối; không đồng nghĩa board hỏng |
| Port | Không thấy TCP listener 1883, 8883, 1880, 443, 1514, 1515, 55000, 9200 | Chỉ snapshot thời điểm khảo sát, không chứng minh firewall cho phép |

## Mã phần cứng

**Cập nhật cuối Phase 0:** `main.py` không còn ở workspace khi kiểm tra hash lần cuối. Agent không có thao tác xóa/di chuyển file này, không biết nguyên nhân và không tự khôi phục. Các nhận xét về `main.py` bên dưới mô tả snapshot ban đầu. File gesture vẫn tồn tại và hash không đổi.

- `main.py`: 5744 bytes, Python AST báo `unexpected indent` tại dòng 1; file bắt đầu bằng một lệnh raise đang thụt lề, có dấu hiệu bị cắt đầu. Không sửa trong Phase 0.
- `smart_home_2_fans_gesture.py`: 12166 bytes, parse AST thành công. Có GPIO7/GPIO6, I2C GPIO8/GPIO9, địa chỉ 0x73, sáu gesture đúng yêu cầu và polarity độc lập. Đây là ứng viên tích hợp Phase 4.
- File gesture có cấu hình Wi-Fi cục bộ; không ghi giá trị vào tài liệu/log hoặc copy vào repository. Kiểm tra tĩnh không phải chạy MicroPython trên board.
- Web UI dùng HTTP không xác thực, lệnh GET thay đổi trạng thái. Đây là rủi ro sẵn có cần cô lập mạng và xử lý trong bản tích hợp riêng; MQTT ACL không bảo vệ đường HTTP này.
- Firmware v1.29.0, PSRAM 8 MB và hoạt động quạt/cảm biến là thông tin người dùng cung cấp, chưa được xác minh trong phiên này.

## Mạng thực tế

Wi-Fi host: `192.168.1.148/24`, gateway `192.168.1.1`. Có nhiều VMware VMnet, Hyper-V Default Switch `172.19.240.1/20`, Cloudflare WARP, WireGuard và Radmin VPN. Một số VMnet dùng `10.10.x.0/24`; nhiều VMnet chỉ có APIPA. Không suy ra một Ubuntu VM đang chạy từ sự tồn tại của adapter.

VPN có thể ảnh hưởng routing, DNS và bind service. Chưa chọn subnet Docker cố định; phải đối chiếu toàn bộ route/Docker network khi daemon hoạt động. Không bind MQTT vào mọi interface. Chưa biết IP ESP32, AP isolation, băng tần AP hoặc khả năng bridge Wi-Fi của VMware.

## Ước lượng tài nguyên (không phải benchmark)

| Khối | CPU dự kiến | RAM dự kiến | Disk dự kiến |
|---|---|---|---|
| Broker + Node-RED + 5 simulator + collector + SOAR | 2–4 vCPU | 2–4 GiB | 10–20 GiB |
| Suricata trên Linux ở lưu lượng lab | 2 vCPU | 2–4 GiB | 10–20 GiB, PCAP giới hạn |
| Wazuh all-in-one | 4 vCPU | 8 GiB tối thiểu kế hoạch, dự trù 10–12 | 50–80 GiB |
| Windows và công cụ phát triển | Dùng phần còn lại | Dành 8–10 GiB | Theo host |

Tổng lab khoảng 12–20 GiB ngoài phần host; 32 GB khả thi nhưng RAM trống hiện tại chỉ 16.54 GiB. Dự trù 100–150 GiB cho VM, image và retention; đặt quota/rotation trước demo. Không cộng vCPU như core vật lý độc lập; tránh overcommit đồng thời. Wazuh khuyến nghị cho 1–25 agent là 4 vCPU, 8 GiB RAM, 50 GB trong [Quickstart chính thức](https://documentation.wazuh.com/current/quickstart.html). Không cần local LLM nặng: fallback deterministic đủ cho demo.
