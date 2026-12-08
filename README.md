# Hybrid IoT Security — hệ thống hiện tại

ESP32 Smart Home thật kết nối MQTT TLS với broker/gateway. Suricata quan sát mạng broker; Wazuh thu log và phát hiện; AI Agent điều tra bằng công cụ đọc Wazuh; SOAR kiểm tra đề xuất và thực hiện adapter đã triển khai. Kali VM là máy tấn công riêng.

- ESP32 giữ chương trình điều khiển hiện tại; bộ nạp ở `deployment/thonny/`.
- Ba kịch bản phòng thủ: vượt quyền MQTT, replay lệnh ứng dụng và bảo vệ đèn PIR. Burst mạng được giữ trong lịch sử, đã bỏ khỏi ba bài chính.
- Hai bài IoT ảo bổ sung: cửa `door-01` (Wazuh 110210) và giả mạo nhiệt độ `temperature-01` (110104). Attacker chạy ở Kali qua `attacker/kali/attack.py door|sensor-spoof --execute`; Windows chỉ chạy workflow defender. Xem [hướng dẫn Kali hiện hành](docs/KALI_CURRENT.md).
- Gateway log NDJSON đã có nguồn riêng trong Wazuh. Agent có vòng lựa chọn công cụ, truy vấn SIEM trực tiếp, kiểm tra trích dẫn và tự sửa kết luận trong ngân sách.
- SOAR có đọc ACL/tương quan denial, kiểm chứng replay và thu bằng chứng mạng/kiểm tra dịch vụ; hạn chế/khôi phục ACL cần phê duyệt độc lập.
- Trạng thái từng lượt Kali phải đối chiếu case/time thực tế; không coi kiểm thử offline hoặc sandbox là kết quả end-to-end trên board.
- [Kịch bản 3 — đèn PIR](docs/SC03_PIR_LIGHT.md): phiên bảo vệ có baseline, rule 110200, Agent tư vấn và SOAR khôi phục AUTO có phê duyệt. Chưa chặn HTTP trực tiếp trên ESP32.

Kết quả: [kiểm chứng phòng thủ ngày 12/11](docs/DEFENSE_VERIFICATION_20261112.md).

Đọc [phòng thủ hiện tại](docs/DEFENSE_CURRENT.md), [kiến trúc](docs/ARCHITECTURE_CURRENT.md) và [phần Kali riêng](docs/KALI_CURRENT.md).

## Khởi động trên máy hiện tại

```powershell
& .\.local-deploy\Start-Full.ps1
& .\.venv\Scripts\python.exe scripts/check_defense_readiness.py
```

Docker context: `desktop-linux`. Dữ liệu, credential và cấu hình theo máy được giữ ở các thư mục đã gitignore. Không in cấu hình Compose đã render hoặc đưa credential vào script Kali công khai.

## Truy cập

- [Tổng quan](http://127.0.0.1:8765/)
- [Agent & SOAR](http://127.0.0.1:8765/defender)
- [Wazuh](https://127.0.0.1:8443/)
- [Smart Home ESP32](http://192.168.1.35/) — địa chỉ hiện tại, có thể đổi theo DHCP.

## Thành phần mã nguồn

| Thư mục | Vai trò |
|---|---|
| `esp32`, `deployment/thonny` | Chương trình và bộ nạp vi xử lý |
| `collector` | Chuẩn hóa MQTT/log broker, gateway điều khiển và audit thật |
| `detections` | Rule Suricata/Wazuh |
| `ai-agent` | Công cụ điều tra, vòng Agent, kiểm tra đầu ra mô hình |
| `soar` | Incident, audit, playbook đọc bằng chứng, phê duyệt và adapter ACL |
| `scenario-runner/demo` | Giao diện tổng quan và điều tra/phản hồi |
| `infrastructure` | Docker Compose, cấu hình dịch vụ và nguồn log |
| `tests` | Kiểm thử, có phân biệt offline/sandbox/live |
| `archive` | Mã/tài liệu lab cũ, không nạp lên board cho kiến trúc hiện tại |

Kết quả kiểm chứng theo máy: `.local-deploy/validation/defense/`. Bằng chứng vận hành: `evidence/local/`. Bản README cũ được giữ trong `archive/legacy-docs/README-before-defense-20261112.md` để truy xuất lịch sử.
