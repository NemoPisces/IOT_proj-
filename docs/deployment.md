# Điều kiện triển khai

## Phase 4 — Đang chờ phần cứng

Bổ sung `infrastructure/compose.esp32.yml` để chạy command gateway và listener TLS mặc định127.0.0.1:8883. LAN chỉ bật sau firewall theo [INSTALL](../esp32/INSTALL.md). Dùng cả bốn file Compose để giữ cấu hình TLS khi thao tác stack. Không coi board đã tích hợp MQTT chỉ vì code được tạo.

## Cập nhật sau Phase 3

Collector đã triển khai và nghiệm thu ngày2026-10-28. Quản lý toàn stack bằng ba file `docker-compose.yml`, `compose.simulators.yml`, `compose.collector.yml` trong infrastructure. Xem [hướng dẫn Phase3](phase-3-collector.md) và [kết quả](phase-3-verification.md). Dùng `scripts/show_events.py` để xem log, tránh tranh chấp MQTT identity collector. Các mục Phase0–2 bên dưới là lịch sử theo từng thời điểm.

## Cập nhật sau Phase 2

Năm simulator đã chạy qua `infrastructure/compose.simulators.yml`, dùng cùng broker Phase1. Xem [hướng dẫn Phase2](phase-2-simulators.md). Tại thời điểm Phase2, dùng hai file Compose; từ Phase3 bổ sung file collector nêu trên.

## Cập nhật sau Phase 1

Docker Engine đã hoạt động. Broker của project chạy healthy ở `127.0.0.1:1884` vì port 1883 đang dùng bởi lab khác. Đã cấp tài khoản và kiểm thử 18/18 đạt. Dùng [hướng dẫn Phase 1](phase-1-mqtt.md) để vận hành; các prerequisite bên dưới là ghi nhận từ Phase 0.

## Trước Phase 1

- Docker Desktop phải khởi động được Linux Engine; hiện chỉ có CLI. Có thể mở ứng dụng Docker Desktop rồi đợi trạng thái Running.
- Chạy lại các lệnh PowerShell dưới đây. Cần phần Server trong `docker version`; CLI version thành công chưa đủ.
- Giữ original ESP32 ngoài repository; file cấu hình riêng sẽ ignored, example chỉ dùng placeholder.
- Chưa cài dependencies hoặc tải image trong Phase 0. Phiên bản image/package sẽ được pin và kiểm tra tài liệu chính thức ở phase tương ứng.

```powershell
Set-Location F:\iot\hybrid-iot-security
docker version
docker compose version
docker info --format '{{.OSType}} {{.ServerVersion}}'
py -3 --version
git status --short --branch
Get-FileHash F:\iot\smart_home_2_fans_gesture.py -Algorithm SHA256
```

Nếu Docker lỗi named pipe: kiểm tra Docker Desktop đã chạy, chọn Linux containers, kiểm tra `wsl --status` và `wsl --list --verbose`. Không tự đổi BIOS, tắt Hyper-V, tắt VPN hoặc reset Docker data. `HypervisorPresent=True` khiến trường firmware virtualization cần được đối chiếu, không đủ bằng chứng để yêu cầu chỉnh BIOS ngay.

## Lộ trình gọn trên laptop

1. Phase 1–3: broker, simulator, collector ở Docker Desktop, localhost, khoảng 2–4 GiB RAM.
2. Phase 4: chuẩn bị TLS/LAN có scope, tích hợp **bản mới** từ file gesture; backup thủ công board và test quạt/gesture/Web/MQTT.
3. Phase 5: Ubuntu VM (dự kiến Ubuntu 24.04, cần xác minh tương thích từng sản phẩm lúc cài); chuyển Compose sang Linux nếu Desktop không cung cấp điểm capture tin cậy. Đặt broker làm endpoint nhận ESP32 để traffic đi qua sensor host.
4. Phase 6: thêm Wazuh all-in-one, dự trù 8–12 GiB riêng. Có thể dùng cùng Linux VM với app/sensor và cấp tổng 14–18 GiB, hoặc tách Wazuh VM. Dừng stack Desktop trùng khi chuyển, tránh double telemetry/client collision.
5. Phase 7–10: bật SOAR dry-run trước; phê duyệt revoke tài khoản lab; chạy đủ scenario và recovery.

## Điều kiện còn phải xác minh

- Python runtime/dependency compatibility (host 3.14 khác container 3.11 dự kiến).
- IP ESP32, nguồn code thật đang chạy trên board, MicroPython TLS/certificate support, thời gian RTC và polarity từng relay.
- Docker mount permissions, rotation và persistence qua recreate (không chỉ restart).
- Firewall Private network; không forward port router; MQTT LAN chỉ dành cho lab, không xuất broker lên Internet.
- Bridge VM qua AP, sensor interface và tài nguyên RAM khi bật Wazuh.
- TLS/certificates, Wazuh version, agent enrollment và retention cấu hình theo version thực tế.
- Node-RED dashboard package còn được hỗ trợ tại thời điểm triển khai; không dùng editor mở không mật khẩu.

Không cần email credentials hoặc API AI trả phí. Notification ban đầu qua incident dashboard/log để không phụ thuộc dịch vụ ngoài.
