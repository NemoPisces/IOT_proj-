# Phase 5 — Kết quả kiểm chứng ngày 31/10/2026

## Kết luận

Đạt phạm vi quan sát traffic vào broker và IDS thử nghiệm thụ động. Chưa triển khai Wazuh/IPS hoặc phát hiện tấn công thực tế. Không thay firmware. Sensor đã dừng sau bài thử; broker, Collector, gateway và năm simulator tiếp tục chạy.

## Bằng chứng thật

| Kiểm tra | Kết quả |
|---|---|
| tcpdump eth0 namespace broker, port 1883, 20 giây | 325 packet, hai chiều của cả năm simulator, 0 kernel drop |
| tcpdump eth0 namespace broker, port 8883, 30 giây | 99 packet; TCP SYN/SYN-ACK, TLS ClientHello/ServerHello |
| Wi-Fi Windows, filter IP ESP32 và port 8883, 20 giây | 34 packet hai chiều `10.33.162.27:51767 ↔ 10.33.162.2:8883`, 0 drop |
| Danh tính phiên bên trong Docker | Broker ghi `172.20.0.1:37380` là `esp32-s3-01` lúc 03:50:42Z; IP nguồn đã NAT |
| Suricata 8.0.8 `-T` | Exit 0, configuration successfully loaded |
| Sensor live, marker và đối chứng | 1.247 packet, 0 kernel drop; 1 alert SID 1000001, 10 flow, 7 stats |
| Marker live | `2026-10-31T03:55:21.365714+0000`; action `allowed` vì IDS thụ động |
| Bản tin đối chứng cùng topic, nội dung khác | Tổng alert vẫn là 1; không thêm alert marker |
| PCAP chứa marker | 346 packet; replay offline tạo 1 alert, 8 flow, 1 stats |
| Replay PCAP TLS ESP32 | 99 packet; 1 TLS event, 1 flow, 1 stats; TLS 1.2, SNI `iot-broker.lab` |

Các số liệu áp dụng cho cửa sổ thử, không phải bảo đảm không mất gói trong mọi điều kiện. Metadata TLS được kiểm thử offline từ PCAP thật; không ghi thành kết quả TLS metadata live.

## Vị trí bằng chứng

- `evidence/local/phase5/20261031T034939160Z-simulators/`: capture ban đầu, SHA256 `07C61FE07124DA9155DD69F6AE58AC2A68494377317A6664B50D5BAF52A22929`.
- `evidence/local/phase5/20261031T035036978Z-tls/`: capture TLS, có metadata/hash và conversations.
- `evidence/local/phase5/physical-wifi/esp32.pcapng`: SHA256 `74CC2ECD9C5D6020DD2862553A3614CCFA2D01A1E6736A2A992A19E84D4EB940`.
- `evidence/local/phase5/20261031T035511906Z-simulators/`: capture marker.
- `evidence/local/phase5/live/eve.json`: EVE live đã dừng.
- `evidence/local/phase5/offline-tls/eve.json`, `offline-marker/eve.json`: kết quả replay riêng.
- `evidence/local/phase5/esp32-session.txt`, `esp32-current.ndjson`: log gắn danh tính và sự kiện board mới.
- `docs/examples/phase-5-summary.json`: tóm tắt không chứa credential.

PCAP/log thô giữ local, đã kiểm tra Git ignore. Không công bố capture plaintext vì có thể chứa tài khoản lab. `metadata.json` do script ghi vẫn là `PENDING_MANUAL_REVIEW`; kết quả rà soát nằm trong báo cáo này.

## Lỗi đã gặp và cách xử lý

1. Docker tắt và trả HTTP 500 khi khởi động: chờ Engine phục hồi; không xóa volume hoặc reset Docker.
2. Laptop ban đầu `192.168.1.17`, sau đó trở lại `10.33.162.2`. Broker còn cấu hình publish cũ nhưng cổng chưa hoạt động; restart riêng broker khôi phục `127.0.0.1:1884` và `10.33.162.2:8883`. Board tự reconnect, nhận heartbeat mới.
3. tcpdump cần SETUID/SETGID cho bước chuyển danh tính; bổ sung hai capability này, không privileged/NET_ADMIN.
4. PowerShell tách dấu phẩy ở tùy chọn TShark; quote `separator=,`, chạy lại thành công.
5. File mặc định trong image Suricata không đọc được khi drop toàn bộ capabilities. Dùng classification/reference/threshold local tối thiểu, mount read-only; không cấp quyền rộng để đọc file.
6. Capture trên veth có checksum trước offload: lần đầu ghi 397 invalid checksum, chưa có TCP session. Dùng `-k none` riêng sensor ở điểm capture này; sau đó marker live đạt. Không vô hiệu TLS, không thay kiểm tra checksum của broker hay board. Cảnh báo không đổi được NIC offload vẫn xuất hiện vì không cấp NET_ADMIN; không thay cấu hình NIC dùng chung. Nếu chuyển sang NIC vật lý cần đánh giá lại, không mang tùy chọn này theo mặc định.
7. Replay Suricata USER mode cần `-l /var/log/suricata` rõ ràng để lưu vào bind mount; lần chạy có đường dẫn tường minh đã kiểm chứng và lưu EVE.

## Phạm vi và điều kiện vận hành

Chỉ một rule marker vô hại, không phải bộ quy tắc phát hiện các kịch bản tấn công. TLS chỉ cho metadata; auth/ACL cần broker logs. `stream.midstream` cho phép nhận phiên có sẵn nhưng không tái tạo được handshake đã bỏ lỡ. HOME_NET hiện là Docker subnet `172.20.0.0/16`, phải kiểm tra lại khi network được tạo lại.

Compose sensor độc lập, dùng network namespace broker đã xác minh; không recreate application stack. Logs bind mount bền qua restart, chưa có rotation EVE cho chạy 24/7. Vì thế chỉ chạy phiên lab có giới hạn, dừng và lưu bằng chứng sau thử. Sau khi broker recreate, phải recreate sensor để gắn namespace mới.

Phase 4 mất Wi-Fi vẫn hoãn, không đánh dấu đạt. Dừng tại Phase 5; Phase 6 ingest Wazuh cần người dùng cho phép riêng.
