# Mạng và khả năng quan sát

## Quyết định triển khai

Phase 1–4: phát triển application stack trên Docker Desktop, broker publish port **127.0.0.1** mặc định. Khi cần ESP32, mở listener LAN/TLS có bind IP rõ ràng và firewall scope chỉ mạng lab/IP board; không mở rộng sang interface VPN hoặc public router. IP host hiện tại `192.168.1.148` có thể đổi theo DHCP.

Phase 5 trở đi: khuyến nghị đưa **broker và application Compose lên Ubuntu VM có Suricata trên chính VM đó**. Khi ESP32 gửi đến IP VM, packet thực sự đi qua interface VM; virtual devices đi qua bridge Docker Linux. VM sensor đứng bên cạnh, cùng Wi-Fi/subnet nhưng không nằm trên đường truyền thì không tự nhìn thấy unicast của ESP32 hoặc container khác.

```mermaid
flowchart LR
  E[ESP32 on lab Wi-Fi] --> AP[Access point]
  AP --> NIC[Ubuntu VM bridged NIC: verify reachability]
  NIC --> B[Published Mosquitto port]
  D[5 containers] --> BR[Linux Docker bridge]
  BR --> B
  NIC -. verified capture .-> S[Suricata on Ubuntu]
  BR -. separate verified capture .-> S
  B --> C[Collector and broker logs]
  S --> W[Wazuh ingestion]
  C --> W
```

Bridge VMware qua Wi-Fi phải test vì AP/client isolation hoặc driver có thể cản. Nếu bridge không hoạt động, dùng USB Ethernet/LAN lab riêng hoặc NAT forwarding có scope, rồi chứng minh đúng traffic path. Không giả định promiscuous mode là đủ. Wazuh có thể ở cùng Linux VM cho lab tối giản hoặc VM riêng để quản lý RAM; không cần sensor VM thứ hai nếu Suricata đã trên broker host.

Docker Desktop chạy Linux bridge trong VM nội bộ; Windows host hoặc Ubuntu WSL khác không mặc nhiên thấy bridge. [Tài liệu Docker](https://docs.docker.com/desktop/features/networking/networking-how-tos/) mô tả port forwarding và giới hạn bridge/per-container IP. Không sử dụng `network_mode: host` trên Desktop làm bằng chứng full packet visibility.

## Capture gate bắt buộc ở Phase 5

Các lệnh sau là hướng dẫn **chưa chạy**, chỉ dùng trên Ubuntu lab do mình quản lý; thay interface/IP bằng giá trị đã quan sát:

```bash
ip -br addr
ip route
docker network ls
docker network inspect <project_iot_network>
sudo tcpdump -D
mkdir -p evidence/local
sudo timeout 30 tcpdump -i <verified_interface> -nn -s 0 -c 200 \
  -w evidence/local/sc01-esp32.pcap 'host <esp32_ip> and tcp port 8883'
tshark -r evidence/local/sc01-esp32.pcap -q -z conv,tcp
sha256sum evidence/local/sc01-esp32.pcap
```

Chạy capture riêng trên Linux bridge cho simulator, filter theo port thực tế (1883 nội bộ hoặc 8883 TLS). Phát sinh một phiên kết nối/telemetry từ ESP32 và một từ simulator với thời gian ghi lại. Xác nhận địa chỉ, TCP handshake, gói hai chiều, số packet >0, và timestamp trùng traffic đã tạo. Với TLS không yêu cầu giải mã nội dung MQTT. PCAP có thể chứa credential nếu listener plaintext; chỉ dùng tài khoản lab, không commit capture.

Lưu command, interface, topology, SHA256, packet count và output tshark. `timeout` hết hạn có thể trả 124; phải kiểm tra PCAP thay vì chỉ nhìn exit code. Sau gate mới cấu hình Suricata và kiểm tra `suricata -T`, EVE flow/stats/alert cùng test rule lab. Tránh đếm đôi khi bắt cả NIC và bridge. Capture replay dùng kiểm tra rule offline, không thay thế bằng chứng live capture.

Cập nhật 31/10/2026: đã có tcpdump PCAP tại eth0 trong namespace broker, capture Wi-Fi đối chiếu ESP32 và EVE Suricata thật. Xem [Phase 5 verification](phase-5-verification.md) và [topology triển khai](phase-5-visibility.md). Phương án Ubuntu VM phía trên là dự phòng; triển khai thử hiện tại vẫn trên Docker Desktop bằng sensor chia sẻ namespace broker. Phân biệt nguồn: ESP32 packet, container packet, broker logs, application events. IP nguồn ESP32 bị NAT khi vào Docker, phải đối chiếu broker session và capture host.
