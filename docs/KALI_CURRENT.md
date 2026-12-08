# Attacker Kali — luồng hiện hành

## Phân vai

- Kali chạy hành động tấn công và lưu log JSON phía attacker.
- Windows/Docker chạy broker, simulator, Collector, Wazuh, dashboard và SOAR để phát hiện/ứng phó.
- `scripts/kb_door_attack_chain.py` và `scripts/kb4_attack_chain.py` chỉ chạy phía Windows cho detect/respond/verify/restore; không dùng chúng để tạo attack.
- Cả `door-01` và `temperature-01` trong hai bài mới đều là thiết bị ảo.

## Chuẩn bị Kali

Giải nén gói riêng `KALI_BUNDLE_SC01.zip`, rồi trong Kali chạy:

```bash
bash kali_setup.sh <IP_WINDOWS_KALI_TRUY_CAP_DUOC>
```

Setup cập nhật `host_ip` và `/etc/hosts`, kiểm tra TCP/TLS, rồi chỉ in kế hoạch. Nó chưa gửi publish tấn công. Không tắt xác minh CA/TLS. Nếu dùng VMware Bridged, dùng IP Wi-Fi hiện tại của Windows; với NAT, dùng địa chỉ host mà Kali thực sự truy cập được.

Gói riêng chứa credential lab `command-gateway` và `temperature-01`. Đây là giả định credential bị lộ; giữ gói trong Kali lab được phép, không đưa lên Git hoặc chia sẻ công khai.

## Bài cửa — mở khóa thành công rồi khóa lại

Trên Kali:

```bash
python attack.py door --execute | tee kali-door.jsonl
```

Lệnh publish `set_lock=false` đến `door-01`; Wazuh kỳ vọng rule `110210` khi trạng thái cửa ảo chuyển sang `locked=false`. Do broker dùng username làm client ID, tài khoản `command-gateway` trên Kali có thể làm phiên Gateway đang chạy rớt trong lúc thử. Gateway tự kết nối lại sau khi Kali ngắt; không chạy lượt này khi cần điều khiển ESP32 thật.

Trên Windows, chờ alert rồi chạy:

```powershell
.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py detect
.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py respond --operator demo-analyst --approve
.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py verify
```

Ứng phó là gửi `set_lock=true`; xác minh phải đọc trạng thái cửa mới `locked=true`.

## Bài cảm biến — publish số đo giả

Trên Kali:

```bash
python attack.py sensor-spoof --execute | tee kali-temperature-spoof.jsonl
```

Script publish đúng một telemetry `180°C / 145%` tới topic `temperature-01`. Collector kỳ vọng tạo anomaly và Wazuh rule `110104`. Kết nối bằng credential cảm biến có thể thay phiên simulator cùng username; sau khi Kali ngắt, simulator tự kết nối lại. PUBACK chỉ chứng minh broker nhận publish; đối chiếu correlation ID từ file Kali với Collector/Wazuh.

Trên Windows:

```powershell
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py detect
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py respond --operator demo-analyst --approve
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py verify
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py restore
```

## Các bài Kali còn lại

`attacker/kali/README.md` giữ hướng dẫn cho `acl`, `replay`, `light` và `netburst`. Chỉ chạy một bài một lần; không coi PUBACK, bộ đếm alert cũ hoặc log offline là bằng chứng thiết bị đã thực thi.

## Giới hạn kết luận

- Door unlock là hành động trên simulator, không phải khóa cửa vật lý.
- Sensor spoof mô phỏng credential cảm biến bị lộ; người gửi MQTT được xác thực là principal `temperature-01`, không xác minh được con người đứng sau.
- PASS Kali cần file attacker, telemetry/broker log, Wazuh document mới và trạng thái phản hồi có cùng thời gian/correlation; thiếu mắt nào thì ghi NOT_RUN/FAIL.
