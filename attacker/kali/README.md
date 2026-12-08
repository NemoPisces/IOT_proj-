# Kali attacker — lab IoT của chủ hệ thống

Chỉ chạy script này trên Kali VM. Windows/Docker là defender. Không nạp hoặc sửa firmware ESP32.

Gói riêng có `config.private.json` và `ca.pem`. Hai bài mới giả định credential lab `command-gateway` (cửa) và `temperature-01` (cảm biến) bị lộ; đây là tài khoản lab, không phải khai thác mật khẩu mặc định. Gói chứa credential có quyền điều khiển lab nên chỉ chuyển riêng vào Kali được phép, không đẩy Git hoặc chia sẻ. Không dùng mật khẩu Wazuh. Nếu host đổi Wi-Fi, cập nhật `host_ip` và ánh xạ `/etc/hosts`.

## Cài trong Kali

Giải nén, mở terminal trong thư mục có `kali_setup.sh`, rồi chạy setup với IP Windows mà Kali truy cập được. Lệnh này chỉ cài môi trường và kiểm tra mạng/TLS, không phát tấn công:

```bash
bash kali_setup.sh <IP_WINDOWS_KALI_TRUY_CAP_DUOC>
```

Certificate xác minh tên `iot-broker.lab`; không tắt TLS verification để dùng IP trực tiếp. Kiểm tra giờ Kali đúng trước replay vì request chỉ có hạn 15 giây. Kali cần đường tới IP host:8883. Nếu bị timeout, sửa kết nối mạng trước, không tăng tải để ép alert.

## Kịch bản cửa — dùng credential command-gateway của lab

Trên Kali, mở khóa **cửa ảo** `door-01` bằng lệnh điều khiển hợp lệ. Đây mô phỏng credential của gateway bị lộ; nó có quyền điều khiển rộng trong lab. Do Mosquitto dùng username làm client ID, phiên Kali có thể ngắt phiên Gateway đang chạy trong lúc thử; Gateway tự kết nối lại sau khi Kali thoát. Chỉ dùng trong lượt lab, không chạy cùng lúc cần điều khiển ESP32 thật. Wazuh kỳ vọng rule `110210` khi cửa báo `locked=false`.

```bash
python attack.py door --execute | tee kali-door.jsonl
```

Đợi dashboard/Wazuh ghi nhận cửa mở. Trên Windows, dùng workflow defender để duyệt và gửi lệnh khóa cửa lại:

```powershell
.\\.venv\\Scripts\\python.exe scripts\\kb_door_attack_chain.py detect
.\\.venv\\Scripts\\python.exe scripts\\kb_door_attack_chain.py respond --operator demo-analyst --approve
.\\.venv\\Scripts\\python.exe scripts\\kb_door_attack_chain.py verify
```

## Kịch bản giả mạo cảm biến — dùng credential temperature-01 của lab

Trên Kali, gửi **một** telemetry giả `180°C / 145%` vào topic của cảm biến nhiệt. Mosquitto đang dùng username làm client ID, nên kết nối Kali có thể làm phiên simulator hiện tại rớt; sau khi Kali ngắt kết nối, simulator sẽ kết nối lại. Kỳ vọng Collector phát `telemetry_integrity_anomaly` và Wazuh rule `110104`.

```bash
python attack.py sensor-spoof --execute | tee kali-temperature-spoof.jsonl
```

PUBACK chỉ cho biết broker nhận publish; phải đối chiếu correlation ID trong log Kali với Collector/Wazuh. Trên Windows, thực hiện các bước phòng thủ và cleanup riêng:

```powershell
.\\.venv\\Scripts\\python.exe scripts\\kb4_attack_chain.py detect
.\\.venv\\Scripts\\python.exe scripts\\kb4_attack_chain.py respond --operator demo-analyst --approve
.\\.venv\\Scripts\\python.exe scripts\\kb4_attack_chain.py verify
.\\.venv\\Scripts\\python.exe scripts\\kb4_attack_chain.py restore
```

Lệnh tấn công không chạy từ Windows; các lệnh Windows ở trên chỉ phát hiện/ứng phó/khôi phục.

## Các kịch bản Kali khác, lưu riêng kết quả

### Kịch bản 3 — command flood ổ cắm ảo

Xác nhận card `Ổ cắm thông minh` đang OFF trước khi chạy. Script mặc định gửi lệnh đặt plug ảo `plug-01` thành ON; do đó trạng thái và công suất sẽ đổi để dễ quan sát. Gateway chuyển tiếp tối đa 20 lệnh trong 10 giây rồi từ chối phần dư. ESP32 thật không nằm trên tuyến này.

```bash
python attack.py cmdflood --execute --count 25 --interval 0.2 | tee kali-cmdflood.jsonl
```

Kết quả cần đối chiếu: `110192` lệnh được xếp hàng, `110106` simulator thực thi, `110107` cảnh báo rate-limit, Shuffle ghi `cooldown_recorded`. PUBACK chỉ xác nhận Mosquitto nhận gói. Sau demo, chờ 11 giây rồi khôi phục OFF bằng `python attack.py cmdflood --execute --count 1 --cmdflood-state off`.

```bash
python attack.py acl --execute | tee kali-acl.jsonl
```

Ba publish bằng tài khoản quyền thấp vào namespace bị cấm. Kỳ vọng PUBACK135 và Wazuh110101. SOAR kiểm tra ACL; chỉ cô lập khi có đề xuất phù hợp và người vận hành phê duyệt.

```bash
python attack.py replay --execute | tee kali-replay.jsonl
```

Dùng tài khoản lab node-red được cấp, không phải bẻ TLS. Gửi chính xác cùng request hai lần cách nhau 2 giây. Lần đầu yêu cầu tắt Quạt1; lần trùng phải bị gateway từ chối, Wazuh110190. `--on` chỉ dùng nếu muốn lần đầu bật Quạt1 và đã kiểm tra an toàn. Broker PUBACK thành công không chứng minh board thực thi. Đối chiếu cùng command_id: gateway enqueue, event thực thi trên board, rồi duplicate rejection. Không gọi kết quả là replay thành công nếu gateway đã chặn. Tài khoản dùng làm MQTT client ID tại broker; không chạy đồng thời client node-red khác.

```bash
python attack.py light --execute | tee kali-light.jsonl
```

Kịch bản 3 mới: chỉ chạy khi Defender báo policy armed và baseline AUTO đã xác minh.
Hai lệnh hợp lệ bằng tài khoản node-red lab: đổi manual và tắt đèn. Đi trước PIR
15–20 giây, đối chiếu Wazuh 110200 và quan sát đèn. Script không tự khôi phục để
kiểm thử SOAR có phê duyệt; nếu SOAR lỗi, dùng web cục bộ đưa đèn về AUTO.
Không sửa firmware, không giả dữ liệu PIR. Hold phòng thủ chỉ áp dụng MQTT,
không khóa HTTP trực tiếp. Burst mạng đã bỏ khỏi ba bài chính.

Sau mỗi lượt, mở đúng case trên Defender: replay đối chiếu command_id, ACL đối chiếu actor/topic/cửa sổ thời gian; light đối chiếu phiên policy, baseline và các trạng thái manual/motion/light thật. run_id của ACL không tự xuất hiện trong packet hoặc broker denial log. Chờ Agent hoàn tất rồi xem audit SOAR trước khi chuyển lượt. Monitor10giây; lượt thử mô hình local trên CPU đã đo khoảng140giây, không phải SLA. Không tự chèn log hoặc thay số liệu khi thiếu bằng chứng.

```bash
python attack.py netburst --execute | tee kali-netburst.jsonl
```

Kịch bản 4: 24 lượt đăng nhập MQTT có giới hạn bằng danh tính thử nghiệm `plug-01` vào cùng Client ID đang dùng ổ cắm ảo. Mosquitto buộc phiên ổ cắm cũ ngắt; simulator gửi trạng thái OFFLINE rồi tự kết nối lại. Kỳ vọng Wazuh 110172 (burst kết nối) và 110108 (trạng thái OFFLINE); Shuffle workflow **IOT Shuffle - MQTT Connection Burst Cooldown** ghi `cooldown_recorded`. Đây là kiểm thử chiếm phiên trên `plug-01` mô phỏng, không phải 24 kết nối TCP thô và không đụng ESP32 thật. Phản ứng Shuffle hiện ghi nhận cooldown, chưa giới hạn kết nối tại Mosquitto.

Nên chạy `bash kali_setup.sh <IP_WINDOWS_KALI_TRUY_CAP_DUOC>` để cập nhật đồng thời `host_ip` và `/etc/hosts`; script chỉ kiểm tra mạng/TLS, không gửi lệnh tấn công. Khi dùng VMware Bridged, địa chỉ thường là IP Wi-Fi của Windows; với NAT, chọn địa chỉ host-only mà Kali truy cập được. Đừng dùng địa chỉ cũ nếu Wi-Fi đã đổi.

Dashboard mở trên Windows: http://127.0.0.1:8765/defender ; Wazuh https://127.0.0.1:8443/ . Địa chỉ127.0.0.1 trong Kali là chính Kali, không phải Windows.
