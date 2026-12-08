> Cập nhật 01/11/2026: theo yêu cầu người vận hành, đã bỏ token HTTP trong main.py/web_ui.py trên laptop và ESP32. Web giữ WEB_ALLOWED_CLIENTS; /status không có token đã trả HTTP200. MQTT TLS/ACL không đổi. Các mô tả token phía dưới là lịch sử trước thay đổi; xem docs/web-token-removal.md để biết hiện trạng và rollback.

> Update 2026-10-29: scoped firewall rules are enabled and TLS now binds 10.33.162.2:8883. Four host TLS tests passed. ESP32 connectivity is still unverified; the localhost-only description below records the initial setup. Continue at step 4 for manual board installation.

# Phase 4 — Cài bản tích hợp ESP32 thủ công qua Thonny

**Trạng thái: phần mềm chuẩn bị xong, đang chờ kiểm thử phần cứng.** Không tự flash/upload/reset board. File gốc `F:\iot\smart_home_2fans_pir_gesture_fixed.py` giữ nguyên. Thử bản mới trước, không ghi đè file khởi động đang chạy tốt.

## 1. Những gì đã xác minh

Người dùng xác nhận đang chạy file trên trong Thonny, IP board `10.33.162.27`. Laptop Wi-Fi `10.33.162.2/24`, Windows network profile Public. GET đọc `/status` ngày2026-10-29 trả hai quạt OFF, đèn OFF/auto, `sensor=false`, motion false. Đây chỉ là trạng thái do code báo, không đo quạt quay và không chứng minh PAJ đang hoạt động. Kiểm tra log `PAJ7620U2 not detected`, ID mismatch hoặc read failure trước nghiệm thu gesture.

Pin và timing giữ theo source:

| Chức năng | Giá trị |
|---|---|
| Fan1 / Fan2 | GPIO7 / GPIO6; polarity độc lập, baseline đều HIGH |
| PAJ7620U2 | SDA8 / SCL9, 0x73; giữ nguyên bảng khởi tạo và6 gestures |
| PIR / đèn | GPIO4 / GPIO5; LIGHT_ACTIVE riêng, baseline HIGH |
| PIR confirm HIGH | 800ms |
| Auto-off sau LOW | 3s |
| Rearm sau tắt | 3000ms |
| Warmup cấu hình | 0s, giữ baseline; không khẳng định cảm biến vật lý không cần warmup |

## 2. Mở MQTT TLS tới board

Hiện listener TLS **chỉ bind127.0.0.1:8883** và đã test CA/hostname/ACL trên host. Chưa mở LAN hoặc sửa firewall do phiên agent không có quyền Administrator.

Bạn mở **PowerShell Run as Administrator** và chạy script local đã chuẩn bị:

```powershell
Set-Location F:\iot\hybrid-iot-security
.\scripts\enable_esp32_lan.ps1 -LaptopIp 10.33.162.2 -Esp32Ip 10.33.162.27
```

Script chỉ tạo hai rule của project cho TCP8883 tại IP laptop: allow board/laptop, block các IPv4 khác để không phụ thuộc vào rule Docker rộng có sẵn. Không đổi profile Wi-Fi, không mở router, không tắt firewall/VPN. Chưa kiểm thử rule này trên máy thật vì cần admin. Nếu policy PowerShell chặn script, không tự tắt policy toàn máy; cung cấp lỗi để xử lý.

Sau khi script thành công, PowerShell thường có thể chạy Compose:

```powershell
Set-Location F:\iot\hybrid-iot-security
$env:MQTT_LAN_IP = '10.33.162.2'
$dc = @('-f','infrastructure/docker-compose.yml','-f','infrastructure/compose.simulators.yml','-f','infrastructure/compose.collector.yml','-f','infrastructure/compose.esp32.yml')
docker compose @dc up -d --wait
docker compose @dc ps
```

Giữ biến MQTT_LAN_IP trong terminal dùng Compose. Mở terminal mới không có biến sẽ trở lại default localhost khi recreate broker. Không đổi thành0.0.0.0. Nếu DHCP đổi IP laptop/board, cập nhật config/certificate SAN và firewall scope có kiểm soát trước khi dùng lại.

## 3. File cấu hình local

Đã tạo `esp32/config.py` ignored, chỉ tài khoản Windows hiện tại/SYSTEM có quyền file. Wi-Fi lấy từ file gốc trên máy; bạn kiểm tra local có khớp mạng board đang dùng hay không. MQTT credential lấy riêng identity `esp32-s3-01`, không chia sẻ với simulator. `WEB_CONTROL_TOKEN` được sinh ngẫu nhiên; đọc token trong file local khi mở Web, không gửi token lên chat.

`config.example.py` chỉ chứa placeholder. `esp32/ca.der` là CA public certificate dùng xác minh broker. Private CA key/server key chỉ ở `infrastructure/secrets/tls/`, **không upload keys hoặc toàn thư mục secrets lên board**.

Server certificate có SAN `iot-broker.lab`, IP laptop và127.0.0.1; board kết nối IP nhưng xác minh hostname `iot-broker.lab` qua `server_hostname`. Không cần thêm DNS trên board. Certificate server90 ngày, CA365 ngày; chưa triển khai tự gia hạn. TLS luôn CERT_REQUIRED, không có fallback plaintext/insecure.

## 4. Backup và upload bằng Thonny

1. Backup các file đang chạy trên board vào thư mục local riêng, gồm main.py/boot.py và thư viện liên quan. Agent chưa đọc filesystem board nên không xác nhận backup thay bạn.
2. Dừng chương trình bằng Stop trong Thonny khi sẵn sàng; code cũ có thể đưa output về OFF lúc dừng.
3. Upload các file sau vào root filesystem board:
   - `esp32/main.py` nhưng **đặt tên trên board là `lab_main.py`** trong lần thử đầu.
   - `esp32/mqtt_bridge.py`, `esp32/command_policy.py`, `esp32/web_ui.py`.
   - local `esp32/config.py`, `esp32/ca.der`.
   - thư mục `esp32/mqtt_as/` chứa `__init__.py` (giữ LICENSE khi phân phối).
4. Không ghi đè main.py đang hoạt động ở lần thử đầu. Không upload Docker/Python host packages lên MicroPython.

MQTT driver là mqtt_as0.8.5 MIT, commit pin trong `mqtt_as/PROVENANCE.md`, đã vendor để không cần mip trên board. Vẫn cần kiểm tra tương thích ssl/asyncio trên firmware thực tế; Python host AST pass không thay thế test MicroPython.

## 5. Đặt RTC UTC trước TLS

TLS cần thời gian đúng. Bản tích hợp không giả timestamp thiết bị và không bỏ xác minh cert. Khi RTC chưa đạt năm2026, chỉ Wi-Fi/Web/gesture/PIR chạy, MQTT chờ RTC.

Lấy lệnh RTC mới trên laptop:

```powershell
.\.venv\Scripts\python.exe scripts/rtc_snippet.py
```

Copy dòng `import machine; machine.RTC().datetime(...)` vừa in vào Shell Thonny ngay trước khi chạy. Không dùng lại snippet cũ sau nhiều phút: gateway/board kiểm tra độ mới command. Sau đó chạy ở Shell:

```python
exec(open('lab_main.py').read(), {'__name__': '__main__'})
```

Chưa cài NTP tự động. Sau mất nguồn, RTC có thể cần đặt lại; local controls vẫn chạy nhưng MQTT chưa chắc kết nối nếu clock sai. Soft reset/hard reset và TLS cần kiểm thử thực tế. Khi có lỗi cert, sửa RTC/CA/hostname thay vì chuyển CERT_NONE.

## 6. Web và MQTT

Web vẫn ở `http://10.33.162.27`. UI giữ controls cũ; lần đầu hỏi local control token, lưu trong sessionStorage của tab. Control chuyển sang POST với header `X-Control-Token`; status cũng cần token. Chỉ client IP trong `WEB_ALLOWED_CLIENTS` được điều khiển/đọc status. Mặc định chỉ laptop; thêm điện thoại chỉ khi bạn chủ động cho phép IP đó.

HTTP local chưa mã hóa, token có thể bị quan sát nếu LAN bị nghe lén. Dùng mạng lab cô lập, không xuất port80 ra Internet. Token/IP allowlist giảm truy cập trái quyền, không được coi là HTTPS. Nếu token nhập sai, xóa sessionStorage của trang rồi reload để nhập lại.

Device publish `/events`, `/state`, `/status`, `/telemetry` trong `lab/devices/esp32-s3-01/`; subscribe `/commands`. `simulated=false`, source giữ `gesture`, `web`, `pir`, `mqtt`, `startup` hoặc `system`. State là output GPIO, chưa có feedback cơ khí.

Gateway đọc request `lab/requests/node-red/esp32-s3-01`, gắn actor từ topic ACL và boot_id từ heartbeat mới của board. Reject nếu không có heartbeat ONLINE mới30s, request stale15s, duplicate hoặc vượt20 requests/10s. Chỉ nhận set_fan/set_all/set_light/set_light_mode; không có shell/toggle tùy ý. Command TTL15s, non-retained; board kiểm tra boot_id/actor/TTL/type và cache128 command IDs trong RAM. Cache/reset là giới hạn được công bố, không phải replay protection vô hạn.

Xem sự kiện không chiếm session MQTT của board:

```powershell
.\.venv\Scripts\python.exe scripts/show_events.py --device esp32-s3-01 --last 10
docker compose @dc logs --tail 20 command-gateway
```

Thử dry-run trước (không gửi lệnh):

```powershell
.\.venv\Scripts\python.exe scripts/esp32_command.py set_fan off --fan 1
```

Chỉ khi bạn sẵn sàng kiểm tra quạt mới thêm `--execute`:

```powershell
.\.venv\Scripts\python.exe scripts/esp32_command.py set_fan on --fan 1 --execute
.\.venv\Scripts\python.exe scripts/esp32_command.py set_fan off --fan 1 --execute
```

PUBACK chỉ chứng minh broker nhận request. Phải thấy `command_executed` có correlation ID tương ứng và trạng thái output thay đổi. CLI này dùng account node-red; không chạy đồng thời dashboard cùng identity. Script Phase2 dùng command-gateway identity sẽ xung đột service mới: dừng service command-gateway trước khi chạy các demo/test Phase2 cũ.

## 7. Test phần cứng cần bạn báo lại

- [ ] Backup và pin/polarity đúng; boot output OFF.
- [ ] PAJ READY; LEFT/RIGHT chọn quạt, UP/DOWN điều khiển quạt chọn, NEAR/FAR cả hai.
- [ ] PIR/đèn Auto/Manual giữ timing; Web đọc và điều khiển với token.
- [ ] ONLINE/heartbeat và state ESP32 xuất hiện trong collector, simulated=false.
- [ ] MQTT fan ON/OFF đúng output và source/correlation; invalid/retained/duplicate không gây thao tác lại.
- [ ] Tắt broker: gesture/PIR vẫn hoạt động; Web còn dùng được khi Wi-Fi còn kết nối. Bật broker lại tự reconnect.
- [ ] Mất Wi-Fi rồi có lại, clock/TLS và UI phục hồi; ghi lại latency thực tế.

Polling GPIO/HTTP/MQTT dùng asyncio; MQTT reconnect giữ Wi-Fi hiện hữu khi chỉ broker lỗi. Tuy vậy độ trễ TLS/scheduler và firmware API **chưa được đo trên ESP32**, không hứa real-time. Queue event32, command queue8; overflow có counter trong heartbeat; không hứa zero-loss.

Gửi kết quả/log lỗi không chứa credential. Phase4 chưa nghiệm thu và Phase5 chưa bắt đầu cho đến khi nhận kết quả hardware test.

## 8. Rollback

- Dừng trial trong Thonny, reset để chạy lại main.py gốc hoặc restore backup. File nguồn ngoài repo vẫn nguyên vẹn.
- Broker quay về localhost-only và ngừng gateway:

```powershell
docker compose @dc stop command-gateway
docker compose -f infrastructure/docker-compose.yml -f infrastructure/compose.simulators.yml -f infrastructure/compose.collector.yml up -d --force-recreate --wait mosquitto
```

- Nếu đã chạy firewall script, xóa đúng hai rule bằng PowerShell Administrator:

```powershell
Remove-NetFirewallRule -Name 'HybridIoT-ESP32-MQTT-TLS','HybridIoT-ESP32-MQTT-TLS-BlockOthers'
```

Không xóa Docker volumes hoặc secret hiện có để rollback.
