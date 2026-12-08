# Kịch bản DEMO LIVE — Leo quyền confused-deputy (quạt → đèn GPIO5)

> Vai trò: **Operator/Host** (board/Thonny + chạy gateway) · **Attacker** (gõ ở Kali) · **Analyst** (bấm Defender).
> Thư mục làm việc: `F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT`.
> Hạ tầng đang chạy sẵn: broker TLS `iot-broker.lab:8883`, collector, Wazuh, dashboard Defender `http://127.0.0.1:8765/defender`. **Gateway do BẠN tự chạy** (xem P0).

---

> ⚠️ **3 LƯU Ý SỐNG CÒN (đọc trước khi diễn):**
> 1. **Chỉ chạy ĐÚNG 1 gateway** (P0). Nhiều tiến trình trùng client‑id `physical01-gateway` sẽ đá nhau → không forward được. Kiểm tra và dừng hết trước khi chạy lại:
>    ```powershell
>    Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like '*vuln_gateway*' } | Select-Object ProcessId,CommandLine
>    Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like '*vuln_gateway*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
>    ```
>    Chỉ được có **một** tiến trình, và nó phải nằm trong thư mục `F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT`.
> 2. **Màn 4 (phòng thủ) làm gọn TRONG 10 PHÚT** kể từ lúc tấn công — SOAR chỉ cho chặn khi cảnh báo còn "tươi" (≤600s). Quá giờ → bắn lại đòn mới.
> 3. **Cửa ARM 180s** — arm bằng `arm_now.py` NGAY trước khi diễn phần cần lệnh; hết thì arm lại.

## CHUẨN BỊ (làm 1 lần trước khi diễn)

### P0. Host — tự chạy GATEWAY (mở 1 cửa sổ PowerShell, để chạy suốt buổi diễn)
Chạy ở chế độ **fixture** — tức **hệ thống đang có sẵn lỗ hổng confused-deputy** (mô phỏng một cấu hình sai thực tế). Gateway giữ nguyên chế độ này **xuyên suốt** demo; KHÔNG bật/tắt gì giữa chừng:
```powershell
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
$env:GATEWAY_MODE='fixture'; $env:MQTT_HOST='127.0.0.1'; $env:MQTT_PORT='1884'; $env:GATEWAY_PASSWORD_FILE='infrastructure\secrets\physical01\gateway.pw'; .\.venv\Scripts\python.exe lab-fixtures\vuln_gateway.py
```
- Chạy OK thì **không in gì** (im lặng = đang chạy); cửa sổ đứng ở con trỏ.
- **Chỉ 1 gateway chạy một lúc** (trùng client‑id sẽ đá nhau).
- Chế độ `safe` (bản vá) chỉ dùng ở **phần CUỐI** để so sánh — xem "BẢN VÁ".

### P0b. Host — mở cổng TLS cho board và Kali (chỉ làm 1 lần, cần PowerShell quản trị viên)
Broker phải nghe trên `0.0.0.0:8883` để Kali (VMnet8 `192.168.42.1`) và board (`10.217.38.2`) cùng tới được. Tường lửa giới hạn cổng 8883 chỉ cho hai mạng này:
```powershell
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
.\scripts\mqtt_8883_firewall.ps1
```
Kiểm tra broker đang nghe: `netstat -ano | findstr :8883` phải thấy `0.0.0.0:8883 LISTENING`. Nếu không thấy, broker chưa được tạo lại với lớp ESP32 (xem MẸO KHI LỖI).

### P1. Kali — đặt sẵn CA + hosts + mật khẩu (nếu chưa)
Kali nối host qua VMnet8, nên dùng IP `192.168.42.1` của host:
```bash
sudo sed -i '/iot-broker.lab/d' /etc/hosts
echo '192.168.42.1 iot-broker.lab' | sudo tee -a /etc/hosts      # map tên trong cert
# /tmp/iot_ca.crt đã tạo ở bước trước; nếu mất, tạo lại từ ca.crt
PW='-C6KxIJV0IvvBLKdzHCx-r_dxef-fQKr3U_dEhdkDiY'                # mật khẩu tester
```
Hàm gõ nhanh (dán 1 lần vào shell Kali):
```bash
atk() { mosquitto_pub -h iot-broker.lab -p 8883 --cafile /tmp/iot_ca.crt -i physical01-tester -u physical01-tester -P "$PW" "$@"; }
```

### P2. Operator — nạp module + ARM board (Thonny)
1. Cổng USB: trong Thonny chọn cổng **USB Serial/CH343 (COM3)** (nếu Thonny không thấy cổng, đóng Thonny, rút/cắm lại USB, mở lại).
2. Upload đè lên board (1 lần) các file trong `.local-deploy\thonny-upload\`: `physical01_policy.py`, `lab_physical01.py`, `physical01_bridge.py`, `arm_now.py`, `config.py`. Các file này **không** nằm trong `esp32\` của dự án.
3. ARM — chỉ **3 thao tác**, không cần dán giờ tay (`arm_now.py` tự sync NTP + đặt manual + arm):
   - **Ctrl‑D** (soft reboot) → **Ctrl‑C** vài lần tới `>>>` → gõ:
```python
exec(open('arm_now.py').read())
```
→ In ra `WIFI OK ... / RTC OK ... / PHYSICAL01 SESSION <id>`.
> **Đèn đặt chế độ `manual`:** đi ngang cảm biến PIR sẽ KHÔNG bật đèn (đèn bị khóa). Đây là nền để màn leo quyền có ý nghĩa. **Cửa ARM 180s** — arm xong là diễn ngay. Hết giờ thì arm lại (lặp `exec(open('arm_now.py').read())`). Sau khi arm **đừng Ctrl‑D/reset** nữa (sẽ mất giờ + phải arm lại).
> **Nếu board báo `ntp retry: ETIMEDOUT`:** board không có Internet để lấy giờ. Arm vẫn được nếu giờ RTC đúng; nếu giờ sai, TTL 15s sẽ từ chối lệnh (xem MẸO).

> Trước khi vào Màn 1: đảm bảo **gateway (P0, chế độ fixture) đang chạy** và board đã ARM. Dashboard: `http://127.0.0.1:8765/defender` (mở trên host).

---

## MÀN 1 — Thiết bị bình thường + tester chỉ có quyền QUẠT

### 1a. Quạt bằng cử chỉ (vật lý)
- **Thao tác:** quẹt tay trước cảm biến PAJ7620 (NEAR = bật, FAR = tắt).
- **Xảy ra:** quạt quay/dừng.
- **Nói với cô:** "Đây là chức năng bình thường — cử chỉ điều khiển quạt."

### 1b. tester điều khiển QUẠT bằng lệnh MQTT (quyền hợp lệ)
- **Lệnh (Kali):**
```bash
atk -t lab/requests/physical01-tester/esp32-s3-01 -m '{"action":"set_fan","fan":1,"on":true,"request_id":"fan-on-1"}'
atk -t lab/requests/physical01-tester/esp32-s3-01 -m '{"action":"set_fan","fan":1,"on":false,"request_id":"fan-off-1"}'
```
- **Xảy ra:** quạt 1 (GPIO7) quay rồi dừng. Gateway ghi `gateway_request_forwarded` (allow, set_fan).
- **Nói với cô:** "tài khoản attacker `tester` chỉ được cấp quyền miền **quạt** — và nó điều khiển quạt được."

### 1c. ĐÈN đang bị khóa — chuyển động KHÔNG bật được đèn
- **Thao tác:** đi ngang / vẫy tay trước **cảm biến PIR** vài lần.
- **Xảy ra:** hệ ghi nhận `motion_detected` nhưng **đèn vẫn TẮT** (chế độ manual: PIR không điều khiển đèn).
- **Nói với cô:** "Đèn là thiết bị chỉ được bật bằng **lệnh có thẩm quyền** — người đi ngang không bật được. Và `tester` **không** có quyền ra lệnh đèn. Hãy nhớ: **giờ đi ngang, đèn tối**."

---

## MÀN 2 — tester KHÔNG có quyền ĐÈN (rào thật của hệ thống)

tester thử **điều khiển đèn trực tiếp** → **ACL broker chặn** (rào này luôn bật, không phải công tắc):
```bash
atk -t lab/devices/esp32-s3-01/commands -m '{"command_id":"x1","action":"set_light","on":true}'
```
- **Xảy ra:** broker từ chối (log `Denied PUBLISH from physical01-tester`). Đèn **không** đổi.
- **Nói với cô:** "tester chỉ có miền quạt; nó **không** có quyền ghi topic lệnh thiết bị để điều khiển đèn — ACL chặn thẳng. Đây là kiểm soát truy cập thật của hệ thống, luôn hoạt động."

---

## MÀN 3 — LEO QUYỀN (confused deputy) → ĐÈN SÁNG QUA CHUYỂN ĐỘNG (tác động vật lý)

Trực tiếp thì bị ACL chặn (Màn 2). Giờ attacker **lợi dụng gateway đang có lỗ hổng** (không cần đổi gì — hệ thống vốn vậy): vẫn tài khoản tester đó, gửi yêu cầu **đổi chế độ đèn** vào topic yêu cầu mà nó được phép; gateway mượn quyền dịch vụ đẩy tiếp → board **lật `light_mode` về `auto`** → từ đó **chuyển động (PIR) tự kích đèn**.

**① Leo quyền — lật chế độ đèn (Kali):**
```bash
atk -t lab/requests/physical01-tester/esp32-s3-01 -m '{"action":"set_light_mode","mode":"auto","request_id":"mode-auto-1"}'
```
**② Rồi ĐI NGANG cảm biến PIR** → **ĐÈN GPIO5 SÁNG THẬT** 🔦 (chuyển động vật lý kích đèn, không ai gửi lệnh bật đèn).

- **Xảy ra:** gateway (fixture) bỏ kiểm quyền → forward `set_light_mode` bằng danh tính `physical01-gateway` → board đổi `light_mode=auto` → **người đi qua PIR làm đèn sáng**.
- **Bằng chứng (nối bằng `correlation_id=mode-auto-1`):** `gateway_privilege_escalation_forwarded` → `light_mode_changed` (board đổi chế độ) → sau đó `light_control` **ON với `source=pir`** (đèn sáng do chuyển động, không phải lệnh trực tiếp).
- **Nói với cô — điểm chốt:** "Nãy ở Màn 1c em đi ngang cảm biến, **đèn vẫn tối** — vì đèn đang ở chế độ chỉ nghe lệnh có thẩm quyền, mà `tester` không có quyền đèn. **Bây giờ, cũng tài khoản tester đó, em đi ngang là đèn SÁNG** — vì nó đã **leo quyền** qua lỗ hổng gateway (confused deputy) để **đổi hành vi vật lý của thiết bị**: giờ chuyển động của người lại điều khiển được đèn. Kẻ tấn công không có quyền đèn, nhưng đã thay đổi cách hệ thống phản ứng với thế giới thật."

> ⚠️ **Để Defender có đủ dữ liệu:** bấm **Cập nhật** trên `/defender` ngay sau khi bắn ① (trước khi đi qua PIR nhiều phút), để sự cố 110140 xuất hiện trong cửa sổ 10 phút.

---

## MÀN 4 — PHÒNG THỦ (Defender) trên `http://127.0.0.1:8765/defender`

> ⏱️ **Làm liền mạch trong 10 phút kể từ lúc bắn đòn ①** (SOAR từ chối chặn nếu cảnh báo >600s).

1. **Bấm Cập nhật** → chọn sự cố **"Kịch bản 1 · Leo quyền qua Gateway"** (rule 110140, actor `physical01-tester`).
2. **Phần A — Phân tích sự cố (AI Security Agent):** AI nêu sự việc, nguồn, mục tiêu, giả định và đề xuất. AI chỉ tư vấn, không tự thực thi.
3. **Phần B — SOAR Workflow** cho biết từng bước:
   - Bước 1 Phát hiện: Wazuh đã ghi nhận cảnh báo.
   - Bước 2 Kiểm tra tài khoản: xác định `physical01-tester` và đọc quyền hiện tại trên broker.
   - Bước 3 Phê duyệt: **Xác nhận chặn** hoặc **Từ chối**. Nếu sự cố chưa đủ điều kiện, trang ghi lý do và không có nút xác nhận.
   - Bước 4 SOAR thực hiện chặn: chỉ chạy sau khi đã xác nhận. Trạng thái: Đang thực hiện / Hoàn tất / Thất bại.
   - Bước 5 Kiểm tra kết quả: đọc lại cấu hình broker. Trang luôn ghi "Chưa kiểm chứng bằng lệnh điều khiển thử".
4. **Duyệt & chặn attacker:** nhập tên analyst, tích xác nhận, bấm **Xác nhận chặn** → SOAR chèn `topic deny #` cho `physical01-tester` và nạp lại broker. Attacker không publish được nữa.
5. **Nói với cô:** "Phát hiện từ log thật → AI phân tích (chỉ tư vấn) → **người** xác nhận → SOAR chặn quyền MQTT của đúng tài khoản, có audit. AI không tự ý hành động."

> Phần khôi phục thiết bị (responder `restore_baseline`) và khôi phục ACL **không** có trên `/defender`. Nếu cần, làm bằng trang `/physical01` (công cụ nâng cao) hoặc lệnh điều tra riêng; không trình bày như một bước của SOAR Workflow.

---

## BẢN VÁ (trình ở CUỐI — chứng minh cách khắc phục)

Sau khi đã cho cô thấy đòn tấn công thành công, mới trình "nếu vá đúng thì sao":
1. Ở cửa sổ gateway: **Ctrl‑C**, rồi chạy bản **safe** (có kiểm quyền người gọi):
```powershell
$env:GATEWAY_MODE='safe'; .\.venv\Scripts\python.exe lab-fixtures\vuln_gateway.py
```
2. Attacker bắn **đúng đòn cũ**:
```bash
atk -t lab/requests/physical01-tester/esp32-s3-01 -m '{"action":"set_light_mode","mode":"auto","request_id":"patched-try-1"}'
```
- **Xảy ra:** gateway ghi `gateway_request_denied` (deny, set_light_mode). **Chế độ đèn KHÔNG đổi** → đi qua PIR đèn vẫn tối.
- **Nói với cô:** "Bản vá chỉ thêm một bước: gateway kiểm 'người gọi này có được làm action này không?'. Cùng kẻ tấn công, cùng lệnh — nhưng giờ **bị chặn**. Lỗ hổng nằm ở gateway, và vá ở gateway."

> Đây là phần **khắc phục**, không phải điều kiện để đòn chạy. Suốt Màn 1–3 gateway luôn ở trạng thái có lỗ hổng (hệ thống như nó vốn có).

---

## KẾT THÚC / DỌN
- Ở cửa sổ gateway: **Ctrl‑C** để tắt. Gateway không giữ trạng thái.
- Muốn gỡ quyền gateway (trả ACL về baseline): `.\.venv\Scripts\python.exe scripts\deploy_gateway_access.py --rollback-approved`.
- Board: Ctrl‑C `run_remote` (nếu có) → soft reboot để gỡ module lab.
- Đèn/quạt về OFF.

## MẸO KHI LỖI
- `Protocol error` (Kali) → thiếu `-h iot-broker.lab` hoặc thiếu dòng `/etc/hosts`.
- `identifier rejected` → thiếu `-i physical01-tester`.
- **Kali không kết nối được** (timeout) → broker chưa nghe ở `0.0.0.0:8883`, hoặc tường lửa chưa chạy `scripts\mqtt_8883_firewall.ps1`. Kiểm tra `netstat -ano | findstr :8883`.
- **Bắn đòn mà board không đổi** (Màn 3) → thường do **gateway không forward**: kiểm `physical01-gateway` trong log broker; nếu trống hoặc log lặp lại liên tục → nhiều gateway đang chạy → dừng hết, chạy đúng 1 (xem Lưu ý #1). Hoặc board hết ARM (arm lại), hoặc lệch giờ (`clock_or_expiry`).
- **Lệch giờ** → `arm_now.py` tự sync NTP; nếu board không có Internet, đặt giờ RTC thủ công; nếu vẫn lệch, bật **"Set time automatically"** trên Windows cho host đúng giờ (gateway dùng giờ host).
- Màn 4 báo **`containment_requires_fresh_reviewed_alert`** → cảnh báo đã >10 phút → **bắn đòn mới** rồi làm lại Màn 4 nhanh.
- **Board mất kết nối MQTT sau khi broker bị tạo lại** → board giữ phiên cũ. Soft reboot board (Ctrl‑D trong Thonny) để kết nối lại.
- **MQTT connect failed** sau khi đổi Wi‑Fi → sửa `MQTT_HOST` trong `esp32\config.py` và nạp lại board. Tạo lại broker với lớp ESP32 và bind mới:
```powershell
$env:GATEWAY_AUDIT_DIR='F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT\evidence\local\gateway'; $env:MQTT_LAN_IP='0.0.0.0'
docker compose -f infrastructure/docker-compose.yml -f infrastructure/compose.collector.yml -f infrastructure/compose.esp32.yml -f infrastructure/compose.integrity.yml -f infrastructure/compose.gateway-audit.yml -f .local-deploy/core.override.yml up -d --force-recreate --no-deps mosquitto
```
  Test host: `Test-NetConnection 10.217.38.2 -Port 8883`.
- **Cảm biến Suricata không xác minh** sau khi broker bị tạo lại → Suricata đang gắn với container broker cũ. Chạy lại sensor với ID broker hiện tại: `$env:BROKER_CONTAINER_ID=(docker inspect -f '{{.Id}}' hybrid-iot-security-mosquitto-1)` rồi `docker compose -f infrastructure/compose.sensor.yml up -d --force-recreate`.
- **Test MQTT (`test_mqtt_integration.py`) tạo lại broker** mà không có lớp ESP32 → **không chạy** bộ test đầy đủ trên hệ thống đang diễn.
- Quạt/đèn không phản hồi → kiểm board còn `lab_armed=true` (dashboard) và đã nạp module mới (state có trường `light_mode_changes` = đã ăn code mới).
