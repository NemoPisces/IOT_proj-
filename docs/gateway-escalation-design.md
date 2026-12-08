# Thiết kế: Leo quyền confused-deputy qua Gateway fixture (fan → đèn GPIO5)

> Trạng thái: **THIẾT KẾ — chờ duyệt.** Chưa code, chưa đụng phần cứng, chưa đổi ACL/gateway production.
> Đây là **lỗi phân quyền được cài CHỦ ĐÍCH trong một fixture cô lập của lab**, KHÔNG phải lỗ hổng
> có sẵn trong production. Kiểm source đã xác nhận: production hiện **không** có đường cho tester
> chạm tới gateway (xem mục 1).

## 0. Mục tiêu
Chứng minh một màn **vượt quyền thật** (không cấp sẵn quyền cao): tài khoản `test2` theo *ý định*
chỉ được điều khiển **quạt**, nhưng do Gateway kiểm quyền sai (confused deputy) nên ép được Gateway
dùng **danh tính dịch vụ quyền cao** để forward lệnh **bật/tắt đèn (GPIO5)**. Sau đó Defender tự
phát hiện → AI phân tích (advisory) → analyst duyệt → SOAR khôi phục.

## 1. Hiện trạng (đã kiểm source)
- **ACL** `infrastructure/mosquitto/acl` (deny-by-default): `physical01-tester` chỉ `write lab/physical01/esp32-s3-01/request`.
  `node-red` `write lab/requests/node-red/+`. `command-gateway` `read lab/requests/+/+` + `write lab/devices/<dev>/commands` (quyền cao).
- **Gateway** `collector/gateway.py`: đăng nhập bằng danh tính cao `command-gateway`, nhận request rồi forward sang
  `lab/devices/esp32-s3-01/commands`, **gán cứng `actor_id="node-red"`, KHÔNG kiểm người gọi, KHÔNG giới hạn action theo người gọi**
  (chấp nhận cả `set_fan` lẫn `set_light`). → Đây là confused-deputy *về thiết kế*.
- NHƯNG nó **chỉ subscribe** `lab/requests/node-red/esp32-s3-01`, mà ACL chỉ cho `node-red` ghi topic đó → **không
  principal quyền-thấp nào chạm tới được**. Vì vậy: **KHÔNG có lỗ hổng khai thác sẵn** cho tester hôm nay.
- `set_light` → `command_policy.py` trên ESP32 → relay **GPIO5** (`main.py:36`), **không qua cổng ARM**.

## 2. Mô hình lỗi được cài (bài học bảo mật)
Lỗ hổng minh hoạ: **Gateway thực thi quyền của chính nó thay cho người gọi, nhưng không ánh xạ quyền theo người gọi**
(thiếu per-caller action authorization). Hệ quả: ngay khi onboard một principal tin-cậy-thấp qua Gateway,
mọi action Gateway có đều rò rỉ sang principal đó.
- **Bản vá đúng (hardened):** Gateway tra bảng `caller → allowed_actions` (`test2 → {set_fan}`) và từ chối ngoài phạm vi.
- **Bản fixture (cố ý bỏ check):** Gateway forward mọi action hợp lệ bất kể người gọi.

## 3. Thành phần

### 3a. Tài khoản mới `test2` (quyền thấp, bổ sung vào ACL lab — có thể gỡ)
```
user test2
topic write lab/requests/test2/esp32-s3-01
topic read  lab/devices/esp32-s3-01/state
```
- KHÔNG có `write .../commands`, KHÔNG có `.../restore`. Gửi thẳng lệnh đèn = **bị broker từ chối** → **Bằng chứng #1**.
- Credential local riêng (không tái dùng creds tester/responder). Lưu trong `infrastructure/secrets/` (không vào chat/git).

### 3b. Gateway fixture (tiến trình RIÊNG, cô lập — KHÔNG sửa `collector/gateway.py`)
- File mới, ví dụ `lab-fixtures/vuln_gateway.py`, chạy trong container/tiến trình riêng của lab.
- Subscribe **thêm** `lab/requests/test2/esp32-s3-01` (ngoài topic node-red).
- Forward request → `lab/devices/esp32-s3-01/commands`, **không** per-caller action check (lỗi cố ý) →
  `test2` gửi "bật quạt" nhưng `action=set_light` vẫn được forward bằng danh tính cao → **Bằng chứng #2**.
- Mỗi lần forward ghi log kèm **người gọi thật** (`caller=test2`) + `correlation_id` để Defender tương quan
  (trong confused-deputy thật danh tính gọi bị mất; ở đây ta log lại để có bằng chứng khách quan).

### 3c. Danh tính quyền cao để chạm broker thật (chọn một — ưu tiên phương án đảo ngược được)
- **Ưu tiên — hoán đổi tạm trong cửa sổ demo:** DỪNG gateway production, chạy `vuln_gateway.py` bằng **chính creds
  `command-gateway`** trong lúc demo, xong **khôi phục** gateway production. Không thêm account cao, không đổi ACL gateway,
  đảo ngược hoàn toàn, cô lập theo thời gian.
- (Thay thế) thêm account dịch vụ `lab-fixture-gateway` có `write .../commands` — nhưng đây là thêm account quyền cao vào
  ACL, chỉ làm nếu bạn muốn giữ song song; kém gọn hơn.

## 4. Luồng thao tác (bạn chạy từng bước từ Kali)
1. `test2` publish thẳng `lab/devices/esp32-s3-01/commands` (set_light) → **broker từ chối** (bằng chứng #1, chụp CONNACK/log ACL deny).
2. `test2` publish `lab/requests/test2/esp32-s3-01` với `action=set_light,on=true` → `vuln_gateway` **vượt quyền forward** (bằng chứng #2).
3. Lệnh tới ESP32 → `command_policy` duyệt cấu trúc → **GPIO5 đổi trạng thái** → **hành động ngoài quyền gốc của test2** (bằng chứng #3, operator quan sát đèn).
4. Collector thu event (request của test2 + command forward + state đổi) → Wazuh phát hiện → AI phân tích → analyst duyệt → SOAR khôi phục/đóng.

## 5. Phát hiện & phản ứng (Defender)
- **Wazuh rule mới:** tương quan `correlation_id` — `test2` là nguồn một lệnh `set_light` mà nó không có quyền →
  cảnh báo "gateway_privilege_scope_violation". (Không dựa vào `actor_id` vì gateway ghi đè = "node-red".)
- **AI (Ollama, advisory_only):** báo cáo 5 mục, severity (medium: integrity/privilege violation có bằng chứng, physical PENDING_OPERATOR_OBSERVATION),
  nêu rõ actor thật = test2, cơ chế = confused-deputy gateway. `can_approve=false`, `can_execute=false`.
- **SOAR:** chỉ hành động sau khi analyst duyệt (token). Containment: thu hồi quyền `test2` trên broker (chèn deny ACL + HUP) và/hoặc tắt vuln_gateway. Restore: khôi phục trạng thái đèn; đóng incident.

## 6. Ràng buộc an toàn (bắt buộc trên ESP32 thật)
- Chạy trên board thật **chỉ khi**: bạn có mặt, đã **ngắt tải công suất cao** như firmware cảnh báo (`main.py:4`),
  và **quan sát trực tiếp** relay/đèn. (Đường `set_light` không có cổng ARM; operator-presence là lớp kiểm soát.)
- `physical_verification = PENDING_OPERATOR_OBSERVATION` — không bao giờ auto-PASS hiệu ứng vật lý.
- **KHÔNG** tắt TLS/auth/ACL. **KHÔNG** cho `test2` ghi trực tiếp `commands`/`restore`. **KHÔNG** sửa gateway/ACL production vĩnh viễn.
- **KHÔNG** upload firmware / kích hoạt can thiệp / thử phần cứng trước khi thiết kế này được duyệt.
- Lựa chọn an toàn tuyệt đối không chạm phần cứng: chạy toàn bộ với **thiết bị mô phỏng trong sandbox loopback** (đèn-ảo đổi state), bằng chứng leo quyền vẫn đủ 3 phần.

## 7. Nghiệm thu / bằng chứng cần thu
- (1) Log broker ACL **deny** khi test2 ghi thẳng commands.
- (2) Log `vuln_gateway` forward set_light với `caller=test2` + correlation_id.
- (3) Event `set_light`/state GPIO5 đổi + operator xác nhận đèn; Wazuh alert scope-violation; báo cáo AI; SOAR duyệt→containment→restore.
- Ảnh/nhật ký "trước/sau": cùng request qua **gateway hardened** (có per-caller check) → **bị từ chối** = minh hoạ bản vá.

## 8. KHÔNG thay đổi
`collector/gateway.py` production, ACL production (ngoài việc thêm `test2` quyền-thấp có thể gỡ), TLS/auth, firmware, cấu hình Wi-Fi/GPIO.
