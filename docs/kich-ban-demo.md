# Kịch bản demo trực tiếp cho cô — SC-PHYSICAL-01 (≈12–15 phút)

Mục tiêu: cho cô thấy **một cuộc tấn công thật vào thiết bị IoT** và **hệ thống tự ghi nhận →
AI phân tích → mình (analyst) quyết định → SOAR thu hồi quyền attacker**, rồi khôi phục.

## Chuẩn bị trước khi vào phòng (làm trước, đừng để cô chờ)
- Docker đang chạy: broker, collector, gateway, Wazuh (manager/indexer/dashboard).
- Laptop và board cùng Wi-Fi; broker bind đúng IP (mặc định `10.34.239.2:8883`).
- Kali bật, `~/iot-lab/` có `ca.crt`, `physical01-tester.conf`, config `mosquitto_sub/pub`, `physical01_request.py`.
- Mở sẵn: (1) cửa sổ Kali; (2) PowerShell ở `F:\iot\hybrid-iot-security`; (3) trình duyệt Wazuh `https://localhost:8443`.
- **Arm board** (nhờ AI arm, hoặc theo Bước 0 trong `docs/physical01-defender.md`). Nhớ: arm rồi có **180 giây** để tấn công.

## Mạch trình bày

### 1) Giới thiệu (1–2 phút) — nói
"Đây là lab an ninh IoT lai: ESP32 thật điều khiển quạt/đèn bằng cử chỉ và cảm biến chuyển động,
kết nối MQTT có TLS và phân quyền. Em sẽ đóng vai kẻ tấn công trên Kali để **vô hiệu hóa đèn**
thiết bị, rồi cho cô xem hệ thống phòng thủ tự phát hiện và phản ứng." Chỉ vào sơ đồ trong `docs/bao-cao-do-an.md` mục 3.

### 2) TẤN CÔNG — trên Kali (2 phút)
Nói: "Em dùng tài khoản lab `physical01-tester`, gửi một yêu cầu hợp lệ về quyền để ép đèn tắt.
Đây là test-hook có cấp phép, không phải phá firmware." Chạy khối publish (Bước 1 trong runbook),
cho thấy `PUBLISHED`. Vẫy tay trước PIR: **đèn không sáng** dù có người — chỉ vào thiết bị thật.
Nhấn mạnh: "Thiết bị vẫn *cảm nhận* chuyển động, nhưng *đầu ra* bị chặn."

### 3) GHI NHẬN — Wazuh (2–3 phút)
Mở trình duyệt Wazuh (đã đăng nhập sẵn), vào **Discover**, lọc `rule.id: 110130`.
Nói: "Hệ thống tự thu log từ thiết bị và sinh cảnh báo mức 9 cho yêu cầu can thiệp này."
Rồi qua PowerShell chạy:
```
.\.venv\Scripts\python.exe -m soar sync
.\.venv\Scripts\python.exe -m soar list
```
Chỉ dòng `rule=110130  actor=physical01-tester  eligible=1  awaiting_approval` — "SOAR đã tạo một
incident và **quy đúng kẻ tấn công từ ACL broker**, chứ không tin dữ liệu tự khai."

### 4) AI PHÂN TÍCH (2 phút)
```
.\.venv\Scripts\python.exe scripts\analyze_incident.py <INC>
```
Mở file `.md` trong `evidence\local\ai\reports\`. Nói: "Tác tử AI đọc bằng chứng bằng công cụ **chỉ đọc**,
tóm tắt trung lập và đề xuất hành động — nhưng **AI không được tự thực thi** (`can_execute=false`),
quyền quyết định thuộc về người phân tích."

### 5) QUYẾT ĐỊNH + PHẢN ỨNG (3 phút) — điểm nhấn
Nói: "Sau khi xem bằng chứng, em quyết định **thu hồi quyền của kẻ tấn công**." Chạy:
```
.\.venv\Scripts\python.exe -m soar approve <INC> --action restrict --confirm-target physical01-tester --reason "Reviewed physical01 evidence"
.\.venv\Scripts\python.exe -m soar execute <INC> --action restrict --approval-file "<approval_file>"
```
Kết quả `contained_pending_verification`. **Chứng minh có hiệu lực** — quay lại Kali thử publish lại:
```bash
XDG_CONFIG_HOME=$HOME/iot-lab mosquitto_pub -d --cafile ca.crt -h iot-broker.lab -p 8883 -i physical01-kali-01 -t lab/physical01/esp32-s3-01/request -m '{"x":1}'
```
Trên laptop: `docker logs --since 60s hybrid-iot-security-mosquitto-1 2>&1 | findstr "Denied"`
→ chỉ dòng **`Denied PUBLISH from physical01-kali-01`**: "Kẻ tấn công đã bị chặn, không gửi lệnh được nữa."

### 6) KHÔI PHỤC + ĐÓNG (2 phút)
Nói: "Phía phòng thủ dùng tài khoản riêng `physical01-responder` để khôi phục thiết bị." (nhờ AI dựng lệnh restore).
Cho thấy state `light_suppressed=false`, vẫy tay → **đèn sáng lại**. Rồi roll back ACL + đóng incident:
```
.\.venv\Scripts\python.exe -m soar approve <INC> --action restore --confirm-target physical01-tester --reason "Threat handled; reset lab"
.\.venv\Scripts\python.exe -m soar execute <INC> --action restore --approval-file "<approval_file_restore>"
.\.venv\Scripts\python.exe -m soar close <INC> --verification-note "Attacker ACL contained then rolled back; device restored; operator observed light"
```

### 7) Chốt (1 phút) — nói
"Toàn bộ là: tấn công thật → tự ghi nhận → AI phân tích → người quyết định → SOAR phản ứng có kiểm toán →
khôi phục. Mọi hành động đều cần phê duyệt, không có bước nào giả lập; kết quả vật lý do mình quan sát trực tiếp."

## Câu hỏi cô có thể hỏi — trả lời sẵn
- *"Sao biết đúng kẻ tấn công?"* → Danh tính lấy từ **ACL topic của broker**, không tin payload tự khai.
- *"AI có tự chặn không?"* → Không. AI chỉ đọc và tư vấn; con người phê duyệt; SOAR mới thực thi.
- *"Có phải lỗ hổng firmware không?"* → Không. Là test-hook lab có cấp phép, có TTL/hạn mức/tự khôi phục.
- *"Log có bị làm giả không?"* → Không chèn log/alert giả; hiệu ứng vật lý do người quan sát, log chỉ là trạng thái lệnh.
- *"Chạy lại được không?"* → Được; sau khi roll back ACL và soft reboot board là demo lại từ đầu.

## Phương án dự phòng khi trục trặc
- Arm hết hạn / `local_admin_arm_required`: nhờ AI arm lại rồi publish trong 180s.
- Lệch đồng hồ Kali (`fresh_device_state_required`): khối publish đã có `sudo date ... +3` tự đồng bộ.
- Đổi Wi-Fi giữa chừng: dừng lại, trỏ lại IP (xem cuối `docs/physical01-defender.md`).
- Ollama tắt: AI tự chạy fallback theo rule — vẫn có báo cáo, vẫn hoàn tất vòng.
```
# kiểm thử offline để trấn an trước khi demo
.\.venv\Scripts\python.exe -m pytest tests/test_soar.py tests/test_ai_agent.py -q
```
