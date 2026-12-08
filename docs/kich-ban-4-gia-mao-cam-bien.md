# KB4 — Kali giả mạo dữ liệu cảm biến (Sensor Spoofing / False Data Injection)

**Loại:** đặc hiệu IoT (khai thác niềm tin mù vào cảm biến). **Thật/ảo:** ảo — thiết bị `temperature-01`.
**Phát hiện:** Wazuh rule **110104**. **Ứng phó:** SOAR cô lập danh tính thiết bị qua ACL. **Không dùng AI.**

## Cơ chế (vì sao thành công)
Attacker ở Kali dùng credential lab `temperature-01` (giả định credential cảm biến bị lộ) để publish
một telemetry giả `180°C / 145%` lên topic của cảm biến. Collector kiểm ngưỡng vật lý (−40…85°C,
0…100%) → phát `telemetry_integrity_anomaly` → Wazuh rule 110104. Vì Mosquitto dùng username làm
client ID, phiên Kali có thể thay phiên simulator trong lúc publish; sau khi Kali ngắt kết nối,
simulator tự kết nối lại. SOAR hiện cô lập identity `temperature-01` qua ACL sau khi người vận hành duyệt.
Đây là chiếm dụng credential lab để giả dữ liệu; không phải Kali sửa `config.json` trên Windows.

## Tách rõ Kali và Windows
Attacker chạy `attack.py sensor-spoof --execute` trên Kali. Windows chỉ chạy các bước phát hiện,
ứng phó, kiểm chứng và cleanup bằng `scripts/kb4_attack_chain.py`. Ứng phó bắt buộc có người duyệt.

| Lệnh | Việc | Bằng chứng |
|---|---|---|
| Kali: `python attack.py sensor-spoof --execute` | Publish một telemetry giả vào topic nhiệt độ | PUBACK + correlation ID của lượt Kali |
| Windows: `... detect` | Chờ Wazuh rule 110104 | alert mới khớp thời gian/correlation |
| Windows: `... respond --operator X --approve` | SOAR cô lập `temperature-01` qua ACL | `contained_pending_verification` |
| Windows: `... verify` | Đối chiếu denial mới của broker | `Denied PUBLISH from temperature-01` |
| Windows: `... restore` | Gỡ cô lập và khởi động lại simulator ở normal | ACL gốc + telemetry normal trở lại |
| `... status` | Trạng thái hiện tại | sensor_mode / acl_contained |
| `... watch` | **Bảng theo dõi sống** (số đo, phát hiện, cô lập) | nhìn dấu hiệu đổi thời gian thực |

## Quan sát trực tiếp — cách demo cho cô (2 cửa sổ)
Mục tiêu: người xem **nhìn thấy dấu hiệu tấn công** thay đổi theo thời gian thực, không chỉ đọc JSON.

- **Cửa sổ 1 (màn quan sát):** để chạy liên tục, cô nhìn vào đây.
  ```
  .\.venv\Scripts\python.exe scripts\kb4_attack_chain.py watch
  ```
  Bảng hiển thị: số đo mới nhất, tính hợp lý, số cảnh báo Wazuh 110104, trạng thái cô lập, và dòng
  TRẠNG THÁI lớn: `Bình thường` → `ĐANG BỊ TẤN CÔNG` → `ĐÃ CHẶN`.
- **Kali (attacker):** chạy đúng một lệnh tấn công:
  ```bash
  python attack.py sensor-spoof --execute | tee kali-temperature-spoof.jsonl
  ```
- **Windows (defender):** chỉ chạy ứng phó/cleanup; không đổi chế độ sensor để tạo cuộc tấn công:
  ```
  .\.venv\Scripts\python.exe scripts\kb4_attack_chain.py detect
  .\.venv\Scripts\python.exe scripts\kb4_attack_chain.py respond --operator demo-analyst --approve
  .\.venv\Scripts\python.exe scripts\kb4_attack_chain.py restore
  ```

Diễn biến người xem thấy ở cửa sổ 1:
1. Ban đầu: `temperature ≈ 25°C · hợp lý · Bình thường`.
2. Sau publish từ Kali: số đo nhảy lên `180°C · BẤT THƯỜNG`, Wazuh ghi rule 110104 → `ĐANG BỊ TẤN CÔNG`.
3. Sau `respond`: `Cô lập SOAR: ĐÃ CHẶN`, số đo đứng im (thiết bị bị cắt) → `ĐÃ CHẶN`.
4. Sau `restore`: về lại `Bình thường`.

**Màn chuyên nghiệp (tuỳ chọn):** mở Wazuh Dashboard `https://127.0.0.1:8443` (đăng nhập bằng tài khoản
của bạn), vào Threat Hunting, lọc `rule.id: 110104` — cảnh báo hiện lên kèm số đo giả. Đây là console SOC thật.

## Hướng dẫn chạy từng bước
Yêu cầu: Docker Desktop đang chạy; lab `hybrid-iot-security` lên; **không cần Ollama** (đã bỏ AI).

```powershell
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py detect
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py respond --operator demo-analyst --approve
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py verify
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py restore
```

Chạy `python attack.py sensor-spoof --execute` trên Kali trước. Sau đó trên Windows: detect → người vận hành duyệt respond → verify → restore.

Trình bày cho người xem: mở Wazuh Dashboard `https://127.0.0.1:8443` (lọc rule 110104) để thấy cảnh báo,
và `docker exec hybrid-iot-security-mosquitto-1 cat /tmp/broker-auth/acl` để thấy dòng chặn xuất hiện rồi biến mất.

## Đã kiểm chứng chạy thật (2026-11-18)
Windows đã từng tạo dữ liệu test nội bộ (51 cảnh báo) → respond cô lập (`contained_pending_verification`) →
broker `Denied PUBLISH from temperature-01` → restore gỡ sạch, cảm biến publish lại bình thường.

Kết quả lịch sử này không phải bằng chứng attacker Kali. Lượt Kali chỉ được tính PASS khi log Kali,
Collector và Wazuh khớp cùng timestamp/correlation ID.

## File thay đổi cho KB4
- `soar/broker_policy.py` — thêm tài khoản thiết bị ảo vào `TARGETS`.
- `soar/engine.py` — thêm khối gán actor cho rule 110104 (nguồn `collector`, có `payload.reasons`).
- `scripts/kb4_attack_chain.py` — script attack-chain (mới).
- Phát hiện (collector Monitor + rule 110104) có sẵn, không sửa. Test lõi SOAR: 29/29 pass.
