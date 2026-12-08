# Shuffle → ESP32 thật (Physical01)

Workflow đã tạo: `IOT Shuffle - Physical01 Safe Response`  
Workflow ID: `c558758e-c743-43dd-9836-b0537f39418b`  
Webhook: `webhook_bf0b0bb3-6318-5fd5-b2aa-82abf0fe7aa7`

## Luồng

`Wazuh 110130 → Shuffle → HTTP adapter → MQTT physical01/forward → ESP32 GPIO → IOT_EVENT → verified=true`

Workflow không nhận shell command và không tự đoán trạng thái. Adapter chỉ gửi `physical_set_fan` cho `esp32-s3-01`; board phải có phiên ARM đang hoạt động.

## Chạy một lượt

### 1. Arm ESP32

Trong Thonny, sau khi board đã kết nối Wi-Fi, dùng đúng luồng ARM trong `docs/physical01-defender.md` và gọi:

```python
import lab_physical01
lab_physical01.run_remote(arm_seconds=180, gesture_to_mqtt=True)
```

Phải thấy `PHYSICAL01 SESSION ...`. RTC của board phải đúng UTC; nếu lệch, board sẽ từ chối request hết hạn.

### 2. Kiểm tra Shuffle và adapter

```powershell
Invoke-RestMethod http://127.0.0.1:8787/health
```

Trong Shuffle, workflow trên phải ở trạng thái **Running**.

### 3. Kích hoạt workflow

Có thể chờ Wazuh rule `110130` tự gọi webhook. Để kiểm tra nhanh workflow sau khi board đã ARM:

```powershell
$body = '{"rule":{"id":"110130"},"device_id":"esp32-s3-01","scenario_id":"SC-PHYSICAL-01"}'
Invoke-RestMethod `
  -Method Post `
  -Uri 'http://127.0.0.1:5001/api/v1/hooks/webhook_bf0b0bb3-6318-5fd5-b2aa-82abf0fe7aa7' `
  -ContentType 'application/json' `
  -Body $body
```

### 4. Kiểm chứng kết quả thật

Trong Shuffle mở **Executions** của workflow. HTTP action phải trả:

```json
{
  "ok": true,
  "action": "physical_set_fan",
  "device_id": "esp32-s3-01",
  "verified": true,
  "verification_basis": "esp32_iot_event"
}
```

Trên Thonny phải xuất hiện event có `event_type` `fan_control` hoặc `fan_command_executed`, `fan: 1`, `on: false`. Fan 1 phải tắt thật.

Audit phía laptop:

```powershell
Get-Content evidence\local\soar\audit.ndjson -Tail 20 |
  Select-String 'physical_set_fan|esp32-s3-01|esp32_iot_event|verified'
```

## Trạng thái lỗi an toàn

- `physical_session_not_armed`: board chưa ARM hoặc đã hết 180 giây; không có lệnh nào được gửi.
- `physical_device_event_not_verified`: không thấy `IOT_EVENT` tương ứng; không được ghi nhận là đã xử lý thành công.
- `clock_or_expiry`: RTC board/Kali/laptop lệch; đồng bộ UTC rồi ARM lại.

Sau demo, Ctrl-D trên board để kết thúc phiên và đưa thiết bị về trạng thái an toàn.
