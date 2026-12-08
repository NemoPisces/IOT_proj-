# SC-PHYSICAL-01 — Audit và baseline phần cứng

Ngày 01/11/2026. Kịch bản riêng: Gesture Mapping Tampering trên ESP32 thật.
Không dùng kết quả SC01 MQTT hoặc thiết bị mô phỏng để nghiệm thu kịch bản này.

## Kết luận từ source và board

LEFT chọn Fan 1; RIGHT chọn Fan 2. Hai cử chỉ này chưa trực tiếp ghi GPIO quạt.
UP bật quạt đã chọn, DOWN tắt quạt đã chọn; NEAR/FAR bật/tắt cả hai.
Vì thế phép thử có ảnh hưởng vật lý phải dùng LEFT → UP và RIGHT → UP,
với trạng thái OFF ban đầu và số lần thao tác có giới hạn.

Không tìm thấy đường thay đổi gesture mapping qua MQTT hoặc Web hiện tại.
Command Policy và Gateway chỉ nhận set_fan/set_all/set_light/set_light_mode.
HTTP không có route thay mapping. Không có căn cứ gọi đây là lỗ hổng khai thác
từ xa. Phần can thiệp trong tương lai phải là test hook lab có cấp phép và TTL.

## Đường xử lý thực tế

PAJ7620U2 tại 0x73 → I2C0 SDA8/SCL9 → đọc 0x43 và 0x44 → ghép gesture flags →
neutral rearm + cooldown650ms → decode LEFT/RIGHT/UP/DOWN/NEAR/FAR →
selected_fan → set_fan → GPIO7 hoặc GPIO6 theo relay polarity cấu hình riêng.
SSR GPIO5 do logic PIR/Web/MQTT riêng; không cần thay đổi để minh họa sai mapping.

- Raw gesture hiện tại: tên suy từ flag cảm biến; chưa log nguyên giá trị register.
- Configured action: nhánh hardcode trong poll_gesture, chưa có phiên bản/checksum
  mapping runtime hoặc API cấu hình.
- Executed action: LEFT/RIGHT đổi selected_fan; UP/DOWN gọi set_fan. fan_control
  chỉ ghi ý định và trạng thái GPIO, không có tachometer/phản hồi vật lý.
- Event gesture và fan_control hiện chưa dùng một correlation ID chung cho cùng
  thao tác cử chỉ. Chưa log đủ expected_action/executed_action để phát hiện mismatch.

## Kiểm tra trực tiếp được phép trên board

Đã dùng Thonny qua COM3, không chiếm cổng bằng tiến trình serial khác.
Đã đọc sys.implementation/os.uname/network/file list, không đọc hoặc in mật khẩu.

- MicroPython1.29.0, build ESP32_GENERIC_S3-SPIRAM_OCT, board ESP32-S3.
- Wi-Fi connected, IP10.33.162.27; Web allowlist trên board có10.33.162.2.
- Bốn file trên board khớp SHA256 repository:

| File | SHA256 |
|---|---|
| main.py | e80b6d6784b6eb69c504a41bbc6e22d1a9e0ea36e81754b9c0b85294b73caf26 |
| command_policy.py | ebf56f24111e7ea9642c4d0977b66df519224500b2775c56cf37cca86b66c16b |
| mqtt_bridge.py | 9ddb2a415ec5e8b4cf80fb867f673a4a79e4763f022db82ecb17bc8aa32fe48c |
| web_ui.py | 7693e6a0da8343f5ad23aedf81e0eb66e346f555b016bae0a45e9f2752c1d2fb |

Board ở REPL lúc kiểm tra. Đã chạy lại main.py có sẵn, không upload hay ghi đè file:

```python
exec(open('main.py').read(), {'__name__': '__main__'})
```

Collector đã nhận event thật từ boot_id a380f01b128875abc2528d8a:
heartbeat ONLINE, simulated=false, validation_status=valid, sensor=true,
fans=[false,false], selected=1. Có log gesture DOWN/fan_control OFF trên Shell.
Đây là bằng chứng phần mềm và đường thu thập, không xác nhận cánh quạt vật lý.
Ví dụ heartbeat source ID a380f01b128875abc2528d8a-22,
collected_at2026-11-01T08:50:54.049897Z.

HTTP /status với token local trên laptop trả403. Không tắt auth hoặc thay allowlist.
Chưa phân biệt được token trên laptop khác board hay peer khác mong đợi;
403 không được coi là board hỏng. Baseline dùng USB log và Collector.

## Defender hiện tại và khoảng thiếu

Collector có thể giữ payload mới trong schema hiện tại và gắn identity từ topic.
Chưa có detector/rule Wazuh chuyên mapping integrity hoặc raw/executed mismatch.
SOAR cũ chỉ có playbook restrict/restore hai identity MQTT lab, chưa có action
khôi phục mapping ESP32. AI cũ có read-only tools cho incident/rule/history nhưng
allowlist context chưa hỗ trợ sự kiện mapping và chưa có worker tự động cho bài này.
Suricata không được tính vào bằng chứng nếu chưa xác minh capture thật.

## Thiết kế ít thay đổi nhất — chưa triển khai

1. Giữ nguyên main.py, driver và cấu hình production; tạo entry lab riêng.
2. Lab mapping chỉ ở RAM, baseline không đổi; local administrator arm mỗi phiên.
3. MQTT request/restore lab tách topic và identity; TLS/ACL vẫn bắt buộc.
4. Session capability, replay guard, TTL, giới hạn thao tác và local emergency restore.
5. Reboot/timeout/mất MQTT khôi phục baseline và đưa outputs về trạng thái đã thống nhất.
6. Trace raw flag/name, baseline expected action, effective mapping/action, selected fan,
   version/hash, command ID, physical_verification=pending_operator_observation.
7. Detection/Wazuh/SOAR/AI cho mapping phải có test offline trước khi đưa lên board.
8. SOAR restore sau approval phải kiểm chứng mapping ACK và lượt quẹt thật sau phục hồi.

## Tiêu chí nghiệm thu hiện tại

| Tiêu chí | Kết quả | Bằng chứng/thiếu |
|---|---|---|
| Firmware/driver/source đúng baseline | PASS | USB audit và bốn checksum khớp |
| Gesture LEFT/RIGHT và ảnh hưởng vật lý trước thử | NOT_RUN | Chờ người dùng quẹt và quan sát |
| Thao tác đảo mapping có kiểm soát | NOT_RUN | Chưa có test hook, chưa kích hoạt |
| ESP32 thực hiện sai mapping chuẩn | NOT_RUN | Chưa can thiệp |
| Collector nhận sự kiện thiết bị thật | PASS | Boot ID và live heartbeat/health nêu trên |
| Collector có mapping trace đầy đủ | NOT_RUN | Chưa có schema payload/adapter mới |
| Wazuh cảnh báo mapping thật | NOT_RUN | Chưa có rule và event mapping |
| AI điều tra mapping | NOT_RUN | Chưa mở rộng tools/context |
| SOAR khôi phục mapping sau approval | NOT_RUN | Chưa có playbook mapping |
| Gesture/ảnh hưởng vật lý sau recovery | NOT_RUN | Chưa can thiệp |
| Không ghi đè firmware/cấu hình production | PASS | Chỉ đọc và chạy file có sẵn; không upload |

Phê duyệt mới nhất cho phép kiểm tra phần cứng. Không suy diễn phê duyệt này thành
cho phép ghi đè main.py, bỏ TLS/ACL hoặc triển khai bốn kịch bản khác.
