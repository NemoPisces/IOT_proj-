# Kịch bản 4 — Chiếm phiên MQTT của ổ cắm ảo

Mục tiêu là cho thấy một hậu quả quan sát được mà vẫn chỉ tác động lên `plug-01` mô phỏng: kẻ thử nghiệm đăng nhập nhiều lần bằng danh tính MQTT của ổ cắm. Mosquitto chỉ cho một kết nối hoạt động trên Client ID `plug-01`, nên phiên mới buộc phiên simulator hiện tại ngắt. Simulator gửi LWT `OFFLINE`, sau đó tự kết nối lại.

Đây là mô phỏng tình huống thông tin xác thực `plug-01` bị lộ trong mạng lab. Không gửi lệnh bật/tắt, không thay ACL, không tác động ESP32 thật. Shuffle hiện chỉ ghi cooldown; nó chưa chặn phiên MQTT tại Mosquitto.

## 1. Trước khi chạy

- Collector, Mosquitto, Wazuh, Shuffle và simulator smart-plug đang chạy.
- Xác nhận `plug-01` đang ONLINE trên dashboard / có heartbeat mới.
- Kali có gói hiện tại `KALI_BUNDLE_SC01`, file `config.private.json` chứa thông tin đăng nhập lab `plug-01` và `ca.pem`.
- Chạy đúng một lượt; đừng bấm/chạy lặp liên tục.

## 2. Chạy từ Kali

```bash
cd ~/KALI_BUNDLE_SC01
source .venv/bin/activate
python attack.py netburst --execute | tee kali-netburst.jsonl
```

Script mở tối đa 24 phiên MQTT, mỗi phiên ngắn, rồi tự dừng. Kết quả cuối có `attempts: 24`, `mqtt_connected`, `rejected`, `target: plug-01`, `simulated: true` và thời gian thực hiện. Không lưu hay in mật khẩu.

## 3. Hậu quả nhìn thấy được

- Mosquitto log `Client plug-01 already connected, closing old connection`.
- Khi phiên của simulator bị đẩy ra, LWT gửi `status=OFFLINE`; dashboard/log có thể nháy OFFLINE trong chốc lát.
- Simulator tự nối lại và gửi ONLINE/heartbeat; thử nghiệm trước trên lab này cho thấy khoảng gián đoạn khoảng 1 giây.
- Ổ cắm là thiết bị ảo: dữ liệu trạng thái/cập nhật bị hụt ngắn hạn. Không có thiết bị điện thật nào bị ngắt.

## 4. Đối chiếu Wazuh và Shuffle

Trên Wazuh Threat Hunting, dùng khoảng thời gian hiện tại và kiểm tra:

```text
rule.id: 110172
```

Rule `110172` là đợt kết nối broker vượt ngưỡng. Tìm thêm:

```text
rule.id: 110108 AND data.device_id: plug-01
```

Rule `110108` là bằng chứng simulator đã báo OFFLINE. Sau đó tìm heartbeat/ONLINE mới để xác nhận phục hồi. Có thể `source_ip` ở broker là Docker NAT; không gán nó nhầm thành IP thật của Kali.

Trong Shuffle → workflow **IOT Shuffle - MQTT Connection Burst Cooldown** → **Executions**, kiểm tra execution mới nhất `FINISHED`, HTTP `200`, `action=mqtt_rate_limit`, `response=cooldown_recorded`, `verified=true`. Ý nghĩa `verified=true` ở đây chỉ là workflow ghi được marker cooldown. Nó **không** chứng minh broker đã chặn lượt đăng nhập hay Shuffle đã khôi phục thiết bị; simulator tự kết nối lại.

## 5. Hoàn tất / khôi phục

Không cần chạy lệnh khôi phục: simulator tự nối lại và tiếp tục heartbeat. Nếu sau 10 giây `plug-01` vẫn chưa ONLINE, kiểm tra `docker logs hybrid-iot-security-smart-plug-1 --since 2m` và trạng thái `hybrid-iot-security-smart-plug-1`; chỉ khởi động lại simulator ảo nếu nó thật sự đang dừng. Không restart Mosquitto/Wazuh/Shuffle để xử lý lỗi này.

## 6. Giới hạn kết luận

Kịch bản chứng minh việc dùng trùng Client ID có thể ngắt phiên MQTT đang hoạt động, tạo OFFLINE ngắn và làm hụt telemetry. Nó không chứng minh broker bị sập, mạng lab bị DoS, hay thiết bị vật lý bị ảnh hưởng. Phản ứng Shuffle đang là ghi nhận cooldown; chưa có limiter/containment tự động cho Mosquitto.

## 7. Lượt kiểm chứng gần nhất

Ngày 30/11/2026, một lượt chạy giới hạn tạo `attempts=24`, `mqtt_connected=24`, `rejected=0`, thời gian 2,67 giây. Collector ghi hai chu kỳ OFFLINE → ONLINE cho `plug-01`; Wazuh ghi cả `110172` và `110108`. Log Shuffle ghi webhook của workflow hoàn tất ở trạng thái `FINISHED`. Bài kiểm chứng chạy từ container trong cùng Docker network nên IP mà broker thấy là IP nội bộ Docker; IP trên Kali thật có thể khác tùy kiểu VMware/mạng.
