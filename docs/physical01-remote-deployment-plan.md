# SC-PHYSICAL-01 — Kế hoạch đường Kali → mapping, CHƯA TRIỂN KHAI LIVE

> Cập nhật sau phê duyệt bước5: hai account/ACL đã triển khai và ba module đã
> được chép/compile/import trên board. Chưa arm hoặc gửi request. Phần kế hoạch
> dưới đây là snapshot trước triển khai; kết quả thực ở physical01-step5-report.md.

## Kết quả người dùng đã cung cấp

- Kali NAT192.168.42.160 qua gateway192.168.42.2 tới10.33.162.2:8883: TCP open.
- OpenSSL: TLS1.3, verify return code0, CA Hybrid IoT Lab CA và SAN IP hợp lệ.
- Mosquitto client2.1.2, có explicit client ID, account lab-denied-test:
  CONNACK0; publish lab/test/lab-denied-test/events được PUBACK16.
- Đây là đường baseline được phép, không phải yêu cầu đảo mapping hay bằng chứng quạt đổi.

## Phần mềm đã chuẩn bị, chưa upload

| File | Vai trò |
|---|---|
| esp32/lab_physical01.py | Entry lab, mapping RAM, local arm, timeout/action budget, recovery |
| esp32/physical01_policy.py | Kiểm tra role/topic, local session, boot, TTL và request replay |
| esp32/physical01_bridge.py | Subclass Bridge chỉ trong entry lab; giữ validation lệnh production |
| scripts/physical01_request.py | Tạo đúng một JSON request; không kết nối hoặc publish MQTT |
| scripts/prepare_physical01_acl.py | Chỉ sinh ACL candidate để review |
| infrastructure/mosquitto/physical01-acl.plan.txt | Fragment giải thích quyền lab; không phải ACL đang chạy |
| tests/test_physical01_remote.py | Unit và integration offline bằng fake Bridge/GPIO |

Mapping chuẩn ở main.py không thay đổi. Web token đã bỏ theo yêu cầu riêng trước đó;
test hook không dùng Web endpoint không xác thực.

## Thay đổi shared infrastructure cần phê duyệt riêng

1. Thêm account physical01-tester với mật khẩu mới, chỉ write request và read state ESP32.
2. Thêm account physical01-responder riêng, chỉ write restore và read state ESP32.
3. Thêm hai quyền read topic lab vào block ESP32 hiện hữu, không tạo user block trùng.
4. Không đổi password/quyền topic hiện hữu; không cấp wildcard hoặc quyền commands cho tester.
5. Backup và kiểm tra hash auth/ACL trước cập nhật; reload tiến trình Mosquitto bằng HUP,
   không restart Broker, không xóa volumes, không đổi TLS/firewall.
6. Chép ba file lab mới lên board sau backup, không thay main.py/config.py/boot.py.
   Có thể cần dừng/khởi động lại ứng dụng ESP32; thao tác này đưa outputs về OFF.
7. Không tự arm hoặc gửi yêu cầu can thiệp; người quản trị và người dùng Kali làm riêng.

ACL candidate: evidence/local/physical01/deployment-plan/acl.candidate.
Baseline source SHA256:59d1d3aa5649402529a38a6f1b551eca6f4c59ce6e9bbfe9bf68c9914d2161ca.
Candidate hiện chỉ được tạo trong evidence, chưa đụng ACL/password_file đang dùng.

## Giao thức bài thử sau khi triển khai được chấp thuận

1. Quản trị viên bật entry run_remote tại USB. Mapping vẫn chuẩn; local arm tối đa180s.
2. Lab state chứa boot_id, session_id, lab_armed và mapping state; không chứa mật khẩu.
3. Tester trên Kali đọc một state mới rồi thoát subscriber trước khi mở publisher.
   Broker dùng username làm client ID, nên không mở hai phiên cùng account cùng lúc.
4. Người dùng tạo một request JSON từ state và publish bằng mosquitto_pub.
5. Board chỉ nhận invert_near_far trên topic request do ACL bảo vệ, một lần/session,
   request TTL tối đa30s, lease10–60s và không vượt local-arm window.
6. Request không gọi GPIO. Sau đó người dùng quẹt FAR thật: ALL_ON; NEAR thật: ALL_OFF.
7. Responder chỉ được restore_baseline trên topic restore riêng. Không đưa mật khẩu
   responder cho Kali attacker. SOAR action sau approval chưa tích hợp ở giai đoạn này.
8. Expiry/mất MQTT/dừng local lab: baseline, OFF hai quạt, yêu cầu neutral rearm.
9. Recovery lỗi: emit gesture_mapping_recovery_failed, thử OFF từng quạt và khóa gesture
   trong lab; không phát sự kiện restored thành công. Không gán GPIO=OFF thành quạt đã dừng.

Topic request: lab/physical01/esp32-s3-01/request.
Topic restore: lab/physical01/esp32-s3-01/restore.
Quyền được xác định từ topic ACL, không tin trường actor_id do attacker tự khai.

## Trạng thái nghiệm thu

Phần offline đã có test cho local-arm, baseline/inverted mapping, stale/wrong-session,
wrong-boot, retained, wrong-role, replay, one-shot inversion, TTL, disconnect và recovery lỗi.
Không dùng fixture làm alert hoặc evidence phần cứng thật.

Chưa có: deployment live của ba file, account/ACL mới, thử request từ Kali, quan sát
quạt sau inversion, Wazuh rule mapping live, worker AI mapping hoặc SOAR restore playbook.
Các mục này NOT_RUN/NOT_READY, không được suy ra từ bài SC01 cũ đã CLOSED.

## Rollback triển khai

So sánh current hash với candidate trước khi restore, tránh ghi đè thay đổi của analyst
khác. Trả ACL/password_file về snapshot, HUP Broker; chỉ thu hồi hai account lab mới.
Dừng entry lab, khởi động lại main.py chuẩn. Không cần flash hay ghi đè main.py.
Nếu candidate/current không khớp, dừng tự động và reconcile thủ công.
