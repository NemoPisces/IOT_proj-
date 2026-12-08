# Kế hoạch kịch bản — chưa chạy

Các ngưỡng sau là đề xuất để triển khai/test, sẽ ghi lại chính xác theo code và Wazuh rule ở Phase 6.

| Scenario | Thao tác lab | Bằng chứng cần | Cleanup |
|---|---|---|---|
| SC01 | Gesture, Web, MQTT authorized set fan | Correlation ID, source, output state; xác nhận phần cứng bởi người dùng | Đưa quạt về trạng thái đã thống nhất |
| SC02 | Test identity publish 1 lệnh vào protected commands | Broker deny, device không thực thi, Wazuh alert | Đóng test client |
| SC03 | Actor lab gửi tối đa 3 requests/s trong 10s, tối đa 30 lệnh, target mô phỏng | Ngưỡng dự kiến >20/10s per actor; gateway event + Wazuh + SOAR proposal/approval/audit | Restore identity có approval, xác minh client khác |
| SC04 | Dừng smoke simulator hoặc mode offline | Heartbeat 10s, timeout dự kiến 35s hoặc LWT, availability alert | Restart, ONLINE, đóng incident |
| SC05 | Temperature ngoài -40..85 C, humidity ngoài 0..100%; plug OFF nhưng power >5 W trong 3 mẫu | Payload simulated, rule, recent history (tối đa 20 events), uncertainty | Mode normal, recovery |
| SC06 | Tái dùng detection SC03/SC05 đã xác minh | Wazuh alert → incident → explanation → eligibility → pending approval hoặc action → audit/rollback | Dry-run reset hoặc rollback có approval |

Smart door có unauthorized attempt/rapid state changes; motion có simulated nighttime/frequent mode; temperature có high/unrealistic/spoof demonstration; plug có overload/inconsistency; smoke có alarm/offline. Nighttime mô phỏng phải ghi rõ thời gian mô phỏng, không giả thời gian thu thập UTC. Spoof chỉ trong namespace tài khoản lab; phân biệt payload spoof với cross-device publish bị ACL cấm.

SC01 yêu cầu không có security false alert trong cửa sổ baseline đã định trước, không khẳng định toàn hệ thống không bao giờ có alert. SC02 cần kiểm tra MQTT protocol ACK/reason theo version và log broker; không dựa duy nhất vào exit code `mosquitto_pub`. SC03 không gây đóng/cắt relay vật lý liên tục; chọn simulator và policy an toàn. Khi Wazuh chưa chạy, fixture chỉ là fixture, không gọi là ingestion thành công.
