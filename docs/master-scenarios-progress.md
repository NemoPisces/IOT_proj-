# Tiến độ bộ master 5 kịch bản

Ngày cập nhật: 01/11/2026. Không dùng checklist SC01–SC06 lịch sử để nghiệm thu bộ này.

- [x] Phase0: audit repository, Docker topology, ACL, Collector, Wazuh, SOAR, AI.
- [x] Phase1: runner SC01 có readiness, giới hạn cứng, stop, khóa chạy đồng thời.
- [x] Phase1: auth giả cố định và publish bị ACL từ chối; bằng chứng live.
- [x] Phase1: Collector → Wazuh → shared incident → Ollama thực tế.
- [x] Phase1: người dùng phê duyệt chặn tạm và khôi phục ngay lab identity.
- [x] Phase1: containment và recovery đã kiểm chứng bằng MQTT probe và ACL hash.
- [x] Phase1: incident CLOSED, báo cáo/checksum/export và hướng dẫn demo.
- [x] Unit và integration bằng fixtures: 45 PASS; live SC01: 13 checkpoint PASS.
- [ ] Phase2: SC03 Lazy Botnet; chưa bắt đầu.
- [ ] Phase3: SC04 Gateway Pivot; chưa bắt đầu.
- [ ] Phase4: SC05 Covert Communication; chưa bắt đầu.
- [ ] Phase5: SC02 Network Redirection / Connectivity Simulation; chưa bắt đầu.
- [ ] Phase6: dashboard chung, migration state machine đầy đủ và tích hợp cả năm.

### Bổ sung theo yêu cầu trình diễn trực quan

- [x] Giao diện localhost riêng SC01, dùng lại runner và incident store.
- [x] Chế độ bấm từng chặng trước auth, publish và AI; stop có kiểm soát.
- [x] Tab dữ liệu MQTT/thiết bị, Wazuh, AI, phản ứng và export evidence.
- [x] Dialog phê duyệt rõ phạm vi, kiểm tra same-origin/token cho API thay đổi.
- [x] 55 test offline/HTTP PASS; đọc bằng chứng SC01 đã lưu qua server thật PASS.
- [ ] Chưa chạy lại SC01 bằng giao diện mới để nghiệm thu thao tác live đầu cuối.
- [ ] Chưa kiểm tra layout trên trình duyệt: browser host không khả dụng và native
  capture không quan sát được Chrome khi ứng dụng toàn màn hình đang hoạt động.

Không tạo mô phỏng hoặc thay ACL mới trong lượt bổ sung giao diện.

### Kịch bản vật lý được yêu cầu riêng: SC-PHYSICAL-01

- [x] Audit PAJ/gesture/source thật qua COM3, xác định NEAR/FAR điều khiển cả hai quạt.
- [x] Bản lab RAM-only và remote request policy, 92 test offline/regression đạt.
- [x] Bước5 đã được phê duyệt: hai identity riêng, ACL tối thiểu, Broker HUP không restart.
- [x] Ba module đã chép/compile/import trên MicroPython1.29; file production không đổi.
- [x] Đã chạy lại main.py chuẩn, Web và Collector hoạt động; lab chưa arm.
- [ ] Người dùng tự arm local và publish request từ Kali.
- [ ] Quan sát ảnh hưởng quạt thật và kiểm chứng recovery vật lý.
- [ ] Tích hợp/nghiệm thu Wazuh, AI và SOAR chuyên mapping.

Đây là yêu cầu mới riêng của người dùng, không tự mở rộng bốn kịch bản master còn lại.

Suricata đang dừng; TLS LAN bind IP cũ chưa được kiểm chứng theo mạng mới.
Không thay firmware, credentials hoặc listener trong Phase1 này.
