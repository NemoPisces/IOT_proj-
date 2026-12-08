# Phase 6 — Wazuh SIEM

## Thiết kế và trạng thái

Ngày 31/10/2026: đã được phép triển khai. Host khoảng 32 GB RAM, Docker gần 16 GB/16 CPU; ổ F còn khoảng 319 GB. Chọn bản chính thức 4.14.9 theo tài liệu tại thời điểm khảo sát. Template lấy từ tag v4.14.9, commit `56ece955b1107b7b62823afae5b7057e1dab9d98`.

Manager, Indexer và Dashboard nằm trong project riêng `hybrid-iot-siem`, network `siem_net`. Dashboard chỉ bind `127.0.0.1:8443`. Không publish API, enrollment, syslog hay Indexer ra host. Các volume trạng thái theo template upstream được giữ bền. Giới hạn RAM lần lượt 2 GB/3 GB/1,5 GB; Indexer heap 1 GB. Kernel `vm.max_map_count` thực tế 262144.

Cấu hình, CA, khóa và mật khẩu được tạo tại `infrastructure/wazuh/local/` đã ignore và hạn chế NTFS cho user hiện tại/SYSTEM. `prepare_wazuh.py` từ chối ghi đè một deployment đã chuẩn bị. Ba mật khẩu riêng ngẫu nhiên thay defaults; giữ TLS nội bộ. Không in Compose đã render vì environment chứa secrets.

**Đã nghiệm thu luồng SIEM ngày 31/10/2026.** Tám logtest đạt; cảnh báo thật SC02–SC05 và Suricata đã vào Indexer; Dashboard API có xác thực trả HTTP 200 với TLS verification bật. Xem [báo cáo kiểm chứng](phase-6-verification.md). Đăng nhập giao diện bằng trình duyệt chưa được thao tác trong bài thử. SOAR chưa có producer, mới chuẩn bị input path.

## Nguồn ingest

| Nguồn | Đường trong manager | Cách nhận |
|---|---|---|
| Collector | `/iot/events.ndjson` | Volume Collector có sẵn, read-only, JSON |
| Broker chuẩn hóa | Cùng file Collector | `mqtt_publish_denied`, `mqtt_authentication_rejected` |
| Broker thô | `/broker/broker.log` | Volume broker read-only, syslog; chưa có decoder riêng cho mọi dòng |
| Suricata | `/sensor/eve.json` | Bind read-only EVE live Phase 5; cần sensor chạy để có sự kiện mới |
| SOAR tương lai | `/soar/audit.ndjson` | Đường input chuẩn bị, file rỗng; chưa có SOAR thực thi |

Không giả định log cũ được ingest khi khởi động: cần phát sinh sự kiện mới sau khi logcollector đã theo dõi file. Rotation Collector cần kiểm chứng đổi inode trong runtime; không dùng file fixture để tuyên bố nguồn thật đã hoạt động.

## Rule và ngưỡng

| Rule | Nguồn/logic | Ngưỡng | Level | Lưu ý và kiểm thử |
|---|---|---|---|---|
| 110101 SC02 | Collector chuẩn hóa từ broker, source Mosquitto, publish denied | Mỗi event | 7 | Có thể lỗi cấu hình; gửi một publish bị ACL chặn bằng account lab, xác nhận thiết bị không thực thi |
| 110102 | Authentication rejected chuẩn hóa | Mỗi event | 6 | Actor có thể rỗng; mật khẩu cũ không chứng minh brute force |
| 110106 SC03 | `command_executed` từ simulator | Mỗi event | 3 | Bằng chứng thiết bị ảo đã thực thi; không tự nó kết luận flood |
| 110191 → 110107 SC03 | Gateway audit `gateway_request_rejected`, `payload.reason=rate_limited`, đúng `plug-01` | Mỗi lần vượt ngưỡng; lặp cảnh báo 60 giây bị bỏ qua | 5 → 8 | Gateway đã áp dụng 20 request/10 giây và từ chối yêu cầu vượt ngưỡng. Wazuh cảnh báo dựa trên quyết định rate-limit có audit; actor intent chưa được quy kết |
| 110103 SC04 | device_timeout do Collector phát | Không có live message quá 35 giây trong lúc Collector connected | 5 | Mạng/bảo trì cũng gây timeout; thử dừng duy nhất simulator rồi bật lại |
| 110108 SC04 | payload.status=OFFLINE | Mỗi event | 3 | LWT hoặc graceful offline; không gọi là tấn công |
| 110104 SC05 | telemetry_integrity_anomaly từ Collector | Nhiệt ngoài [-40,85], humidity ngoài [0,100]; hoặc OFF nhưng >5W trong 3 mẫu | 6 | Bất thường chưa rõ nguyên nhân; có recent_event_ids để điều tra |
| 110105 | device_recovered | Mỗi event | 3 | Chỉ chứng minh có báo lại, cần kiểm tra telemetry ổn định |
| 110110 | EVE SID 1000001 | Mỗi marker | 3 | Chỉ kiểm tra pipeline, không phát hiện tấn công |

SC03 hiện có route `lab-rate-test` → Command Gateway → `plug-01` ảo. Gateway áp dụng giới hạn 20 request/10 giây cho route này. Wazuh dùng `command_executed` (`110106`) làm bằng chứng thực thi và `gateway_request_rejected` (`110191`) làm bằng chứng từ chối. Rule `110107` phát khi Gateway ghi `reason=rate_limited`; không dùng alert để suy đoán actor nếu thiếu bằng chứng ACL.

Ví dụ input cho SC02: `{ "schema_version":1, "source":"mosquitto", "event_type":"mqtt_publish_denied", "payload":{"actor_id":"lab-denied-test"} }`. Fixture trong `test_wazuh_rules.py` được đánh dấu `test_fixture=true`, chỉ đi qua logtest, không được ghi vào nguồn production.

## Các lệnh vận hành

```powershell
Set-Location F:\iot\hybrid-iot-security
# Chỉ cần khi image chưa tải xong; không chạy nhiều pull đồng thời.
docker compose --progress plain -f infrastructure/wazuh/local/compose.yml pull --quiet
docker compose -f infrastructure/wazuh/local/compose.yml up -d
.\.venv\Scripts\python.exe scripts/test_wazuh_rules.py
Get-Content evidence/local/phase6/deployment-state.json
docker compose -f infrastructure/wazuh/local/compose.yml ps
```

Dashboard dự kiến `https://localhost:8443`, tài khoản `admin`. Mật khẩu ở `infrastructure/wazuh/local/credentials.json`; xem local, không dán vào chat. CA lab tự ký tạo cảnh báo trình duyệt cho tới khi được tin cậy; chỉ đối chiếu/import CA public của SIEM, không chia sẻ khóa CA. Dashboard chỉ được coi là đạt sau khi đăng nhập được và tìm thấy alert đã index.

## Nghiệm thu còn phải thực hiện

Danh sách dưới là quy trình chạy lại. Kết quả đã đạt và giới hạn cụ thể được ghi trong `phase-6-verification.md`; chưa có SOAR execution và chưa chạy timeout vật lý.

1. Ba image tải đủ, stack không crash, Manager analysisd/logcollector chạy, Filebeat kết nối Indexer bằng TLS.
2. `test_wazuh_rules.py`: logtest ra rule đúng; hiệu chuẩn ngưỡng SC03 và kiểm tra negative/multiple-device để tránh cộng nhầm.
3. SC02 một publish trái phép thật; đối chiếu broker → Collector → Wazuh alerts.json → Indexer/Dashboard.
4. SC04 dừng một simulator có giới hạn, quan sát offline/timeout, restart và recovery; các thiết bị khác vẫn hoạt động.
5. SC05 chế độ unrealistic/inconsistent ở simulator, trả normal sau thử. Không dùng số đo giả để gọi phần cứng có lỗi.
6. Suricata một marker mới trong khi sensor và Wazuh đang theo dõi, sau đó dừng sensor vì EVE chưa có rotation 24/7.
7. Lưu rule ID, event/correlation ID, thời gian, nguồn log và query Indexer. Tách fixture/offline/realtime; không bật phản ứng tự động trong Phase 6.

Rollback: `docker compose -f infrastructure/wazuh/local/compose.yml stop`. Không dùng `down -v`, không xóa volume ứng dụng. Script chờ tải chỉ khởi động stack và chạy logtest, không tự chạy attack hoặc chuyển Phase 7.

## Nguồn chính thức

- Deployment: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html
- Template tag: https://github.com/wazuh/wazuh-docker/tree/v4.14.9/single-node
- Rule syntax: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
