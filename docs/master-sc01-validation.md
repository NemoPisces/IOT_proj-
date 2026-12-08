# Nghiệm thu SC01 — Ghost in the Wire

Ngày: 01/11/2026. Suite: master-5-local-v1.

## Bằng chứng live

Run `f0b4b43115ba48b5ab823b1ce309356f`, bắt đầu 03:05:03 UTC (10:05:03 UTC+7).
Cửa sổ simulation 03:05:11.631632 đến 03:05:12.725431 UTC.
Incident chung `186f53cc436a491c82e4133d3a47cb1e`; trạng thái cuối CLOSED.
Thư mục evidence: `evidence/local/scenarios/SC01/f0b4b43115ba48b5ab823b1ce309356f/`.

| Checkpoint | Thực tế | Kết quả |
|---|---|---|
| Baseline | Plug mô phỏng có event mới; hai account lab publish được topic cho phép | PASS |
| Auth attempts | Đúng hai CONNECT bằng identity giả cố định; Broker từ chối | PASS |
| Unauthorized publish | Một set_state OFF tới plug-01/commands; MQTT5 PUBACK135 | PASS |
| Collector | Hai auth rejected và một publish denied từ log Broker | PASS |
| Wazuh | Hai alert110102 và một alert110101; join bằng source event_id | PASS |
| Nonexecution | Không có command_executed khớp command_id trong cửa sổ quan sát; telemetry còn mới | PASS |
| Incident | Ingest alert110101 thật vào shared SOAR; audit liên kết hai auth alerts | PASS |
| AI | Backend ollama_agent; get_incident, get_rule, get_recent_activity | PASS |
| Proposal | Dry-run restrict duy nhất lab-denied-test; chưa thay policy ở bước đề xuất | PASS |
| Legitimate client | Publish hợp lệ và telemetry tiếp tục; baseline ACL/container giữ nguyên | PASS |
| Containment | Sau phê duyệt, own-topic của lab-denied-test bị từ chối; client hợp lệ vẫn publish | PASS |
| Recovery | Own-topic hoạt động trở lại; ACL hash đúng gốc và plug còn telemetry mới | PASS |
| Closure | Shared incident CLOSED sau kiểm chứng MQTT và policy | PASS |

SOAR đã thực hiện chặn/khôi phục sau câu trả lời rõ ràng của chủ lab:
“Phê duyệt chặn tạm và khôi phục ngay”. Không lấy kết quả AI làm authorization.

Broker container không bị thay/restart; ACL trước và sau đều SHA256
`59d1d3aa5649402529a38a6f1b551eca6f4c59ce6e9bbfe9bf68c9914d2161ca`.
Ba dòng Broker gốc tìm thấy trong tail khớp toàn bộ raw_sha256 của Collector.
SQLite có 12 audit events của incident và đã đối chiếu 12 alert SOAR indexed trong Wazuh.

## Lệnh thực sự đã chạy

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe scripts/run_scenario.py status SC01
.\.venv\Scripts\python.exe scripts/run_scenario.py start SC01 --ai auto
.\.venv\Scripts\python.exe scripts/run_scenario.py respond SC01 --run f0b4b43115ba48b5ab823b1ce309356f --operator local-lab-owner --approve-temporary-containment-and-restore
.\.venv\Scripts\python.exe scripts/snapshot_scenario_evidence.py --run f0b4b43115ba48b5ab823b1ce309356f
.\.venv\Scripts\python.exe -m pytest tests/test_master_scenarios.py tests/test_soar.py -q
```

Lần unit test cuối: 45 PASS. Có integration bằng fixtures kiểm tra pipeline
và rollback khi probe lỗi; fixtures không được dùng làm bằng chứng SIEM live.
Không chạy toàn bộ suite cũ vì một số fixtures dừng Collector/chiếm MQTT identity.

## Giới hạn kết luận

- Chứng minh nỗ lực bị ngăn chặn, không chứng minh chiếm quyền Broker hoặc thiết bị.
- MQTT probe dùng authenticated TCP trên loopback127.0.0.1:1884. Không tuyên bố
  run này đã kiểm thử TLS LAN. Listener TLS hiện có không bị hạ bảo mật.
- Auth failure không có danh tính đáng tin. Chỉ tương quan cửa sổ thời gian;
  không tự gán cho lab-denied-test. ACL denial có danh tính từ Broker.
- Broker không lưu command_id trong payload bị chặn. Liên kết denial qua actor,
  topic, thời gian, PUBACK và hash/offset log, không giả correlation ID ở nguồn.
- Quan sát không thực thi chỉ có giá trị trong cửa sổ ghi nhận.
- Probe client hợp lệ chứng minh publish vào route được phép; không chứng minh
  hành động actuator hợp lệ của ESP32. Không gửi lệnh điều khiển quạt trong run.
- AI đọc incident ACL chính; related auth alerts được liên kết riêng trong evidence.
- Suricata đang dừng, không có alert IDS/PCAP mới cho run này. Dashboard chung chưa có.
- Engine cũ giữ native states lowercase. Run manifest thể hiện lifecycle phản ứng;
  chưa thay toàn bộ Engine bằng state machine mới. Phần tích hợp chung ở Phase6.
- Bằng chứng local và checksum giúp đối chiếu thay đổi; không phải kho bằng chứng
  chống sửa đổi hay chữ ký số độc lập.

## Lỗi và rủi ro

Lệnh python mặc định trên host không khả dụng; dùng `.venv/Scripts/python.exe`.
TLS LAN vẫn bind10.33.162.2, laptop hiện192.168.1.17; cần xử lý riêng theo phê duyệt.
Không đổi auth/ACL/TLS vĩnh viễn. Runtime ACL chỉ thay tạm trong phản ứng đã duyệt.
Nếu tiến trình phản ứng bị kill/mất điện, finally không được bảo đảm; journal và
CAS/reconcile của Engine phải được analyst kiểm tra trước khi thử lại.

Bước kế tiếp là Phase2 SC03, không tự triển khai trong lượt SC01.

## File tạo hoặc chỉnh sửa trong lượt này

Các đường dẫn dưới đây tương đối với `F:\iot\hybrid-iot-security`:

- `DEMO_GUIDE.md`
- `docs/master-scenarios-audit.md`
- `docs/master-scenarios-progress.md`
- `docs/master-sc01-validation.md`
- `scenario-runner/scenarios/__init__.py`
- `scenario-runner/scenarios/core.py`
- `scenario-runner/scenarios/services.py`
- `scenario-runner/scenarios/sc01.py`
- `scenario-runner/scenarios/response.py`
- `scripts/run_scenario.py`
- `scripts/snapshot_scenario_evidence.py`
- `scripts/verify_wazuh_live.py` — thêm lựa chọn rule IDs cho truy vấn chỉ đọc,
  giữ danh sách mặc định cũ; không chạy hàm main kiểm thử phases cũ.
- `tests/test_master_scenarios.py`

Runtime đã ghi thêm incident/audit trong shared SOAR hiện có và AI context/report
cục bộ. Không tạo SIEM/SOAR riêng. Toàn bộ evidence mới nằm trong run folder nêu trên;
`evidence.zip` gồm 16 file evidence có SHA256 trong checksums.json, đã kiểm tra khớp.
Không có credentials hoặc approval token trong ZIP.
