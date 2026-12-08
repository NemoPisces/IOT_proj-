# Phase 7 — SOAR có phê duyệt và rollback

## Phạm vi triển khai

SOAR là CLI Python chạy trên laptop, cùng môi trường `.venv` hiện hữu. Không thêm dịch vụ có Docker socket hoặc cổng quản trị mới. Ingest tự động theo phiên `watch` có giới hạn; hoặc chạy `sync` một lần. Mặc định chỉ tạo incident, đề xuất và dry-run. Không dùng AI để cấp phép hoặc chọn lệnh thực thi.

```mermaid
flowchart TD
  W[Wazuh Indexer: HTTPS và xác thực] --> V[Kiểm tra nguồn, rule, thời gian và bằng chứng]
  V --> I[Incident SQLite: dedup theo index và document ID]
  I --> E{Đủ actor đáng tin và thuộc allowlist?}
  E -->|Không| R[Analyst review: offline, integrity, rate chưa rõ actor]
  E -->|Có| D[Đề xuất và dry-run]
  D --> A[Người vận hành phê duyệt đúng incident/action/target]
  A --> X[Token một lần, có hạn, ràng buộc policy hash và broker ID]
  X --> C[CAS ACL runtime và reload Mosquitto]
  C --> P[Đối chiếu hash và probe MQTT]
  P --> B[Phê duyệt restore riêng]
  B --> Q[Khôi phục nếu policy không bị sửa ngoài luồng]
  Q --> F[Probe lại và analyst đóng incident]
  I --> L[Audit SQLite và NDJSON]
  C --> L
  Q --> L
  L --> S[Wazuh rule 110120/110121]
```

## Độ tin cậy đầu vào

`soar/source.py` chỉ truy vấn HTTPS Indexer nội bộ đã xác minh CA/hostname qua curl trong container Indexer. Credential được đọc từ file local đã ignore, đưa qua stdin dạng bytes/LF; không xuất lên terminal hoặc đưa vào argv. Mã chỉ tạo request tìm kiếm cố định, không nhận URL hay command từ alert.

Engine chấp nhận các rule 110101/110103/110104/110108 từ index `wazuh-alerts-*`, manager `wazuh.manager`, agent `000`, location `/iot/events.ndjson`; rule `110107` phải đến từ `/gateway/events.ndjson` với `source=command_gateway`, `identity_basis=mqtt_acl_request_topic` và `payload.reason=rate_limited`. Alert quá 24 giờ hoặc timestamp tương lai trên 5 giây bị từ chối. Fixture được đánh dấu bị từ chối. `_index + _id` làm khóa dedup, giữ Wazuh document ID và correlation ID làm bằng chứng.

Đây là xác minh kênh, cấu trúc và nguồn theo mô hình tin cậy của lab, không phải chữ ký độc lập cho mỗi event. Nếu Manager/Indexer hoặc tài khoản Windows của người vận hành bị chiếm quyền, cần xử lý bên ngoài mô hình này. Hiện reader dùng credential admin local với request cố định; nên tách tài khoản read-only khi mở rộng.

Mỗi truy vấn tối đa 1000 alert, có kiểm tra tổng hit. Vượt mức thì dừng và yêu cầu thu hẹp thời gian; không âm thầm bỏ dữ liệu. `watch` dùng cửa sổ cố định trong phiên 10–3600 giây, interval 2–60 giây. Không phải dịch vụ 24/7 tự khởi động; sau khi dừng lâu cần `sync --since` để nhập khoảng bị gián đoạn.

## Danh mục playbook

| Playbook | Điều kiện | Hành vi |
|---|---|---|
| PB01 Tạo incident và thông báo local | Rule được chấp nhận | Ghi SQLite, timeline, đề xuất/review vào audit; hiển thị CLI và Wazuh, không gửi email/Slack |
| PB02 Giới hạn tài khoản lab | Rule 110101, source Mosquitto; identity_basis local broker log và broker username-as-clientid; actor thuộc allowlist; alert dưới 10 phút | Đề xuất `restrict`, bắt buộc phê duyệt; chèn `topic deny #` vào đúng user block runtime |
| PB03 Điều tra availability/integrity/rate | 110103/110104/110107/110108, hoặc actor không đủ bằng chứng | Với 110107, Wazuh nhận audit Gateway `rate_limited` tại `/gateway/events.ndjson`; Gateway đã chặn yêu cầu vượt ngưỡng 20/10 giây; Shuffle ghi nhận cooldown. Vẫn không suy diễn device_id thành tài khoản tấn công nếu thiếu bằng chứng ACL |
| PB04 Khôi phục quyền | Incident đã có snapshot containment; người vận hành phê duyệt restore riêng | So broker ID và toàn bộ ACL hash; khôi phục snapshot nếu không xung đột, reload và chờ probe |
| PB05 Đối chiếu lỗi và đóng incident | Timeout/crash/restart/policy conflict | `reconcile` xác định policy hiện tại; không thực thi lại mù quáng. Analyst chỉ đóng sau xác minh |

Allowlist chính xác: `lab-denied-test`, `lab-rate-test`. Không có action thay firewall, tắt broker, đổi trạng thái quạt, chạy nội dung AI hoặc thay credential. SC03 dùng actor `lab-rate-test` và route đã được Gateway giới hạn; Wazuh/Shuffle không tự khóa tài khoản chỉ từ việc thấy `plug-01`.

`restrict` giới hạn quyền topic, **không xóa mật khẩu và không ngắt phiên MQTT**. Sandbox đã chứng minh quyền publish bị chặn trên phiên đang mở. Rule deny áp dụng cho toàn bộ topic của user lab đó. Không được gọi đây là thu hồi toàn bộ xác thực hoặc chặn mọi hình thức truy cập hệ thống.

## Phê duyệt và thực thi

Approval ràng buộc incident, action, target trong incident, broker ID và hash ACL tại thời điểm duyệt. TTL mặc định 300 giây, cho phép 30–600 giây, dùng một lần. `restore` cần token riêng. Token đã tiêu thụ vẫn không được dùng cho action/incident khác. Chạy lặp một action đã hoàn tất chỉ trả kết quả cũ sau khi đối chiếu policy còn đúng; không reload thêm.

CLI lấy tên người vận hành từ tài khoản OS và yêu cầu xác nhận đúng target. Approval là xác nhận của người có quyền local; các tiến trình cùng tài khoản Windows có cùng mức quyền, nên đây không phải ranh giới mật mã để phân biệt con người với AI chạy cùng user. Agent không tạo approval cho broker thật trong bài nghiệm thu này.

SQLite dùng transaction `BEGIN IMMEDIATE` để tuần tự hóa thao tác; action intent, snapshot và việc tiêu thụ token được commit trước mutation. Chỉ một action ở trạng thái executing được chấp nhận. Backend có timeout 10 giây mỗi thao tác và CAS hash ngay trong container trước khi thay file. Chỉ chương trình shell cố định được dùng; alert text không được ghép thành shell command.

Sau containment, trạng thái là `contained_pending_verification`: hash đã đúng nhưng cần probe MQTT. Sau restore là `restored_pending_verification`. Khi timeout hoặc lỗi có thể đã thay ACL, trạng thái `reconciliation_required`; không tự thử lại bằng token cũ. `reconcile` so snapshot để phân biệt policy đã contain, đã restore, broker recreate hoặc xung đột cần review.

## Lệnh xem và dry-run

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe -m soar sync
.\.venv\Scripts\python.exe -m soar list
.\.venv\Scripts\python.exe -m soar watch --seconds 300 --interval 10
```

Để tạo bằng chứng mới bằng đúng một publish bị ACL chặn, rồi tự kiểm chứng incident/dry-run/audit, không thay ACL:

```powershell
.\.venv\Scripts\python.exe scripts/verify_soar_live.py
$incident = (Get-Content evidence/local/phase7/live-results.json | ConvertFrom-Json).incident_id
.\.venv\Scripts\python.exe -m soar show $incident
.\.venv\Scripts\python.exe -m soar dry-run $incident
```

## Chỉ khi người vận hành quyết định phê duyệt broker thật

Các lệnh dưới có thay đổi quyền lab; chưa được chạy trên broker thật khi nghiệm thu. Chỉ dùng incident mới, còn thời hạn, target hiển thị là lab-denied-test và sau khi đọc evidence/timeline:

```powershell
$approval = (.\.venv\Scripts\python.exe -m soar approve $incident --confirm-target lab-denied-test --reason 'Analyst reviewed broker denial and approved lab-only containment' | ConvertFrom-Json).approval_file
.\.venv\Scripts\python.exe -m soar execute $incident --approval-file $approval
# Probe target: PUBACK 135 và CLI exit 1 là kết quả mong đợi khi bị giới hạn.
.\.venv\Scripts\python.exe scripts/mqtt_client.py pub --user lab-denied-test --topic lab/test/lab-denied-test/events --message SOAR_POLICY_CHECK
# Tài khoản lab khác vẫn được phép, request này không điều khiển phần cứng.
.\.venv\Scripts\python.exe scripts/mqtt_client.py pub --user lab-rate-test --topic lab/requests/lab-rate-test/plug-01 --message SOAR_CONTROL_PROBE
```

Giữ sự kiện và correlation ID của các probe. Không đánh giá thành công chỉ từ exit code của lệnh reload. Token file là bí mật local, không đưa vào chat/Git.

## Khôi phục có phê duyệt riêng

```powershell
.\.venv\Scripts\python.exe -m soar dry-run $incident --action restore
$restore = (.\.venv\Scripts\python.exe -m soar approve $incident --action restore --confirm-target lab-denied-test --reason 'Analyst approved access restoration after investigation' | ConvertFrom-Json).approval_file
.\.venv\Scripts\python.exe -m soar execute $incident --action restore --approval-file $restore
# Phải publish được trở lại, đồng thời client đối chứng vẫn hoạt động.
.\.venv\Scripts\python.exe scripts/mqtt_client.py pub --user lab-denied-test --topic lab/test/lab-denied-test/events --message SOAR_RECOVERY_CHECK
.\.venv\Scripts\python.exe -m soar close $incident --verification-note 'Target publish recovered and independent control client remains operational'
```

Chỉ nhập verification-note sau khi thật sự kiểm tra probe. Engine kiểm tra policy hash khi đóng incident đã restore; ghi rõ phần xác nhận MQTT là bằng chứng analyst cung cấp, không giả là feedback tự động.

Khi có lỗi:

```powershell
.\.venv\Scripts\python.exe -m soar reconcile $incident
.\.venv\Scripts\python.exe -m soar show $incident
```

Nếu policy bị chỉnh ngoài luồng, không overwrite snapshot cũ. Broker recreate hoặc restart có thể làm ACL runtime trở về file gốc: containment không bền qua broker lifecycle. Reconcile và review trước khi cấp token mới. Không có timer tự mở lại quyền; TTL của token không phải thời hạn containment. Runtime ACL không sửa file ACL committed hoặc password file.

## Audit và giới hạn vận hành

`evidence/local/soar/incidents.sqlite3` là journal gốc, chứa snapshot ACL nhưng không lưu mật khẩu broker. `audit.ndjson` là projection để Wazuh ingest; outbox có fsync. Crash sau fsync trước đánh dấu exported có thể tạo event_id lặp; không được diễn giải là action chạy lại. Đồng hồ UTC của laptop là nền cho freshness và approval TTL.

Rule Wazuh 110120 ghi audit bình thường; 110121 nâng lỗi action lên level 9. SOAR không ingest lại các rule audit, tránh vòng lặp. Xem Dashboard bằng bộ lọc `rule.groups: soar_audit` hoặc `rule.id: 110120`.

Thư mục state đã giới hạn NTFS cho user hiện tại và SYSTEM. Chưa có phân vai hai người phê duyệt, scheduler 24/7, rotation/archival tự động cho journal, hoặc HA. Sao lưu DB bằng SQLite backup khi mở rộng; không xóa DB/snapshot trong lúc còn incident chưa khôi phục.

Nguồn chính thức: https://mosquitto.org/man/mosquitto-conf-5.html và https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html. Đây là executor local của dự án, không bật Wazuh Active Response để chạy lệnh từ alert.
