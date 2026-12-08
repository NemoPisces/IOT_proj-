# Demo Hybrid IoT Security — bộ 5 kịch bản LOCAL

**Bộ mã này thay bộ demo SC01–SC06 trước đây.** Dùng suite `master-5-local-v1`:

| ID | Kịch bản | Trạng thái triển khai |
|---|---|---|
| SC01 | Ghost in the Wire: Unauthorized MQTT Access | Live PASS ngày 01/11/2026; containment/recovery đã được phê duyệt |
| SC02 | Evil Twin: Network Redirection / Connectivity Simulation | NOT_READY, Phase5 |
| SC03 | Lazy Botnet / Low-and-Slow Resource Abuse | NOT_READY, Phase2 |
| SC04 | Gateway Pivot | NOT_READY, Phase3 |
| SC05 | Covert Communication nội bộ | NOT_READY, Phase4 |

```mermaid
flowchart LR
  T[Bounded lab simulation] --> E[MQTT / network / gateway evidence]
  E --> C[Collector / validated Suricata visibility]
  C --> W[Wazuh detection]
  W --> I[One shared SOAR incident store]
  I --> A[Advisory local AI or labeled fallback]
  A --> P[Operator approval]
  P --> R[Allowlisted response]
  R --> V[Recovery verification]
  V --> X[Evidence report: PASS / FAIL / NOT_RUN]
```

Audit hiện trạng ở [docs/master-scenarios-audit.md](docs/master-scenarios-audit.md).
Không tự tạo thêm SIEM/SOAR cho từng kịch bản. Đã bổ sung giao diện trình diễn
riêng SC01; dashboard tích hợp đủ 5 kịch bản vẫn chưa hoàn thành. Wazuh Dashboard
hiện hữu vẫn dùng được để đối chiếu alert. Không dùng web app của project khác làm bằng chứng.

## Trình diễn trực quan trước giảng viên

Mở **http://127.0.0.1:8765**. Máy chủ hiện có thể đã chạy; nếu chưa, mở PowerShell:

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe scripts/demo_dashboard.py
```

Giữ cửa sổ máy chủ mở. Không cần gõ các lệnh simulation ở dưới trong lúc thuyết trình.
Chỉ dùng địa chỉ 127.0.0.1; server không mở ra LAN/Internet.

| Thao tác trên giao diện | Giáo viên thấy gì? |
|---|---|
| Kiểm tra hệ thống | Readiness thực tế của Broker, identity lab, Collector/plug, Wazuh và Ollama; IDS/TLS chưa kiểm chứng vẫn NOT_READY |
| Bắt đầu lần chạy mới | Baseline được ghi nhận; telemetry đã thu và kết quả publish hợp lệ |
| Thử đăng nhập trái phép | Hai kết quả CONNACK thật xuất hiện trên timeline; tab Thiết bị & MQTT có ACK/timestamp |
| Thử gửi lệnh ngoài quyền | Topic và lệnh OFF, PUBACK từ Broker, event Collector, alert Wazuh và incident |
| Tạm dừng để giải thích | Runner chờ trước chặng kế tiếp; chọn tab Wazuh để đối chiếu IDs hoặc mở Wazuh gốc |
| Cho AI phân tích | Hiển thị trạng thái đang chờ; chỉ hiện kết luận khi báo cáo AI thật đã lưu, có backend và evidence |
| Phê duyệt chặn tạm & khôi phục | Dialog mô tả phạm vi; người vận hành nhập tên, đánh dấu đồng ý rồi xác nhận |
| Xem tab Chặn & phục hồi | Probe bị từ chối khi chặn, probe hợp lệ vẫn thành công, ACL và quyền publish được khôi phục |
| Xuất bằng chứng ZIP | Tải các nguồn bằng chứng thật và checksum của đúng run đang chọn |

Giao diện dừng ở ba điểm: trước auth test, trước publish test và trước AI analysis.
Các bước ghi log/phát hiện tự động vẫn chạy theo dịch vụ thực tế, không bị dựng
thành alert giả để trình chiếu. Mỗi điểm chờ tối đa 10 phút rồi dừng; với demo
nên chuyển chặng trong 1–2 phút. Phản ứng chỉ được phép trong 10 phút sau alert.

Chặn và khôi phục diễn ra ngay trong một lượt có phê duyệt. Timeline lưu thời gian
và kết quả thực, không cố tình giữ Broker ở trạng thái chặn chỉ để animation.
Lịch sử có nhãn LẦN CHẠY ĐÃ LƯU; xem lại lịch sử không phải đang tấn công lại.
Mẫu telemetry trong tab là dữ liệu thu tại baseline/cửa sổ run, không phải màn
hình live sensor liên tục. Start/Stop/approval chỉ áp dụng SC01; các kịch bản còn
lại chưa triển khai không có nút chạy.

Nút Dừng mô phỏng không cắt ngang phản ứng đang phục hồi. Không tắt tiến trình
máy chủ hoặc kill tiến trình response trong lúc xử lý. Đóng tab trình duyệt
không dừng worker; mở lại địa chỉ trên để tiếp tục khi server còn chạy.
Nếu tắt server ở điểm chờ, runner còn lại sẽ timeout điểm chờ sau tối đa 10 phút.

Kiểm tra UI/API: [docs/sc01-dashboard-validation.md](docs/sc01-dashboard-validation.md).

## Câu chuyện SC01

Client hợp lệ được kiểm tra trước. Hai lần login bằng account giả, mật khẩu giả
cố định phải bị broker từ chối. Account lab-denied-test có thật nhưng quyền hạn
hẹp thử OFF plug mô phỏng: broker phải trả Not authorized. Collector chuẩn hóa
log, Wazuh tạo cảnh báo. SOAR tạo incident chung và AI phân tích, không gọi đây
là chiếm quyền thành công. Analyst xem proposal trước khi phê duyệt thay policy.
Client hợp lệ và telemetry phải tiếp tục hoạt động sau bài thử.

MQTT loopback1884 chỉ dùng trong lab trên cùng laptop; TLS LAN đang NOT_READY vì
IP đã thay đổi. Không hạ TLS verification hoặc đổi listener để chạy demo. Chưa
có bằng chứng Suricata live cho run mới thì hiển thị NOT_READY, không tạo alert IDS giả.

## Chuẩn bị demo trên PowerShell

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe scripts/run_scenario.py status SC01
.\.venv\Scripts\python.exe -m pytest tests/test_master_scenarios.py tests/test_soar.py -q
```

Phải thấy SC01 READY trước khi bắt đầu. READY ở đây chỉ áp dụng các phụ thuộc
Broker/identity/plug/Collector/Indexer; không có nghĩa mọi thành phần của đồ án
đều đã sẵn sàng. Ollama không có thì dùng fallback có nhãn. Lệnh `python` hệ thống
hiện trỏ Microsoft Store; dùng đúng Python trong `.venv` như trên.

## Trình diễn SC01 từng bước

1. Mở Wazuh tại `https://localhost:8443`, chọn thời gian gần nhất. Dùng thông tin
   đăng nhập local đã provision; không đưa credentials vào slide hoặc video.
2. Chạy simulation. Chỉ có hai lần auth giả, một OFF bị từ chối vào plug mô phỏng.

```powershell
.\.venv\Scripts\python.exe scripts/run_scenario.py start SC01 --ai auto
```

Muốn cố ý kiểm tra đường không có mô hình, thay `--ai auto` bằng `--ai fallback`.
Ghi run_id mới được in ở đầu. Start không tự thay ACL và không tự phê duyệt.
Nếu detection đạt, kết quả tổng vẫn NOT_RUN / AWAITING_APPROVAL cho đến khi
containment và recovery được cho phép, thực hiện và kiểm chứng.

3. Trong Wazuh lọc `rule.id:110102` để xem auth rejected và `rule.id:110101`
   để xem ACL denied. Đối chiếu `data.event_id` với `collector.json` trong thư mục
   run. Rule110101 còn mô tả SC02 của bộ cũ; bộ master mới map nó vào SC01.
4. Đọc `ai_analysis.json`, `incident.json`, `response_proposal.json`. Backend thực
   được ghi rõ; AI không có quyền approve/execute. AI phân tích incident ACL chính,
   không chứng minh hai auth failures có cùng danh tính với client bị ACL chặn.
5. Chỉ sau phê duyệt rõ ràng cho lần chạy đó: dùng run_id mới, chạy phản ứng.
   Token phê duyệt của Engine có scope/expiry, chỉ nằm trong bộ nhớ của tiến trình.

```powershell
$RunId = "THAY_BANG_RUN_ID_MOI_IN_RA"
.\.venv\Scripts\python.exe scripts/run_scenario.py respond SC01 --run $RunId --operator local-lab-owner --approve-temporary-containment-and-restore
```

Lệnh này tạm deny tài khoản `lab-denied-test`, kiểm tra publish vào topic riêng
của nó bị từ chối trong khi `lab-rate-test` vẫn được chấp nhận, rồi phục hồi ngay
ACL gốc trong `finally`. Không block client thiết bị, không restart Broker.
Restore dùng một approval riêng đúng action, dựa trên phê duyệt cả chặn và phục
hồi của người vận hành. Containment cần incident mới trong 600 giây theo Engine
hiện hữu; nếu quá hạn không sửa timestamp hoặc bỏ policy, phải có lần kiểm tra mới.

6. Lưu nguồn log, timeline và xuất bằng chứng:

```powershell
.\.venv\Scripts\python.exe scripts/snapshot_scenario_evidence.py --run $RunId
.\.venv\Scripts\python.exe scripts/run_scenario.py report SC01 --run $RunId
.\.venv\Scripts\python.exe scripts/run_scenario.py export SC01 --run $RunId
```

ZIP chỉ chứa danh sách file evidence cho phép và checksum; không đóng gói secrets,
database SOAR hoặc snapshot ACL. Evidence nằm trong `evidence/local/` được gitignore.
Snapshot raw broker dùng tail có giới hạn; nên lấy ngay để tránh log rotation.

## Dừng và xử lý lỗi

Mở PowerShell khác, thay run_id đang chạy:

```powershell
.\.venv\Scripts\python.exe scripts/run_scenario.py stop SC01 --run $RunId
```

Stop được kiểm tra giữa các probe và lúc chờ log; một MQTT probe đang chạy có thể
cần khoảng 8 giây để timeout. AI đang phân tích chỉ đọc có timeout tối đa 240 giây;
stop không hủy tức thời lời gọi AI đó. Không kill cưỡng bức tiến trình `respond`
đang đổi policy: quá trình này ưu tiên phục hồi trong `finally`. Nếu báo
ROLLBACK_FAILED, dừng demo, đọc `response_verification.json` và SOAR journal,
đối chiếu ACL/container trước khi analyst dùng `soar reconcile` / rollback có kiểm soát.
Không xóa volumes, không dùng reset broker để chữa lỗi.

Các CLI khác SC01 hiện trả NOT_READY hoặc từ chối start; không tạo alert giả.
Dashboard thống nhất và state-machine migration của Engine còn thuộc Phase6.

## Run thực tế đã kiểm chứng

- Run: `f0b4b43115ba48b5ab823b1ce309356f`.
- Incident: `186f53cc436a491c82e4133d3a47cb1e`, đã CLOSED.
- Cả 13 checkpoint PASS; AI dùng `ollama_agent` với ba công cụ chỉ đọc.
- Ba log Broker gốc khớp hash Collector; 12 audit events của SOAR có alert indexed.
- Báo cáo: [docs/master-sc01-validation.md](docs/master-sc01-validation.md).
- Đây là demo auth/ACL/application logs. Chưa phải nghiệm thu IDS live, TLS LAN
  theo IP mới, dashboard thống nhất hay Evil Twin Wi-Fi.
