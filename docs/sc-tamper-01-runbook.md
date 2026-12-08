# SC-TAMPER-01 — Thay đổi chương trình điều khiển ESP32

## Phạm vi và trạng thái

Đã chạy trên thiết bị thật ngày 11/11/2026. Run `7c3d610258b54067828fee32873d2f1d`, incident `0876b04d8f5e4bf7a836941d9a55ed5b`, trạng thái cuối CLOSED. Báo cáo và ZIP bằng chứng nằm trong `evidence/local/tamper/<run_id>/`.

Đây là **application tampering qua USB**, không thay MicroPython `.bin`, không bật Secure Boot/eFuse và không chứng minh khai thác sửa code từ MQTT. Attacker lab được giả định có quyền truy cập USB/REPL. Người dùng đã cho phép toàn bộ lần thử có kiểm soát này.

Biến thể chỉ bỏ qua yêu cầu bật đèn từ PIR trong `set_light`; không thay GPIO, mật khẩu, Wi-Fi hoặc giá trị trạng thái GPIO báo về. Cần quan sát đèn thật ở ba điểm: baseline, tampered, recovered.

## Luồng SIEM

```text
USB đọc lại 3 file → host tính SHA-256 và so manifest được phê duyệt
→ ký sự kiện HMAC bằng khóa riêng của máy quản lý
→ queue bind read-only vào Collector
→ Collector xác minh HMAC, schema, thời gian, tính nhất quán verdict/hash
→ /iot/events.ndjson
→ Wazuh Manager (110162 baseline / 110160 mismatch / 110161 restored)
→ Indexer qua TLS
→ SOAR sync, incident và approval journal
→ Agent chỉ đọc + Ollama, không có quyền thực thi
→ người vận hành cho phép phản ứng
→ ACL cách ly esp32-s3-01
→ phục hồi golden qua USB, đọc lại hash
→ khôi phục ACL, kiểm tra thiết bị/MQTT rồi đóng incident
```

Manifest bao phủ `main.py`, `mqtt_bridge.py`, `command_policy.py`. Các file config, CA và vendor không thuộc manifest này. Không coi thiết bị tự khai version/hash là một phép chứng thực đáng tin. Host/USB và quyền truy cập file trên host là gốc tin cậy của lab, không phải remote attestation chống host bị xâm nhập.

## Các file triển khai

| Thành phần | File |
|---|---|
| Host readback + chữ ký | `scripts/check_device_integrity.py` |
| Chuẩn bị khóa riêng máy | `scripts/prepare_integrity_observer.py` |
| Baseline, biến thể và recovery | `scripts/tamper_lab.py` |
| Watchdog khôi phục có giới hạn | `scripts/tamper_watchdog.py` |
| Collector xác minh host | `collector/integrity.py`, tích hợp trong `collector/main.py` |
| Docker mounts | `infrastructure/compose.integrity.yml` |
| Wazuh | rule 110160–110162 trong `detections/wazuh/hybrid_iot_rules.xml` |
| SOAR | `soar/engine.py`, `soar/broker_policy.py`, `scripts/tamper_response.py` |
| Probe kiểm tra cách ly | `scripts/verify_tamper_quarantine.py` |
| Agent | `ai-agent/ai_agent/tamper_analysis.py`, context catalog và fallback routing |
| Console | `/tamper`, dùng cùng incident store và Defender Console gốc |
| Tests | `tests/test_tamper.py` và bộ hồi quy hiện có |

## Chạy lại có kiểm soát

Các lệnh dưới đây là hướng dẫn cho lần chạy mới, không phải bằng chứng đã tự chạy. Luôn tạo run mới; không nạp lại biến thể của run đã kết thúc.

Mở PowerShell tại:

```powershell
Set-Location 'D:\Downloadgg\hybrid-iot-security-FULL\hybrid-iot-security'
$env:PATH='C:\Users\ASUS\AppData\Local\Programs\DockerDesktop\resources\bin;'+$env:PATH
$env:DOCKER_CONTEXT='desktop-linux'
```

1. Kiểm tra Wi-Fi/IP, UTC, heartbeat và đèn PIR hoạt động đúng. Thonny phải nhả COM7 khi dùng USB checker. Đọc lại USB sẽ dừng chương trình tạm thời; checker restart mã đã lưu sau phép đo.

2. Chuẩn bị khóa host nếu chưa có, khởi động stack bằng `.local-deploy/Start-Full.ps1`. Script đã dùng overlay integrity. Không in/chia sẻ `integrity-hmac.key`; không đưa vào ZIP bằng chứng.

3. Tạo golden và ghi nhận baseline:

```powershell
.\.venv\Scripts\python.exe scripts/tamper_lab.py prepare --port COM7
$run=(Get-Content .local-deploy/tamper-current.json -Raw | ConvertFrom-Json).run
.\.venv\Scripts\python.exe scripts/check_device_integrity.py check --run $run
```

Baseline phải khớp nguồn được phê duyệt, có Wazuh 110162 trước khi thử thay đổi.

4. Sau khi người vận hành sẵn sàng, mở watchdog trong một tiến trình riêng rồi áp biến thể:

```powershell
.\.venv\Scripts\python.exe scripts/tamper_watchdog.py --run $run
# Chạy lệnh tiếp theo trong PowerShell khác, cùng thư mục và cùng giá trị $run:
.\.venv\Scripts\python.exe scripts/tamper_lab.py apply --run $run
```

Watchdog chờ tối đa 600 giây; thoát khi ứng dụng đã được xác minh khôi phục hoặc run đã hoàn tất. Nếu workflow bị ngắt, nó thử khôi phục chương trình, không tự gỡ một ACL cách ly chưa được kiểm chứng.

5. Tạo chuyển động thật, xác nhận đèn không bật. Lưu quan sát của người vận hành; log `tamper_pir_suppressed` chỉ là bằng chứng phần mềm, không thay thế quan sát vật lý.

6. Đọc lại USB và phát hiện qua SIEM:

```powershell
.\.venv\Scripts\python.exe scripts/check_device_integrity.py check --run $run
.\.venv\Scripts\python.exe -m soar sync
```

Chọn incident **110160** khớp `run_id`/`correlation_id`, không chọn alert cũ hoặc alert heartbeat timeout do dừng USB. Đối chiếu event ID từ host, Collector và Wazuh.

7. Trong `/tamper`, chọn incident rồi Phân tích AI; hoặc chạy snapshot/analyze CLI với ID mới. Kiểm tra `backend`, `fallback_reason` và tool trace. Không gọi fallback là báo cáo LLM.

8. Sau quyết định của người vận hành, thực hiện cách ly:

```powershell
.\.venv\Scripts\python.exe scripts/tamper_response.py contain --incident <ID_MOI> --execute --reason 'Operator approved controlled tamper lab containment'
```

Probe dùng danh tính thiết bị trong network Collector, có ghi nhãn nguồn probe. Nó có thể làm ngắt phiên MQTT đang dùng cùng identity. Không gửi lệnh chấp hành hợp lệ. PUBACK 135 chứng minh publish bị từ chối; subscribe filter có thể vẫn được ACK nhưng broker không giao thông điệp. Kiểm tra marker bằng một publisher có quyền để xác minh đường nhận. Chặn MQTT không dừng mã điều khiển cục bộ.

9. Khôi phục bản được phê duyệt:

```powershell
.\.venv\Scripts\python.exe scripts/tamper_lab.py recover-incident --incident <ID_MOI>
```

Kiểm tra hash khớp, Wazuh 110161 và đèn PIR hoạt động lại. Không trả quyền chỉ vì lệnh upload báo thành công. Native SOAR từ chối restore ACL khi chưa có audit `usb_recovery_verified`.

10. Khôi phục ACL và kiểm tra heartbeat thật:

```powershell
.\.venv\Scripts\python.exe scripts/tamper_response.py restore-acl --incident <ID_MOI> --execute
```

Đối chiếu hash ACL trước/sau, HTTP `/status`, UTC và heartbeat/health mới hợp lệ, `simulated=false`.

11. Chỉ sau quan sát vật lý và kiểm chứng kết nối, xác nhận và đóng:

```powershell
.\.venv\Scripts\python.exe scripts/tamper_response.py close --incident <ID_MOI> --execute --confirm-physical-recovery
```

## Lỗi đã gặp và cách phân biệt

- Thonny tự kết nối có thể giữ COM7 và dừng chương trình; khi đó không kết luận firmware hoặc Wi-Fi hỏng.
- RTC phải là UTC. Trong Thonny bỏ `Use local time in real time clock`; sau mất nguồn cần đồng bộ lại theo firmware hiện tại.
- Có lần TLS nội bộ Docker hoạt động nhưng cổng công bố trên Windows trả EOF. So sánh hai đường trước khi sửa firmware. Đã xử lý bằng restart cùng container broker, giữ container ID và gắn lại Suricata; xác minh ACL bằng hash. Không bỏ TLS verification.
- PAJ báo ID mismatch có từ trước; kịch bản này kiểm PIR–đèn. Không báo cảm biến cử chỉ PASS khi chưa xử lý phần cứng đó.
- Không hạ trạng thái incident thành CLOSED nếu chưa xác minh phục hồi dữ liệu thật.

## Kết quả kiểm thử

183 test hồi quy pass sau sửa, bao gồm HMAC giả, verdict/hash không nhất quán, dedup qua restart Collector, giới hạn nhánh tamper, chống quy kết thiết bị thành attacker và chặn restore ACL trước USB verification. Các lần FAIL trung gian và xử lý thực tế được ghi trong báo cáo run.
