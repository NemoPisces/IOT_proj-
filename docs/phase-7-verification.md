# Phase 7 — Kết quả kiểm chứng ngày 31/10/2026

## Đạt

- 25 unit/security tests và 1 integration test Mosquitto sandbox: **26 passed**.
- 10 Wazuh logtest: **10 passed**, gồm audit 110120 và action_failed 110121.
- Watcher bounded 10 giây chạy ở chế độ dry-run, không thực thi action live.
- Cảnh báo Wazuh thật 110101 tạo incident `7b49b63cd5aa4985922980f3e027edcd`, document ID `xla9kKEBrzWU89iDGmog`.
- Incident tạo proposal `restrict lab-denied-test`; dry-run yêu cầu approval. Nhập lại cùng alert không tạo incident thứ hai.
- Ba event incident/proposal/dry-run quay lại Indexer với rule 110120, cùng correlation ID incident.
- ACL broker thật giữ hash `59d1d3aa5649402529a38a6f1b551eca6f4c59ce6e9bbfe9bf68c9914d2161ca`. Không cấp approval và không thực thi thay đổi ACL broker thật.

## Sandbox thực tế, tách khỏi broker chính

Container `hybrid-iot-soar-testbroker` dùng Mosquitto 2.0.22, bridge riêng và cổng localhost 1885. Test dùng credential lab đã có nhưng chỉ nạp hai identity vào broker sandbox; không thay password của hệ thống. Alert và approval ở sandbox là fixture, không được gọi là cảnh báo SIEM thật.

| Bước | PUBACK / kết quả |
|---|---|
| Target trước containment | 16: được chấp nhận, không có subscriber |
| Target trên cùng phiên MQTT sau reload ACL | 135: không được cấp quyền; phiên vẫn connected |
| Client đối chứng trong lúc target bị giới hạn | 16: vẫn được phép |
| Lặp execute với cùng token/action đã hoàn tất | Idempotent, không thay policy thêm |
| Restore bằng token phê duyệt riêng | Target publish trở lại, PUBACK 16 |
| Đóng incident | Policy khớp snapshot và xác nhận probe từ test |

Container và network sandbox đã được dọn sau test. File bằng chứng giữ local, có thể chứa password hash nên không công bố toàn bộ thư mục test.

## Bảo vệ đã thử

Thiếu/expired approval, token dùng sai incident/action, scope policy đổi sau duyệt, actor ngoài allowlist, producer/rule/index/fixture sai, alert tương lai hoặc stale, alert lặp, timeout trước/sau thay policy, broker recreate, CAS conflict, SQLite concurrent writer, audit projection và đóng incident quá sớm. Replayed execution kiểm tra hash hiện tại trước khi trả kết quả idempotent; không báo containment còn hiệu lực khi policy đã reset.

## Lỗi đã gặp

Sandbox đầu tiên dùng bridge `--internal`, Mosquitto chạy nhưng cổng publish không nhận kết nối từ host Docker Desktop tại lab này. Đã chuyển sang bridge riêng thông thường, chỉ bind 127.0.0.1:1885, không gắn network ứng dụng; integration test sau đó đạt. Không sửa broker thật để khắc phục sandbox.

Một alert thử phát sinh ngay khi Manager restart không được dùng làm bằng chứng vì chưa thấy trong Indexer. Runner hiện chờ alert mới được index; chỉ báo đạt khi toàn bộ chuỗi xuất hiện. Không tuyên bố ingest zero-loss qua restart.

## Bằng chứng và lệnh

- `evidence/local/phase7/live-results.json`: incident, alert document ID, dry-run và hash ACL thật.
- `evidence/local/phase7/indexed-soar-audit.json`: audit đã index.
- `evidence/local/phase7/sandbox-results.json`: PUBACK và scope sandbox.
- `evidence/local/phase7/sandbox-*/state/`: journal/audit integration test; `broker-console.txt` lưu log broker thử.
- `evidence/local/soar/`: state và audit thực tế, không có approval broker thật.
- `evidence/local/phase6/logtest/results.json`: 10 kết quả logtest hiện hành, tách khỏi live evidence.
- `docs/examples/phase-7-summary.json`: tóm tắt có thể đọc không cần secrets.

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe -m pytest tests/test_soar.py -q
$env:SOAR_SANDBOX_TEST = '1'
.\.venv\Scripts\python.exe -m pytest tests/test_soar_sandbox.py -q
Remove-Item Env:\SOAR_SANDBOX_TEST
.\.venv\Scripts\python.exe scripts/test_wazuh_rules.py
.\.venv\Scripts\python.exe -m soar list
```

Không chạy lại các test khi không cần. Lệnh `verify_soar_live.py` phát sinh một publish bị từ chối để tạo incident mới; đây là bài test bounded, không phải lệnh xem trạng thái thuần túy. Hướng dẫn approve/execute/restore có trong `phase-7-soar.md` và chưa được chạy trên broker thật.

## Giới hạn nghiệm thu

Containment/rollback có tác động thật đã kiểm chứng trên sandbox; pipeline SIEM thật kiểm chứng đến dry-run và audit. Chưa kiểm chứng thay ACL broker chính bằng approval người dùng. SC03 chưa đủ actor đáng tin để tự chọn containment. Chưa triển khai AI hoặc Phase 8.
