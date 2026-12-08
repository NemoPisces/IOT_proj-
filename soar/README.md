# SOAR cho lab Hybrid IoT

Luồng đã triển khai: đọc cảnh báo từ Wazuh Indexer bằng TLS, kiểm tra nguồn/rule,
tạo incident trong SQLite, dry-run, phê duyệt một lần và thực thi action allowlist.
Không có endpoint nhận alert tùy ý, không có API chạy shell theo nội dung alert.

Đọc [hướng dẫn Phase 7](../docs/phase-7-soar.md) và
[kết quả kiểm chứng](../docs/phase-7-verification.md).

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe -m soar sync
.\.venv\Scripts\python.exe -m soar list
.\.venv\Scripts\python.exe -m soar watch --seconds 300 --interval 10
```

Các lệnh trên chỉ tạo đề xuất/dry-run, không đổi ACL. `approve` và `execute`
là thao tác riêng sau khi người vận hành xem incident. Mọi token, DB và audit
runtime nằm dưới `evidence/local/soar/`, được Git ignore.
