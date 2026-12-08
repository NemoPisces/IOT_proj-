# Phase 6 — Kiểm chứng Wazuh ngày 31/10/2026

## Kết quả

Manager, Indexer, Dashboard Wazuh 4.14.9 chạy trong project `hybrid-iot-siem`. API Dashboard tại `https://localhost:8443/api/status` trả HTTP 200 khi có Basic authentication và xác minh CA/hostname bật. Filebeat test output: DNS/TCP/TLS handshake/server version đều OK, TLS verification bật. Chưa thao tác đăng nhập giao diện trình duyệt hoặc chụp màn hình.

Tám fixture logtest đạt. Tách biệt với các sự kiện live dưới đây; không ghi fixture vào log ứng dụng.

| Kịch bản | Bài thử thật | Rule đã index |
|---|---|---|
| SC02 | lab-denied-test publish vào command ESP32 bị broker từ chối PUBACK 135; nội dung marker không phải JSON command hợp lệ | 110101 |
| SC03 | `attack.py cmdflood --execute`: 25 lệnh `set_state` tới `plug-01` ảo; Gateway chuyển tiếp 20 và từ chối phần dư | 110106 execution events; 110107 Gateway `rate_limited` audit |
| SC04 | Stop riêng simulator smoke, nhận graceful OFFLINE; start lại và nhận recovery | 110108, 110105 |
| SC05 | Temperature simulator chuyển unrealistic rồi trả normal | 110104 |
| Suricata | Marker mới trên topic được cấp quyền, EVE alert SID 1000001 | 110110 |

Query Indexer với thời gian từ `2026-10-31T06:36:00Z` trả đủ các rule trên. Đây là kiểm chứng producer → Collector/EVE → Wazuh analysis → Filebeat → Indexer. Định nghĩa availability là sự kiện vận hành; không quy kết stop thử nghiệm là tấn công.

**Cập nhật 30/11/2026:** rule `110107` hiện lấy bằng chứng trực tiếp từ Gateway audit `gateway_request_rejected` với `payload.reason=rate_limited`; đây là tín hiệu đã vượt bộ giới hạn 20 request/10 giây. `110106` vẫn ghi nhận từng lệnh mà thiết bị ảo thực thi. Thay đổi này tránh phụ thuộc vào bộ đếm tương quan lệnh thực thi của Wazuh cho cảnh báo chính.

## Bằng chứng

- `evidence/local/phase6/logtest/results.json` và từng file logtest: 8 case, gồm normal negative và rate tách device negative.
- `evidence/local/phase6/live/indexed-alerts.json`: response Indexer có alert ID, timestamp, source location, data/correlation ID nếu có.
- `evidence/local/phase6/live/summary.json`: đủ rule và HTTP status, evidence type live.
- `evidence/local/phase6/live/dashboard-status.json`: API status có xác thực.
- `evidence/local/phase6/live/acl-denial.txt`: broker PUBACK 135.
- `evidence/local/phase5/live/eve.json`: marker live. `stats.json` hiện nhận thống kê riêng.
- `docs/examples/phase-6-summary.json`: bản tóm tắt không chứa mật khẩu.

## Lỗi đã sửa

1. Script startup PowerShell coi dòng tiến trình stderr bình thường của Compose là exception. Dịch vụ vẫn khởi động thành công, nhưng state file bị ghi needs_attention. Đã sửa xử lý exit code riêng; trạng thái được cập nhật bằng kết quả kiểm chứng thật.
2. Curl config đưa từ Windows sang Docker có CRLF không được curl Linux chấp nhận. Chuyển stdin sang bytes với LF; không đưa password vào argv và không tắt TLS.
3. Rule marker dạng root bị rule Suricata mặc định 86601 ưu tiên. Chuyển 110110 thành child của 86601, bổ sung timestamp đúng cấu trúc vào fixture; logtest và alert live đều đạt.
4. Thống kê Suricata có quá nhiều trường cho JSON decoder Wazuh. Tách stats sang `stats.json`; Wazuh chỉ theo dõi `eve.json` chứa alert/flow/TLS.
5. CA SIEM thiếu KeyUsage mà Python 3.14 strict verification yêu cầu. Reissue CA bằng cùng key/subject, bổ sung keyCertSign/cRLSign, giữ nguyên identity/key của các node; restart riêng SIEM. HTTPS sau sửa đạt verification, không CERT_NONE. Generator đã được cập nhật cho lần cài mới.

## Giới hạn và khôi phục

SC04 live là graceful OFFLINE/recovery. `device_timeout` 35 giây chỉ có logtest ở Phase 6, chưa mô phỏng mất Wi-Fi phần cứng. SOAR audit path đã chuẩn bị nhưng file rỗng; chưa có phản ứng tự động. Broker raw log có mount read-only; cảnh báo broker đã chứng minh đi qua log chuẩn hóa Collector, chưa có decoder cho mọi dòng broker thô.

Gateway đã chạy lại sau khi nhường identity cho bài thử. Smoke chạy lại, temperature trả normal, plug giữ normal; sensor dừng sau phiên thử để tránh log tăng không giới hạn. Wazuh và application stack tiếp tục chạy. Không xóa volume, không đổi firmware/credential MQTT.

## Lệnh kiểm tra

```powershell
Set-Location F:\iot\hybrid-iot-security
docker compose -f infrastructure/wazuh/local/compose.yml ps
.\.venv\Scripts\python.exe -m pytest tests/test_wazuh_configuration.py -q
.\.venv\Scripts\python.exe scripts/test_wazuh_rules.py
# Chỉ đọc bằng chứng đã phát sinh, không gửi lại command:
.\.venv\Scripts\python.exe scripts/verify_wazuh_live.py --report-since 2026-10-31T06:36:00Z
```

Kết quả: 3 pytest đạt, 8 logtest đạt, missing_rules=[] và dashboard_http_status=200. Chạy không có `--report-since` sẽ thực hiện lại các bài thử có thay đổi simulator, không cần chạy lại để xem kết quả.
