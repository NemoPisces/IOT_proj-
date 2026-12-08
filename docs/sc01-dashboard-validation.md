# Kiểm tra giao diện trình diễn SC01

Ngày: 01/11/2026. Phạm vi: bổ sung giao diện cho SC01 theo yêu cầu nhìn thấy quá
trình khi thuyết trình; không triển khai các kịch bản tiếp theo.

## Thiết kế

Server Python tiêu chuẩn bind `127.0.0.1:8765`, không Docker/service mới trên mạng
chung. UI tiếng Việt; JavaScript/CSS được lưu cục bộ, không CDN hoặc cloud.
Server gọi runner hiện hữu bằng argv cố định, không shell và không nhận target,
topic, host hay command tùy ý từ trình duyệt. Chế độ trình diễn chờ người dùng
trước auth, publish và AI; không thêm lưu lượng so với ngân sách SC01 cũ.

Start không phê duyệt response. Người vận hành phải xác nhận rõ chặn tạm và khôi
phục ngay, ghi tên operator; Engine cũ tiếp tục kiểm tra scope, TTL, approval và
CAS policy. Tất cả POST kiểm tra Host loopback, Origin và token phiên máy chủ.
UI dựng dữ liệu bằng textContent, không chèn nội dung alert/AI thành HTML.

## Kết quả thực tế

| Kiểm tra | Kết quả |
|---|---|
| `node --check scenario-runner/demo/app.js` | PASS |
| Unit/HTTP/gate + regression SC01/SOAR | 55 PASS |
| Server HTTP thực tại localhost8765 | PASS |
| Load run lịch sử f0b4b43115ba48b5ab823b1ce309356f | PASS |
| API có 2 auth alerts, 1 ACL alert từ run thật trước | PASS |
| API đọc Ollama report, recovery evidence, ACL restored từ run trước | PASS |
| Không tự start simulation khi mở trang | PASS qua HTTP/unit |
| POST sai Origin/token và Host DNS rebinding | Bị từ chối, PASS |
| Response không có consent rõ ràng | Bị từ chối, PASS |
| Step gate chờ marker người vận hành | PASS qua fixture không có traffic |
| Layout/JavaScript thực thi trong Chrome | NOT_RUN: browser host unavailable; capture native không quan sát được cửa sổ Chrome |
| Chạy SC01 live bằng các nút mới | NOT_RUN; chưa phát sinh lượt auth/publish/ACL mới trong đợt UI |

`evidence/local/demo/dashboard-http-check.json` lưu kết quả kiểm tra HTTP thực.
55 test gồm 10 bài kiểm tra dashboard và 45 test SC01/SOAR trước đó. Fixture không
thay thế nghiệm thu trình duyệt hoặc bằng chứng incident live.

## Lệnh kiểm tra

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe -m pytest tests/test_demo_dashboard.py tests/test_master_scenarios.py tests/test_soar.py -q
node --check scenario-runner/demo/app.js
.\.venv\Scripts\python.exe scripts/demo_dashboard.py
```

Mở http://127.0.0.1:8765. Nếu server đã chạy, mở URL trực tiếp, không chạy thêm
một server cùng port. Quy trình bấm từng chặng ở DEMO_GUIDE.md.

## File tạo hoặc chỉnh sửa

- `scripts/demo_dashboard.py`
- `scenario-runner/demo/__init__.py`
- `scenario-runner/demo/server.py`
- `scenario-runner/demo/index.html`
- `scenario-runner/demo/style.css`
- `scenario-runner/demo/app.js`
- `scenario-runner/scenarios/core.py` — thêm gate có stop/timeout.
- `scenario-runner/scenarios/sc01.py` — opt-in step mode và event quan sát từng thử nghiệm.
- `scripts/run_scenario.py` — thêm `--step-mode`, giữ mặc định CLI tự chạy như trước.
- `tests/test_demo_dashboard.py`
- `DEMO_GUIDE.md`
- `docs/master-scenarios-progress.md`
- `docs/sc01-dashboard-validation.md`

## Giới hạn

Đây là giao diện SC01, chưa là dashboard hoàn chỉnh cả năm kịch bản. Readiness
field dashboard của service cũ nói về dashboard chung; UI ghi rõ scope này để
tránh nhầm. IDS live và TLS LAN vẫn được giữ trạng thái chưa sẵn sàng như audit.
Thiết bị hiển thị là mẫu thu trong run, chưa có subscription live riêng trên UI.
Không có chart hoặc animation được dùng làm bằng chứng packet capture.

Mất điện/kill cưỡng bức tiến trình có thể ngăn finally chạy; chỉ đóng response
sau khi khôi phục hoàn tất. Không gọi Stop để bỏ qua phục hồi. AI subprocess
đang đọc có thể cần tới timeout 240 giây trước khi nhận được stop ở bước tiếp theo.
