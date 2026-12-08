# Phase 8 — Kết quả nghiệm thu ngày 01/11/2026

## Đã kiểm chứng

- **41 tests đạt**: tool allowlist, tool arguments, model-directed multi-turn
  loop bằng mô hình giả lập, giới hạn loop, JSON/schema, refs bịa, approval field
  lạ, timeout, loại secret/prompt injection fields, history sai thời gian, NaN,
  SQLite read-only và agent package không import shell/executor/SOAR.
- HTTP transport được thử với server giả lập trên loopback: không theo redirect,
  không dùng HTTP_PROXY môi trường, giới hạn response và socket timeout thật.
  Đây là kiểm thử giao thức, không phải LLM inference thật.
- Fallback chạy với **4 incident thật**: publish denied, telemetry anomaly,
  command rate và availability OFFLINE; mỗi snapshot có 20 event hợp lệ quanh
  alert, không vượt giới hạn quét. Wazuh document ID đều khớp incident.
- Kiểm tra trước/sau: số incident, approval và action_started trong SOAR không
  đổi; ACL broker giữ hash
  `59d1d3aa5649402529a38a6f1b551eca6f4c59ce6e9bbfe9bf68c9914d2161ca`.
- JSON và Markdown fallback được xuất thành file thật. Không cấp approval,
  không gọi MQTT publish hoặc executor khi phân tích.

## Model thật đã đạt

Docker image Ollama 0.40.13 bị lỗi short read/EOF khi tải layer lớn gần cuối;
chuyển sang gói portable Windows đầy đủ có kiểm tra SHA256 và Qwen3 1.7B chạy CPU.
Ngày 01/11/2026 đã tải đủ model và kiểm chứng thật với Ollama 0.40.13,
`qwen3:1.7b`, CPU, cloud disabled. Model digest:
`8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7`.
SHA256 archive Windows chính thức đã đối chiếu:
`7afa38624fa62ee5d8293422d0ab084c1bb4603134c7f4dafce11a033b57cc19`.

Incident thật `7b49b63cd5aa4985922980f3e027edcd`, rule 110101, có snapshot alert
khớp và 20 event quanh thời gian cảnh báo. Phần history đã cache từ trước, không
được gọi là log realtime mới. Mô hình chọn thứ tự:

1. `get_rule` — đọc ngưỡng và quy tắc.
2. `get_incident` — đọc quan sát broker, actor và protected target tách biệt.
3. `get_recent_activity` — đọc 8 event đã lọc trong snapshot 20 event.
4. Trả nhận định JSON, hai ref chính hợp lệ, giả thuyết `ACL không đúng`,
   recommendation `review_acl`, confidence tự đánh giá `medium` và uncertainty.

Kết quả `backend=ollama_agent`, `tool_protocol=structured`,
`real_model_passed=true`, không fallback. Summary sự kiện được khóa theo rule:
“Broker đã từ chối một lần publish vào topic được bảo vệ.” Model chỉ sinh giả
thuyết/kiến nghị, không viết lại fact đã xác nhận. Nguyên nhân model đề xuất vẫn
cần analyst kiểm tra; không chứng minh ACL hiện tại sai hoặc có attack thành công.

Đã xác nhận native tool_calls của model nhỏ tự thêm tham số không hợp contract;
không nới quyền để chấp nhận. Runtime thực tế dùng quyết định tool có JSON schema
ràng buộc, model vẫn chọn công cụ từng lượt và nhận tool result trước khi kết
luận. Không gọi giao thức này là native API function calling đã đạt.

GPU offload và model trên Docker chưa được nghiệm thu. Đây là một ca LLM thật
chứng minh pipeline/tool loop, không phải benchmark độ chính xác mọi loại incident.

Tiến trình chuẩn bị local service và weights lưu
`evidence/local/ai/deployment-state.json`. Tiến trình kiểm chứng sau khi weights
đủ sẽ ghi `validation/model-summary.json` và `real-agent-validation.txt`.
`validation/model-summary.json` đã ghi `real_model_passed=true` lúc
`2026-11-01T01:53:43.157652+00:00`. Deployment state đã cập nhật
`real_agent_validated` sau khi đọc/đối chiếu report, không chỉ vì model tải xong.

## Bằng chứng

- `evidence/local/ai/contexts/<incident>.json`: context đã tối thiểu hóa.
- `evidence/local/ai/validation/fallback-summary.json`: 4 incident và kiểm tra state.
- `evidence/local/ai/validation/<incident>-fallback.json` và `.md`: phân tích fallback.
- `evidence/local/ai/reports/`: báo cáo CLI.
- `evidence/local/ai/validation/model-summary.json`: kết quả model thật khi có.
- `evidence/local/ai/validation-state.json`: lỗi background validation nếu có.
- `docs/examples/phase-8-summary.json`, `phase-8-model-example.json`: kết quả
  tóm tắt và report đã tối thiểu hóa, không chứa credential/approval.

## Lệnh kiểm tra

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe -m pytest tests/test_ai_agent.py tests/test_ai_http.py -q
.\.venv\Scripts\python.exe scripts/verify_ai_agent.py
.\.venv\Scripts\python.exe scripts/verify_ai_agent.py --require-model
```

Không chạy lại bài model khi inference chưa sẵn sàng. Không ngắt Wi-Fi để thử;
offline ở đây là chế độ không cần model/API bên ngoài, không phải kết quả capture
chứng minh mọi dịch vụ đã bị cắt Internet. Phase 8 hoàn tất phạm vi agent tư vấn;
chưa bắt đầu Phase 9.

## Lỗi đã xử lý trong triển khai

- HTTPResponse đóng socket sau khi đọc đủ Content-Length; cấu hình lại WinSock
  đã đóng gây WinError 10038. Đã dừng vòng đọc khi response isclosed; kiểm thử
  sau sửa đạt. Timeout dùng deadline còn lại, response bị giới hạn dung lượng.
- Docker registry EOF: dừng đúng các pull client của tác vụ, không restart/xóa
  Docker hoặc ảnh hưởng application stack.
- Gói Windows ROCm là add-on, không có executable. Đã chuyển sang archive Windows
  đầy đủ, không chạy binary chưa qua kiểm tra release checksum.
- History có thể hết retention trong lúc chờ tải: giữ snapshot khớp đã thu trước,
  gắn cached và thời điểm, không tạo hoặc gọi đó là log mới.
- Windows PowerShell có thể trả ExitCode null cho process pull dù log ghi success.
  Script cache native handle, kiểm tra code khi có và xác nhận model qua `/api/tags`.
  Bài inference thật sau đó được chạy và xác minh riêng, không lấy log success làm
  bằng chứng Agent thành công.
- Lượt model đầu nhầm protected device là đối tượng bị chặn, và dùng ref history
  để hỗ trợ kết luận chính. Review phát hiện lỗi: khóa summary theo rule, buộc
  primary refs và thêm regression tests cho overclaim/actor-target confusion.
  Không sửa thủ công văn bản model để giả làm một lượt inference đạt.
