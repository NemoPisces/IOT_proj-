# AI Agent điều tra incident

Agent dùng mô hình local qua Ollama để chọn và gọi công cụ đọc bằng chứng theo
nhiều lượt, sau đó đưa nhận định có tham chiếu. Không phải chỉ gửi alert để tóm tắt.

Công cụ: `get_incident`, `get_rule`, `get_recent_activity`, `get_network_metadata`.
Mỗi công cụ chỉ nhận `{}` và bị giới hạn vào incident đã chọn; đọc snapshot đã lọc,
không đọc file tùy ý hoặc chạy command. Mô hình phải dùng ba công cụ điều tra bắt
buộc trước khi kết luận. Có fallback xác định nếu mô hình chưa sẵn sàng hoặc lỗi.

Đã kiểm chứng model thật Qwen3 1.7B qua Ollama portable CPU ngày 01/11/2026.
Runtime dùng quyết định tool bằng JSON schema, không chấp nhận native arguments
do model tự thêm. Tóm tắt sự kiện giữ theo rule; model bổ sung giả thuyết/kiến nghị.

```powershell
Set-Location F:\iot\hybrid-iot-security
.\.venv\Scripts\python.exe scripts/analyze_incident.py --list
.\.venv\Scripts\python.exe scripts/snapshot_ai_context.py 7b49b63cd5aa4985922980f3e027edcd
.\.venv\Scripts\python.exe scripts/analyze_incident.py 7b49b63cd5aa4985922980f3e027edcd --backend auto
```

Xem [triển khai và giới hạn](../docs/phase-8-ai-agent.md) và
[kiểm chứng](../docs/phase-8-verification.md). Báo cáo local ở
`evidence/local/ai/reports/`, không ghi vào approvals hoặc executor SOAR.
