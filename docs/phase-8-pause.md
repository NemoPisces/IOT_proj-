# Mốc tạm dừng theo yêu cầu người dùng — 31/10/2026

**Cập nhật 01/11/2026:** người dùng đã cho phép tiếp tục; model tải xong và Phase 8
đã nghiệm thu thật. Xem `phase-8-verification.md`. Nội dung dưới là mốc lịch sử,
không phải trạng thái hiện tại.

Phase 8 chưa nghiệm thu inference thật. Không bắt đầu Phase 9.

Đã có Agent native tool-calling, bốn tool chỉ đọc, schema/ref/budget guards,
redaction, fallback xác định và xuất JSON/Markdown. **36 kiểm thử đạt**. Fallback
đã chạy với bốn incident thật, không thay SOAR state hoặc ACL broker.

Docker image Ollama lỗi EOF; không restart Docker. Đã tải và kiểm tra SHA256 gói
Windows portable Ollama 0.40.13, khởi động CPU localhost thành công. Qwen3 1.7B
đang tải dở (lần quan sát gần nhất khoảng 20%); chưa inference với model thật.
Yêu cầu dừng setup/pull/server portable đã được gửi. Cache model và source được
giữ nguyên. Xem `evidence/local/ai/deployment-state.json` để xác nhận trạng thái
runtime sau khi thao tác dừng hoàn tất.

Tiếp tục sau này: kiểm tra process/port và state, rồi chạy
`powershell -NoProfile -File scripts/start_ai_portable.ps1`. Script dùng lại gói
đã checksum và cache model, kiểm tra đúng server PID/executable nếu reuse, sau
đó chạy `verify_ai_agent.py --require-model`. Cần `real_model_passed=true` và
trace tool của model thật trước khi tick Phase 8 hoàn tất.

Không chạy lại download image Docker hoặc các worker Docker cũ. Runtime được
chọn là portable CPU; chỉ một server dùng port 11434. Không cấp approval hoặc
thực thi action SOAR trong quá trình này. Các dịch vụ Docker MQTT/Wazuh được
giữ trạng thái hiện có; không tự shutdown toàn lab khi chỉ tạm dừng tác vụ.
