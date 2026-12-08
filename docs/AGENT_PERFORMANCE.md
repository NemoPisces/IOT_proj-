# Agent: cấu hình và kiểm chứng hiệu năng

Cập nhật 12/11/2026. Giữ mô hình local qwen3:4b và cơ chế Agent tự chọn công cụ đọc Wazuh. Không thay mô hình bằng câu kết luận hoặc playbook cố định.

## Nguyên nhân đã xác minh

- Override Docker trước đây vô hiệu hóa GPU; mô hình chạy CPU và đã timeout 300 giây trên case đèn.
- Nạp mô hình từ bind mount Windows chậm; preload và inference khác cấu hình runner, gây nạp lại.
- CUDA cache mặc định không ghi được trên root filesystem chỉ đọc. Cache mới nằm trong volume ghi được `/root/.ollama/cuda-cache`.
- Ngữ cảnh lớn, nhiều công cụ và câu trả lời dài làm tăng thời gian. Các menu mới giới hạn theo khả năng liên quan đến loại bằng chứng; mô hình vẫn tự chọn truy vấn và kết luận.

## Cấu hình đã triển khai

- RTX 3050 Laptop: xác minh `ollama ps` hiển thị 100% GPU; runtime khoảng 3,1 GB VRAM.
- Model trong Docker volume, thư mục `models-gpu-20261112`; bản gốc ổ D được giữ nguyên. Các blob được kiểm SHA-256 khi sao chép.
- Ngữ cảnh 4096, batch 128, `num_gpu=99`, `think=false`, temperature 0. Preload và inference dùng chung `RUNTIME_OPTIONS`.
- Giữ model trong bộ nhớ bằng `keep_alive=-1`; sẽ giải phóng khi dừng/restart Ollama. Các chương trình GPU khác có thể làm thay đổi tốc độ.
- CLI phân tích: 90 giây / 6 lượt / 3 công cụ. Tối đa hai lần tự sửa kết luận không hợp lệ, trong cùng ngân sách. Không kéo dài ngầm hoặc giả thành báo cáo AI khi timeout.
- Kiểm tra độc lập: tham chiếu bằng chứng, phạm vi đề xuất, nhầm đăng nhập/publish, nhầm IDS/bộ chặn, nhầm lệnh đèn/cảm biến, ý đồ chưa được chứng minh. Đây là kiểm tra tính hợp lệ, không phải bảo đảm mô hình luôn đúng; analyst vẫn cần đọc bằng chứng.

## Khởi động

`.local-deploy/Start-Full.ps1` chạy `scripts/warm_agent_model.py` sau khi bật Ollama. Warmup nạp trọng số và chạy probe readiness có nhãn riêng; không tạo incident hoặc log tấn công.

Lần khởi động lạnh đã đo 175,128 giây cho cả nạp và probe. Đây là thời gian chuẩn bị dịch vụ, không phải độ trễ phân tích một alert. Readiness phải thành công trước khi thử incident. CUDA cache được giữ lại, nhưng chưa có đủ lượt cold-start để khẳng định lần sau luôn nhanh hơn.

## Đo thực tế

`scripts/benchmark_agent_latency.py INCIDENT_ID` truy vấn Wazuh thật theo thời điểm của incident đã tồn tại và chạy inference thật. Lưu tại `evidence/local/ai/benchmarks`, không dispatch SOAR và không thay báo cáo production.

Các lần thử lỗi/fallback được giữ lại. Thời gian các lượt warm quan sát khoảng 13–40 giây tùy nội dung và lần tự sửa; không phải SLA. Xem `evidence/local/ai/performance-validation.json` cho kết quả cuối của ba case chạy qua CLI production.

`inference_calls` trong từng báo cáo chứa thời gian gọi thực tế, load/prompt/eval, số token và lý do kết thúc. `analysis_duration_seconds` gồm suy luận và công cụ; không gồm bước tạo snapshot trước đó hoặc thời gian chờ hàng đợi. Chu kỳ nhận alert chạy riêng; không được cộng nhầm thời gian warmup vào thời gian suy luận.

## Phạm vi và hạn chế kiểm chứng

- Các case ACL, replay, đèn là dữ liệu lịch sử thật; kiểm tra này không phát lại tấn công hoặc khẳng định board đang online.
- Không gửi lệnh AUTO, không cài hold, không phê duyệt case `4fc988e1…`: người vận hành đã yêu cầu giữ nguyên.
- Ngày kiểm tra, IP Wi-Fi laptop đã đổi từ `.21` sang `192.168.1.46`. Bind MQTT LAN và deployment.json đã cập nhật; chứng chỉ giữ danh tính `iot-broker.lab`. Client cần dùng đúng CA/server name, không tắt TLS verification. Firmware/Kali chưa được tự sửa đích kết nối trong công việc này.
- ESP32 đang có telemetry cũ; cần xác minh lại kết nối mạng thật trước vòng kiểm thử phần cứng mới.
- Lượt chạy toàn bộ pytest đã bị dừng vì các bài legacy tự khởi động simulator và tái tạo broker. Simulator đã dừng, broker đã trả về bộ compose triển khai thật và Suricata đã xác minh cùng network namespace. Không xóa lịch sử/volume; không dùng dữ liệu simulator để nghiệm thu. Lần này chỉ dùng các bài kiểm tra cô lập đã chọn, không tuyên bố toàn bộ suite đạt.

## Tệp chính

- `ai-agent/ai_agent/ollama_client.py`: runner và timing.
- `ai-agent/ai_agent/agent.py`: công cụ, ngân sách, evidence compaction và validation.
- `scripts/analyze_incident.py`: cấu hình production.
- `scripts/warm_agent_model.py`: readiness.
- `.local-deploy/ai.override.yml`: GPU/model volume/cache local.
- `tests/test_agent_performance_contract.py`: hợp đồng kiểm thử độc lập, không kết nối board.
