# Phase 8 — AI Agent điều tra chỉ đọc

## Kiến trúc

```mermaid
flowchart LR
  I[Incident SOAR: SQLite chỉ đọc] --> S[Exporter snapshot]
  W[Wazuh Indexer: TLS xác minh] --> S
  C[Collector logs: quét có giới hạn] --> S
  S --> M[Allowlist trường, hash tham chiếu, loại secret]
  M --> T[Bốn công cụ đọc snapshot theo incident]
  O[Qwen3 1.7B local qua Ollama] -->|Chọn tool và nhận kết quả| T
  T --> O
  O --> V[Schema, refs, budget và recommendation allowlist]
  V --> R[Báo cáo JSON và Markdown cho analyst]
  M --> F[Fallback xác định nếu mô hình lỗi]
  F --> R
```

Ollama là runtime phục vụ mô hình, không phải Agent. Agent là vòng lặp trong
`ai_agent/agent.py`: nhận mục tiêu, cho mô hình chọn công cụ, kiểm tra lời gọi,
trả bằng chứng, rồi yêu cầu nhận định có cấu trúc. Không có tool thực thi, phê
duyệt, MQTT publish, sửa ACL hoặc sửa incident.

## Runtime local

Runtime được chọn sau lỗi registry là **Ollama 0.40.13 portable Windows chạy CPU**.
Gói chính thức `ollama-windows-amd64.zip` được đối chiếu SHA256 từ release manifest
trước khi giải nén/chạy. Server khởi chạy ẩn, chỉ bind `127.0.0.1:11434`,
`OLLAMA_NO_CLOUD=1`; weights ở `evidence/local/ai/runtime/models`. Không cài service,
không thay PATH, không thay broker hoặc SOAR. PID/executable được lưu để kiểm tra
trước khi stop/reuse, tránh tác động dịch vụ khác cùng port.

Compose `hybrid-iot-ai` vẫn có sẵn làm phương án thay thế: network `ai_net`, volume
`ollama_models`, localhost port, GPU, RAM 5 GB, CPU 4, filesystem read-only và
cap_drop ALL; không mount secrets/Docker socket. Chưa nghiệm thu Docker runtime:
layer lớn bị short read/EOF gần cuối; các pull client lỗi đã dừng. Chỉ chạy một
runtime trên port 11434. GPU RTX 3050 Ti Laptop 4 GB được quan sát nhưng không
dùng làm bằng chứng offload; portable hiện chọn CPU.

Chọn `qwen3:1.7b` local, weights khoảng 1,4 GB theo model card, nhẹ hơn kế hoạch
4B ban đầu. Cửa sổ 4096 token,
temperature 0, seed 42, tối đa 700 token mỗi response. Các giới hạn này không
đảm bảo mọi câu trả lời giống nhau tuyệt đối; fallback mới là phần xác định.
Inference model thật đã đạt ngày 01/11/2026 với `real_model_passed=true`;
xem `phase-8-verification.md`. Không tuyên bố GPU offload hoặc Docker runtime đạt.

Image và weights cần Internet để tải lần đầu. Khi cache đủ, inference chỉ gọi
loopback; không cần API trả phí. Không thử ngắt Wi-Fi của laptop để chứng minh offline.

## Công cụ và vòng lặp

| Công cụ | Dữ liệu trả về | Giới hạn |
|---|---|---|
| get_incident | Metadata incident và snapshot alert khớp document ID | Không approvals, token, ACL snapshot hoặc full_log |
| get_rule | Rule, ngưỡng, severity từ catalog trong source | Không tin description tự khai trong log |
| get_recent_activity | Lịch sử tối đa 8 event cho mô hình, 20 trong snapshot | Chỉ ±120 giây quanh alert, đúng device, validation_status valid |
| get_network_metadata | Metadata mạng đã cung cấp hoặc rỗng | Không tự suy IP/actor từ NAT, không chạy packet capture |

Tất cả argument phải là object rỗng `{}`. Không có tham số đường dẫn, URL,
command, account hoặc incident khác. Exporter thu dữ liệu một lần trước khi
điều tra; tool đọc snapshot đó, không truy vấn mạng mới theo ý mô hình.
Với Qwen3 1.7B, mỗi lượt model chọn một tool bằng JSON schema
`{"tool":"get_incident"}` (hoặc tên còn lại trong allowlist). Controller gọi tool
với `{}` và trả kết quả cho model ở lượt kế tiếp. Đây là vòng điều tra nhiều
lượt do model chọn thứ tự, không phải một prompt tóm tắt. Giao thức native
tool_calls vẫn có implementation/test nhưng không dùng làm kết quả nghiệm thu
của Qwen3: model từng tự thêm tham số không được chấp nhận khi dùng native API.

Sau ba tool bắt buộc, Agent chuyển sang kết luận có JSON schema, không cho thêm
tool. Tối đa 6 lượt, 4 tool khác nhau, deadline 180 giây; HTTP tối đa 120 giây/lượt,
không vượt thời gian còn lại. Không lặp tool hoặc nới tham số để chạy lời gọi sai.

Trace chỉ lưu tên tool, lượt, tham chiếu bằng chứng. Không lưu reasoning/thinking
nội bộ của mô hình. Tool result phải được đưa trở lại mô hình, và kết luận chỉ
được trích refs mà mô hình thật sự đã được xem.

## Bằng chứng, riêng tư và giới hạn suy luận

Exporter đọc Incident bằng SQLite URI `mode=ro`, chỉ chọn các cột metadata.
Wazuh hit phải khớp `_index`, document ID, rule, manager, agent và location của
incident. Collector được đọc bằng chương trình Python cố định trong container,
không qua MQTT identity; quét tối đa 6 file/32 MB và chọn event gần alert.
Không tìm thấy hoặc bị giới hạn thì ghi thiếu bằng chứng, không chế dữ liệu.
Nếu log đã rotate khỏi retention nhưng có snapshot khớp incident/document đã
thu thập trước, có thể dùng lại lịch sử đã chuẩn hóa và ghi rõ cached cùng thời
điểm snapshot; không gọi đó là truy vấn realtime mới.

Input gửi model chỉ chứa trường cho phép: identity trong catalog lab, giá trị
số hữu hạn, trạng thái chuẩn, reason đã biết, timestamp và ref hash. Bỏ toàn bộ
password/token/raw_log/full_log, approval reason, private key và trường lạ.
Context file cũng được chuẩn hóa lại trước khi sử dụng. Ref dùng hash của ID
gốc; đối chiếu ID thật qua incident journal nếu cần, không đưa toàn bộ log vào prompt.

Hiện chưa nối PCAP/network metadata trực tiếp vào exporter, nên các lần chạy
thật phải ghi rõ metadata mạng vắng mặt. API context có thể nhận metadata đã
chuẩn hóa nhưng chỉ đánh dấu được cung cấp, không tự chứng nhận đã capture.
Lịch sử theo cửa sổ thời gian là ngữ cảnh, không chứng minh quan hệ nhân quả.
`simulated=true` vẫn được giữ, không gọi dữ liệu mô phỏng là số đo phần cứng.

Model trả suspected_causes, evidence_refs, uncertainty, recommendation_codes và
confidence tự đánh giá. Phần summary được cố định bằng quan sát từ catalog rule,
không được model viết lại. Đây là hybrid: xác nhận sự kiện bằng rule, để model
chọn công cụ và bổ sung giả thuyết/kiến nghị. Ref cho kết luận chính phải là
incident hoặc alert đã đọc, không được chỉ dùng heartbeat/motion gần đó.
Guard bổ sung từ chối kết luận attack chắc chắn hoặc nhầm thiết bị mục tiêu bị
cách ly. Đây là kiểm tra bảo thủ, không bảo đảm hiểu mọi câu ngôn ngữ tự nhiên.
Recommendation chỉ thuộc
catalog điều tra; không nhận arbitrary action. Core report luôn có
`advisory_only=true`, `can_approve=false`, `can_execute=false` và độ chắc chắn về
ý đồ tấn công là `undetermined`. Schema/ref checks không chứng minh mọi suy luận
tự nhiên đúng; analyst phải đối chiếu bằng chứng. Bộ lọc command/URL chỉ là lớp
phụ, ranh giới chính là không có executor và không tin model output làm quyền.

## Fallback

Không có Ollama/model, timeout, HTTP lỗi, output malformed, ref bịa, tool sai hoặc
vượt budget đều trả báo cáo `backend=deterministic_fallback`, nêu lý do chung và
giữ bằng chứng. Không in raw model output khi từ chối. Đây là phân tích rule-based,
không được trình bày thành suy luận LLM thành công.

Fallback bao phủ SC02, SC03, SC04 và SC05; xác định nguyên nhân khả dĩ, ngưỡng,
điểm chưa chắc chắn và đề xuất analyst. Không tự gọi anomaly hoặc offline là attack.

## Lệnh sử dụng

```powershell
Set-Location F:\iot\hybrid-iot-security
Get-Content evidence/local/ai/deployment-state.json
Invoke-RestMethod http://127.0.0.1:11434/api/version
.\.venv\Scripts\python.exe scripts/analyze_incident.py --list
.\.venv\Scripts\python.exe scripts/snapshot_ai_context.py 7b49b63cd5aa4985922980f3e027edcd
.\.venv\Scripts\python.exe scripts/analyze_incident.py 7b49b63cd5aa4985922980f3e027edcd --backend auto
```

`auto` và `ollama` đều thử model local rồi fallback có đánh dấu khi không đạt;
khác biệt backend phải xem trong report. Muốn kiểm chứng bắt buộc dùng LLM thật:

```powershell
.\.venv\Scripts\python.exe scripts/verify_ai_agent.py --require-model
```

Lệnh trên exit 1 nếu model chỉ fallback; exit 0 chỉ khi có model thật gọi tool
và kết luận hợp schema, đồng thời SOAR state và ACL broker không đổi.
Phân tích chắc chắn không cần model/server:

```powershell
.\.venv\Scripts\python.exe scripts/analyze_incident.py 7b49b63cd5aa4985922980f3e027edcd --backend fallback
```

Mỗi lần tạo file JSON/Markdown mới ở `evidence/local/ai/reports/`; validation
runner tạo report riêng ở `evidence/local/ai/validation/`. Các file runtime đã
được Git ignore theo `evidence/local/`. Không đưa dữ liệu lab private lên cloud.

Nếu tải portable bị gián đoạn, tiếp tục đúng archive, không tải nhiều bản song song:

```powershell
$runtime='F:\iot\hybrid-iot-security\evidence\local\ai\runtime'
curl.exe -L --fail --retry 5 --continue-at - --output "$runtime\ollama-windows-amd64.zip" https://github.com/ollama/ollama/releases/download/v0.40.13/ollama-windows-amd64.zip
if ($LASTEXITCODE -eq 0) { Set-Content -Encoding ASCII "$runtime\ollama-windows-amd64.zip.complete" 'download_complete' }
powershell -NoProfile -File scripts/start_ai_portable.ps1
```

Script kiểm tra checksum, khởi động server có kiểm soát, tải model và chạy bài
kiểm chứng thật. Chỉ reuse server khớp PID/executable đã lưu. Nếu model pull bị
gián đoạn, chạy lại script để tận dụng cache. Gói ROCm nhỏ từng tải là add-on,
không có ollama.exe; không dùng làm runtime.

Chỉ nếu chủ động chọn Docker thay portable và đã dừng runtime hiện tại:

```powershell
docker compose --progress plain -f infrastructure/compose.ai.yml pull --quiet
powershell -NoProfile -File scripts/start_ai_after_download.ps1
powershell -NoProfile -File scripts/finish_ai_validation.ps1
```

Các script phục hồi chỉ cài/kiểm chứng AI, không tác động MQTT/SOAR hoặc tự chuyển
Phase 9. Dừng portable bằng `powershell -NoProfile -File scripts/stop_ai_portable.ps1`.
Dừng bản Docker nếu đang dùng bằng `docker compose -f infrastructure/compose.ai.yml stop`;
không dùng `down -v` vì sẽ mất cache weights. Nếu GPU chưa dùng được, cần kiểm tra
Docker GPU support trước; không tự restart Docker làm gián đoạn application stack.

## Nguồn chính thức

- Native tool calling: https://docs.ollama.com/capabilities/tool-calling
- Structured output: https://docs.ollama.com/capabilities/structured-outputs
- Docker/GPU: https://docs.ollama.com/docker
- Model card: https://ollama.com/library/qwen3:1.7b
- Tắt cloud: https://github.com/ollama/ollama/blob/main/docs/faq.mdx
