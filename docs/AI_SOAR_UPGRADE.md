# Nâng cấp AI Agent và trực quan hóa SOAR — tài liệu giải thích cho giảng viên

Cập nhật 13/11/2026. Mọi số liệu dưới đây là số đo thật trên máy này (RTX 3050 Ti, `qwen3:4b`, Wazuh thật). Mục nào chưa kiểm chứng được sẽ ghi **NOT_RUN**.

## 1. Điều quan trọng cần nói trước

- Dự án **không dùng n8n**. SOAR là package Python `soar/`, ghi nhật ký vào SQLite (`evidence/local/soar/incidents.sqlite3`) và đẩy sang Wazuh qua `audit.ndjson`. Trang SOAR trực quan vẽ đúng thứ này, không vẽ workflow n8n.
- AI **chỉ tư vấn**. Không có mã nào cho AI gọi MQTT, ACL hay thiết bị. Việc thay đổi duy nhất là do SOAR thực thi, và chỉ sau khi người vận hành phê duyệt.

## 2. AI Agent hoạt động như thế nào

```
Incident ─► Lớp A (mã, không AI) ─► Lớp B (1 lần gọi mô hình) ─► kiểm tra từng trường ─► báo cáo 10 mục
            • truy vấn Wazuh chỉ đọc    • viết: phát hiện, nguyên nhân,    • IP/tài khoản/giờ có trong
              (song song, 0,5–0,9 s)       kết luận, khuyến nghị             dữ kiện không?
            • dựng dữ kiện + chuỗi        • provider: Ollama (mặc định)    • "chấp nhận" ≠ "thực thi"?
              lệnh 6 mức + mức nguy hiểm    hoặc OpenAI                      • sai thì thay bằng văn bản mẫu
```

- **Lớp A** (`ai-agent/ai_agent/facts.py`): thiết bị, tài khoản, topic, rule, trạng thái từng mức của lệnh, mức nguy hiểm. Do mã tính từ bằng chứng; AI không được nâng hay hạ mức này.
- **Lớp B** (`soc_report.py`, `fast.py`): mô hình viết phần cần suy luận. Mỗi trường được kiểm tra: không bịa IP/tài khoản/mốc giờ, không gọi "trái phép" khi chưa có bằng chứng, không coi "broker chấp nhận" là "ESP32 đã thực thi", không nói "đèn đã tắt" khi chưa có người quan sát, không viện dẫn mã rule như nguyên nhân, không kết luận "bình thường" hay loại trừ nguyên nhân khi thiếu bằng chứng.
- **Không gọi lại AI**: trường vi phạm bị thay bằng văn bản mẫu có nhãn `Văn bản mẫu theo rule`, không retry. Cùng một dữ kiện thì dùng cache (`evidence/local/ai/cache`), nên dữ liệu không đổi thì không gọi lại mô hình.
- Mỗi mục báo cáo có nhãn nguồn: **Dữ kiện hệ thống** (mã tính), **AI suy luận**, **Văn bản mẫu theo rule**, **Quy tắc + AI**. Nhờ đó người đọc phân biệt được sự kiện đã ghi nhận, bằng chứng đã xác thực và suy luận của AI.

### Báo cáo 10 mục

1 Phát hiện gì · 2 Ai/thành phần liên quan · 3 Diễn biến · 4 Nguyên nhân khả dĩ (ghi rõ là giả thuyết) · 5 Ảnh hưởng tới ESP32 (chuỗi 6 mức) · 6 Bằng chứng đã xác nhận · 7 Chưa thể xác minh · 8 Mức nguy hiểm và lý do · 9 Khuyến nghị · 10 Kết luận dễ hiểu. Lưu cả JSON có cấu trúc lẫn Markdown (`evidence/local/ai/reports`).

## 3. Vì sao nhanh hơn — số đo, không phải phỏng đoán

Nguyên nhân chậm đã đo trên báo cáo cũ (cùng 3 incident, model đã nạp sẵn):

| Nghi ngờ | Kết quả đo |
|---|---|
| Nạp model chậm | `load_duration` = 0 giây ở mọi lần gọi khi đã warm. **Không phải** nút thắt. |
| Gọi model quá nhiều | Luồng cũ gọi 4–6 lần/incident. 3 lần đầu chỉ để chọn công cụ (10–12 token), mỗi lần gửi lại toàn bộ ngữ cảnh 4,7k→9,8k ký tự. |
| Vòng sửa lỗi | Validator từ chối kết luận, buộc gọi lại cả báo cáo (5–20 giây mỗi lần). Incident đèn: 3 lần gọi đầy đủ, rồi vẫn rơi về fallback sau 37 giây. |
| Giải mã | Khoảng 39 token/giây. Báo cáo dài thì chậm: bản đầy đủ 10 mục do AI viết hết (489 token) mất 14,6 giây, chậm hơn cũ. |

Vì vậy thiết kế mới: Lớp A viết sẵn các phần dữ kiện bằng mã, AI chỉ viết 3 trường ngắn trong **một** lần gọi, và không retry.

### Kết quả đo trước/sau (cùng 3 incident, 3 lượt mỗi luồng, xen kẽ, model đã warm)

| Incident | Luồng cũ: trung vị (min–max) | Cũ: báo cáo AI hợp lệ | Luồng mới: trung vị (min–max) | Mới: báo cáo AI hợp lệ |
|---|---|---|---|---|
| ACL (110101) | 8,0 s (7,6–8,7) | 3/3 | 6,7 s (6,7–8,8) | 3/3 |
| Replay (110190) | 13,8 s (13,0–15,1) | 3/3 | 8,3 s (7,5–8,8) | 3/3 |
| Đèn PIR (110200) | 25,7 s (22,3–27,6) | **0/3** (cả 3 lượt rơi về fallback) | 7,3 s (6,9–8,7) | 3/3 |
| **Tất cả** | **13,8 s** | **6/9** | **7,5 s** | **9/9** |

- Khi dữ kiện không đổi, lần phân tích sau lấy từ cache: khoảng 0,5–0,8 giây (chỉ còn truy vấn Wazuh), không gọi mô hình.
- Case ACL đã gần tối ưu ở luồng cũ (8,0 s so với 6,7 s), nên mức cải thiện nhỏ. Cải thiện lớn nằm ở case đèn và replay, nơi luồng cũ gọi nhiều lần và phải sửa lỗi.
- **Điều cần hiểu đúng về "báo cáo AI hợp lệ" của luồng mới**: nghĩa là có ít nhất một trường do AI viết được chấp nhận. Ở 9 lượt cuối, **18/27 trường** do AI viết được chấp nhận (ACL 2/3, replay 3/3, đèn 1/3). Các trường bị loại đều được thay bằng văn bản mẫu có nhãn, và lý do bị loại được lưu (ví dụ `rule_id_is_not_evidence`, `physical_effect_not_verified`, `unverified_negative_claim`). Mô hình chạy temperature 0 và seed cố định, nên ba lượt lặp chỉ cho biết dao động thời gian, không phải dao động chất lượng.
- Chỉ đo một máy và một model (`qwen3:4b`). Thời gian không phải cam kết; GPU đang bận việc khác sẽ chậm hơn. Dữ liệu thô: `evidence/local/ai/benchmarks/*-fast-*.json` và `.local-deploy/ab-results.txt`.


## 4. Chọn provider (Ollama / OpenAI)

Cấu hình bằng biến môi trường (xem `ai-agent/ai_agent/providers.py`):

| Biến | Ý nghĩa |
|---|---|
| `AI_PROVIDER` | `ollama` (mặc định, chạy trong mạng nội bộ) hoặc `openai`. |
| `OPENAI_MODEL` | **Bắt buộc** khi dùng OpenAI. Không có tên model mặc định. |
| `OPENAI_API_KEY` hoặc `OPENAI_API_KEY_FILE` | Chỉ đọc ở backend (mặc định `infrastructure/secrets/openai_api_key`). Không đi vào frontend, log hay báo cáo. |
| `AI_TIMEOUT_SECONDS` | Mặc định 20 (OpenAI) / 60 (Ollama). |
| `AI_MAX_OUTPUT_TOKENS`, `AI_DAILY_TOKEN_LIMIT` | Giới hạn token mỗi lần gọi và mỗi ngày (mặc định 200.000 cho OpenAI). Quá hạn mức thì báo fallback, không gọi nữa. |
| `AI_FALLBACK_TO_LOCAL=1` | Nếu OpenAI lỗi thì thử một lần với Ollama và ghi nhãn rõ. Mặc định tắt. |
| `AI_ANALYSIS_MODE` | `fast` (mặc định) hoặc `agentic` (luồng cũ, nhiều lần gọi, giữ để so sánh). |
| `AI_REPORT_DETAIL` | `compact` (AI viết 3 trường; mặc định cho Ollama) hoặc `full` (AI viết 7 trường; mặc định cho OpenAI). |

`python scripts/ai_provider_check.py` in cấu hình (không in khóa) và, với OpenAI, liệt kê model mà khóa này **thật sự** dùng được (`GET /v1/models`).

Lưu ý về dữ liệu: khi bật OpenAI, chỉ có bản tóm tắt đã lọc (định danh băm, không log thô, không khóa) rời khỏi máy; mặc định `store=false`. Mặc định hệ thống không gửi gì ra ngoài.

- Cú pháp Responses API (`text.format` kiểu `json_schema`, `strict`) đã đối chiếu với tài liệu OpenAI. Các trang tài liệu hiện hành **không thống nhất tên model** (có GPT-5.6, GPT-6, GPT-6.1), nên tôi không ghi cứng model nào; hãy chọn từ danh sách của chính tài khoản.
- **NOT_RUN**: chưa gọi OpenAI thật vì không có khóa API. Provider được kiểm bằng máy chủ giả trên loopback (xem `tests/test_ai_fast.py`) để chắc request đúng dạng, timeout và lỗi được xử lý, khóa không lộ.

## 5. SOAR thực hiện những bước nào (trang `/soar`)

Mười bước, dựng từ nhật ký audit thật:

1. Cảnh báo bảo mật (Wazuh Indexer) → 2. Tạo incident (kiểm tra nhà sản xuất log, độ tươi, trùng lặp) → 3. Phân tích theo quy tắc (Lớp A) → 4. Phân tích AI (Lớp B) → 5. Thu bằng chứng chỉ-đọc (SOAR) → 6. Đề xuất phản hồi → 7. **Phê duyệt của người vận hành** → 8. Thực thi (SOAR) → 9. Xác minh kết quả → 10. Báo cáo & đóng hồ sơ.

- Trạng thái mỗi bước: Chờ, Đang chạy, Thành công, Thất bại, Bỏ qua, Chờ phê duyệt. Bước không có bằng chứng thì **không** hiện thành công; bước bị bỏ qua hiển thị lý do (ví dụ "hết hạn phê duyệt: cảnh báo đã quá 10 phút").
- Bấm một bước để xem: công việc, mục đích, thành phần thực thi, giờ bắt đầu/kết thúc, đầu vào/ra đã lọc, nguồn bằng chứng, hành động thực tế được gọi, kết quả, lỗi.
- **Timeline** là các dòng audit thật theo thứ tự thời gian. **Playbook Inspector** liệt kê 7 playbook với từng bước, hàm thực thi, điều kiện kích hoạt, bước cần phê duyệt và lịch sử chạy.
- Phân vai: **AI** phân tích và đề xuất · **Người vận hành** xem bằng chứng và duyệt hoặc từ chối · **SOAR** thực thi điều đã duyệt · **ESP32/Gateway** trả trạng thái để xác minh.

### Phê duyệt ở đâu

Nút "Phê duyệt…" và "Từ chối phản hồi…" ở mục D của trang `/soar` (và các nút cũ ở `/defender`). Cần nhập tên người vận hành và tick xác nhận. Phê duyệt chỉ bật khi engine báo đang chờ và đề xuất qua cổng chính sách (danh tính được phép, cảnh báo ≤ 10 phút cho ACL, ≤ 30 phút cho đèn).

- **Chặn trùng lặp**: token phê duyệt dùng một lần, hết hạn ≤ 10 phút, gắn với hash ACL hiện tại. Thực thi lần hai không chạm lại broker.
- **Từ chối** được ghi lại (`approval_rejected`, người quyết định, lý do, giờ) và là quyết định cuối: sau đó engine từ chối mọi phê duyệt cho incident đó.

## 6. Làm sao chứng minh hành động ảnh hưởng tới ESP32

Chuỗi xác minh 6 mức, mỗi mức chỉ "Đã xác nhận" khi nhật ký chứng minh:

1. Lệnh được yêu cầu — có bản ghi phê duyệt.
2. Broker chấp nhận — SOAR nhận PUBACK mã 0.
3. Gateway chuyển tới ESP32 — suy ra từ mức 4 (ghi rõ là suy ra).
4. **ESP32 báo đã thực thi** — Wazuh có `command_executed` của board cùng `command_id`.
5. Trạng thái mới được xác minh — trạng thái mới cùng boot báo `light_mode=auto`.
6. **Hiệu ứng vật lý** — chỉ khi người vận hành xác nhận bằng mắt. Trạng thái GPIO không phải bằng chứng vật lý.

Nếu ESP32 im lặng trong 20 giây, SOAR ghi `light_recovery_failed` và giao diện hiện **thất bại / chưa xác minh**, không hiện thành công. Thay đổi ACL được đánh dấu "Không áp dụng" cho ESP32, vì nó tác động broker.

## 6b. Kịch bản 4 — Dồn dập kết nối MQTT (SYN burst, 110170/110171) — thêm 13/11/2026

Thuần IDS (Suricata), không có tác động vật lý, không chặn IP. Builder `_network()` trong `ai-agent/ai_agent/investigation.py` chỉ CONFIRMED những gì chính alert Suricata mang: chữ ký (sid), IP nguồn (và có ghi rõ nếu là Docker NAT), cổng đích. Số gói thực tế, danh tính MQTT và việc broker có gián đoạn hay không luôn UNKNOWN kèm lý do — tầng mạng không có danh tính MQTT, alert chỉ xác nhận đạt ngưỡng. SOAR `collect_network_evidence` (có sẵn từ trước) chỉ đọc, chụp health snapshot; không bao giờ chặn IP. Attacker chạy `attacker/kali/attack.py netburst` (24 kết nối TCP, không gửi MQTT CONNECT). Test: `tests/test_network_scenario.py` (6/6 PASS).

## 7. Kịch bản trình diễn an toàn

1. Mở `/soar`. Chọn một sự cố; chỉ cho thấy bước nào đã chạy, bước nào bị bỏ qua và vì sao.
2. Bấm từng bước để chứng minh dữ liệu đến từ nhật ký.
3. Mở mục D: phân biệt "đề xuất của AI" với "hành động được thực thi", chỉ ra nút phê duyệt bị khóa khi cổng chính sách hết hạn.
4. Chỉ phần xác minh 6 mức của case đèn `0ae5e3ea…` (đã khôi phục thật với phê duyệt của analyst và người quan sát xác nhận) để cho thấy mức vật lý chỉ xuất hiện khi có xác nhận của người.
5. **Không** chạy tấn công hay phê duyệt giả để trình diễn. Muốn thấy luồng sống, người dùng tự chạy attacker trên Kali theo `docs/HANDOFF_NEXT_FLOW.md`.

## 8. Kết quả kiểm thử

| Bộ kiểm thử | Kết quả |
|---|---|
| `tests/test_ai_fast.py` (provider, Lớp A, bộ lọc bằng chứng, pipeline; mới) | **PASS** 35/35 |
| `tests/test_soar_runs.py` (lượt chạy, từ chối/phê duyệt, playbook, HTTP; mới) | **PASS** 22/22 |
| `tests/test_soar_view.js` (logic giao diện; mới) | **PASS** 10 ca |
| `tests/test_defender_workflow.js` (có sẵn) | **PASS** 14 ca |
| Hồi quy có chọn lọc: 16 file AI/SOAR/dashboard/collector/gateway, không dùng Docker hay thiết bị | **313 PASS, 3 FAIL** |
| FAIL `test_monitor_groups_same_batch_without_losing_alerts`, `test_monitor_deduplicates_alerts_and_never_auto_approves` | Có sẵn trước thay đổi này: fixture cố định `NOW` = 11/11/2026 16:00 UTC nay đã quá 24 giờ nên engine từ chối `stale_or_future_alert`. Lỗi xảy ra trong `engine.ingest`, chưa tới mã đã sửa. Chưa chạy trên bản gốc để đối chiếu vì không có Git. |
| FAIL `test_thonny_bundle_contains_only_runtime_and_preserves_bytes` | Có sẵn: `esp32/web_ui.py` khác `deployment/thonny/web_ui.py`. |
| Kiểm tra trình duyệt thủ công (`/soar`, `/defender`) | **PASS**: dữ liệu thật hiển thị, không lỗi JS. Console có 1 lỗi CSP của `style.css` có sẵn (hình mũi tên ô chọn). |
| Gọi OpenAI thật | **NOT_RUN** (không có khóa API) |
| Phê duyệt/thực thi thật trên broker hoặc ESP32 từ giao diện mới | **NOT_RUN** (sẽ đổi hệ thống thật; cần bạn phê duyệt) |
| `pytest` toàn bộ | **NOT_RUN** (tài liệu bàn giao cấm: một số bài cũ tự bật simulator và dựng lại broker) |

Chạy lại: `.venv\Scripts\python.exe -m pytest tests/test_ai_fast.py tests/test_soar_runs.py -q` và `node tests/test_soar_view.js`.

## 9. Rủi ro và giới hạn còn lại

- Mô hình 4B hay viết sai theo kiểu quy kết hoặc khẳng định phủ định. Bộ lọc bắt được các mẫu đã biết; chưa có bảo đảm cho mọi câu. Người phân tích vẫn phải đối chiếu bằng chứng, và nhãn nguồn trên từng mục giúp việc đó.
- Với Ollama chế độ `compact`, thường chỉ 1–3 trường do AI viết là được chấp nhận; phần còn lại là văn bản mẫu có nhãn. Chế độ `full` hoặc model mạnh hơn (OpenAI) sẽ cho nhiều nội dung AI hơn nhưng chưa được kiểm chứng ở đây.
- Mức 3 (Gateway chuyển tiếp) của chuỗi xác minh đèn là suy ra từ mức 4, không phải bản ghi riêng.
- Báo cáo cũ không có sự kiện vòng đời; các bước "phân tích" hiện ghi chú "trước khi bật ghi nhận".
- Luồng `agentic` cũ vẫn còn (`--mode agentic`) để so sánh; nó chậm hơn và dễ rơi về fallback.
