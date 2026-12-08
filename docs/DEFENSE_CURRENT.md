# Phòng thủ hiện tại — Kali là máy tấn công riêng

ESP32 giữ chương trình Smart Home đã nạp. Không nạp module lab, không tạo dữ liệu tấn công trên vi xử lý. Script tấn công chỉ chạy từ Kali do người vận hành khởi động. Windows/Docker không chạy thay các lượt tấn công đó.

## Ba kịch bản và điểm thực thi

| Kịch bản | Phát hiện thực tế | Agent điều tra | SOAR có thể thực hiện |
|---|---|---|---|
| Vượt quyền MQTT | Broker từ chối publish; Collector đọc log broker → Wazuh `110101` | Đối chiếu danh tính do broker xác thực, topic, lịch sử và khả năng cấu hình sai | Đọc ACL hiện tại, tương quan các lần từ chối, lưu bằng chứng/audit. Hạn chế tài khoản lab chỉ khi có đề xuất hợp lệ, đúng danh tính, incident còn hạn và phê duyệt một lần; có restore ACL |
| Replay lệnh ứng dụng | Gateway vận hành giữ `command_id` và từ chối mã đã thấy → Wazuh `110190` | Truy vấn Wazuh, tính số event theo cùng correlation ID; phân biệt enqueue, thực thi và từ chối trùng | `verify_replay_protection`: đối chiếu tài liệu Wazuh cùng mã lệnh/cửa sổ, đếm event nguồn duy nhất và lưu audit. Không tự khóa tài khoản dịch vụ node-red |
| Bảo vệ đèn PIR | Phiên AUTO đã bật + baseline thật + hai trạng thái manual/motion/đèn OFF → Wazuh `110200` | Đối chiếu lịch sử trạng thái và lệnh trong SIEM; phân biệt chính sách với ý đồ, đề xuất khôi phục khi đủ bằng chứng | Kiểm chứng lại document gốc; sau đề xuất Agent và người duyệt, cài hold cho lệnh đèn qua Gateway rồi khôi phục AUTO; xác nhận qua Wazuh, người quan sát xác nhận đèn thật. Chưa khóa HTTP |

Broker/gateway là nơi thực thi bảo vệ gốc. SOAR không nhận công của broker khi broker tự từ chối. Thu bằng chứng là tác vụ điều tra có audit; không được hiển thị thành đã cô lập.

Chi tiết kịch bản 3: [SC03_PIR_LIGHT.md](SC03_PIR_LIGHT.md). Burst mạng đã bỏ khỏi ba bài chính; alert IDS cũ giữ trong lịch sử.

## Agent triển khai bằng mã, không dùng kết luận viết sẵn

Mã chính: `ai-agent/ai_agent/agent.py`, `wazuh_tools.py`, `reasoning.py`.

- Mô hình chọn công cụ và thời điểm kết thúc qua vòng lặp có ngân sách. Công cụ incident trả gói bằng chứng gồm alert, rule và snapshot hoạt động; đọc gói này và ít nhất một truy vấn Wazuh trực tiếp là điều kiện bằng chứng; không quy định thứ tự điều tra hoặc câu kết luận.
- Công cụ đọc Wazuh bị giới hạn bởi thiết bị/IP nguồn đã xác minh và cửa sổ 30/120/300 giây. Không cho mô hình gửi câu truy vấn tùy ý, chọn endpoint, đọc file hay chạy shell.
- Kết quả có index, document ID, tham chiếu, giới hạn mẫu và số đếm theo loại/correlation ID. Tách số alert khỏi số event nguồn duy nhất; không gán điểm rủi ro hoặc xác suất giả.
- Mô hình tự viết kết luận, giả thuyết, điều chưa rõ và đề xuất. Rule mô tả điều kiện phát hiện, không xác nhận ý đồ. Danh mục adapter mô tả khả năng SOAR, không bắt mô hình chọn hành động.
- Kiểm tra schema, tham chiếu và các quy kết vượt bằng chứng. Với một số lỗi kết luận, mô hình có tối đa hai lượt tự sửa; không thay câu trả lời bằng văn bản viết sẵn.
- Lưu trace công cụ, phạm vi truy vấn, bằng chứng đã đọc, số lần truy vấn live, thời gian phân tích và các lần bị yêu cầu sửa. Fallback được ghi rõ, không được dùng để tự kích hoạt phản hồi từ Agent.
- Phần diễn giải xác định từ rule được đặt riêng trong `rule_based_reference`, không hiển thị như suy luận của mô hình.

SOAR kiểm tra lại báo cáo và alert gốc trước khi làm tác vụ đọc do Agent đề xuất. Các đề xuất chưa có adapter đi tới analyst; không ghi là đã thực thi. Thay đổi ACL vẫn qua phê duyệt độc lập. Mô hình không có công cụ phê duyệt hoặc thực thi.

## Log và rule mới

`collector/gateway.py` ghi NDJSON thật tại `evidence/local/gateway/events.ndjson`, mount `/audit` trong gateway, mount read-only `/gateway` trong Wazuh manager. Nội dung chỉ gồm trường cho phép và hash request, không ghi payload thô hoặc mật khẩu.

| Rule | Ý nghĩa |
|---|---|
| `110190` | Từ chối mã lệnh trùng, chưa xác nhận số lần thiết bị thực thi |
| `110191` | Từ chối request hết hạn/sai định dạng/vượt chính sách; chưa quy kết tấn công |
| `110192` | Publish được xếp hàng thành công; chưa phải thiết bị đã thực thi |
| `110193` | Gateway kết nối broker thật; sự kiện vận hành để xác minh pipeline |
| `110194` | Không xếp hàng được lệnh; không ghi thành forward thành công |
| `110195` | Loại fixture replay khỏi alert live |
| `110107` | SC03: cảnh báo khi audit Gateway từ chối lệnh `plug-01` với `reason=rate_limited`; nguồn Wazuh `/gateway/events.ndjson` |

Overlay: `infrastructure/compose.gateway-audit.yml`, `compose.gateway-siem.yml`. `scripts/prepare_defense.py` bổ sung nguồn log theo cách idempotent, sao lưu cấu hình trước thay đổi và giữ dữ liệu hiện có.

## Vận hành

Từ thư mục dự án trên ổ D:

```powershell
& .\.local-deploy\Start-Full.ps1
& .\.venv\Scripts\python.exe scripts/check_defense_readiness.py
```

Khi đang sửa UI Smart Home riêng theo xác nhận của người vận hành, có thể chạy kiểm tra phòng thủ bằng `scripts/check_defense_readiness.py --allow-ui-worktree-change`. Cờ này ghi rõ ngoại lệ UI, vẫn kiểm tra ba file điều khiển và telemetry; không đồng bộ hoặc nạp bất kỳ file nào. Kiểm tra đồng bộ toàn bộ bộ nạp mặc định vẫn nghiêm ngặt.

Launcher cần Docker CLI trong PATH và context `desktop-linux`; script Start-Full đã thiết lập cho máy này. `GATEWAY_AUDIT_DIR` trỏ tới thư mục gateway bên trên. Không in Compose đã render vì có cấu hình bí mật.

- Tổng quan: http://127.0.0.1:8765/
- Agent/SOAR: http://127.0.0.1:8765/defender
- Wazuh: https://127.0.0.1:8443/
- Smart Home thật: http://192.168.1.35/ (kiểm tra lại địa chỉ khi đổi Wi-Fi).

Monitor đọc Wazuh theo chu kỳ 10 giây, chống trùng incident và phân tích nền riêng. Alert cùng rule/phạm vi đã xác minh trong một lượt đồng bộ được gom một lượt phân tích; từng alert/incident vẫn giữ riêng và có audit chỉ tới case đại diện. Có thể phân tích riêng bằng tay. Mô hình mặc định hiện là qwen3:4b local; mô hình 1.7B cũ được giữ để đối chiếu, không tự dùng thay 4B. Trên web chọn đúng case để xem báo cáo, truy vấn live và mục **SOAR đã thực hiện**. Nút kiểm chứng bằng chứng chạy playbook chỉ đọc. Đóng điều tra cần analyst xác nhận và đã có audit hoàn tất thu bằng chứng; không tuyên bố phục hồi vật lý.

Có thể chạy riêng tác vụ đọc cho incident đã có:

```powershell
& .\.venv\Scripts\python.exe scripts/collect_defense_evidence.py INCIDENT_ID
```

Cờ `--from-agent` yêu cầu báo cáo mô hình hợp lệ, truy vấn live, trích dẫn alert chính và đề xuất khớp adapter. Cờ này không cấp quyền thay đổi ACL.

## Điều kiện kiểm chứng

Mỗi lượt Kali cần thời gian UTC và command ID nếu có; giữ riêng kết quả attacker và document ID phía defender. Đối chứng dưới ngưỡng phải được ghi riêng. Logtest, kiểm thử Python và broker sandbox không được tính là một lượt tấn công live.

Replay hiện kiểm tra request có tuổi tối đa 15 giây, cache 128 ID trong vòng đời gateway và guard riêng trên board. Không gọi đó là chống replay bền vững qua mọi tình huống restart. Kịch bản dùng tài khoản node-red được cấp riêng cho lab, không phải bẻ TLS. Lần đầu gửi lệnh có thể tác động đầu ra theo lệnh đã chọn; không tự chạy từ Windows.

Suricata đang quan sát interface broker, không giải mã MQTT TLS hoặc tự thấy HTTP trực tiếp của ESP32. Kết nối vượt ngưỡng chưa chứng minh DoS. Trạng thái GPIO/container không thay quan sát vật lý. Chất lượng mô hình phải đánh giá từng báo cáo; không cam kết độ chính xác tuyệt đối.

Kết quả triển khai và kiểm thử thực tế được lưu trong `.local-deploy/validation/defense/`; dữ liệu đó riêng theo máy và được gitignore. Các lượt tấn công Kali mới vẫn **NOT_RUN** cho đến khi người vận hành chạy và đối chiếu đủ bằng chứng.
