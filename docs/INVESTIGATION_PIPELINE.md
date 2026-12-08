# Chuỗi điều tra: thu thập, liên kết và cung cấp bằng chứng cho AI (SC01 / rule 110101)

Cập nhật 13/11/2026. Điều tra bắt đầu từ incident `ff937282` và sửa đúng tầng làm mất thông tin, không chỉ sửa prompt.

## 1. Vì sao báo cáo cũ chỉ có tài khoản và topic

Truy ngược từng tầng bằng dữ liệu thật:

| Tầng | Có thông tin không | Bằng chứng |
|---|---|---|
| Mosquitto ghi log | **Có đủ**: IP:port nguồn, giao thức, keepalive, mã PUBACK 135, kích thước, giờ ngắt kết nối | `broker.log` (log thô) |
| Wazuh thu log | Có đọc `/broker/broker.log` nhưng **không rule nào khớp** nên không thành cảnh báo; `logall=no`, archives tắt, nên dòng thô không được index | `ossec.conf`, `filebeat.yml` |
| **Collector chuẩn hóa** | **Mất thông tin ở đây**: `collector/broker.py` chỉ giữ `actor_id` và `topic` | tài liệu Wazuh chỉ có hai trường đó |
| Decoder Wazuh | Không làm mất gì: decoder `json` đã index mọi trường nhận được | `decoder: json`, `full_log` đầy đủ |
| Backend/AI | Chỉ nhận trường có trong tài liệu Wazuh | context cũ chỉ có actor + topic |

Nguyên nhân gốc: **Collector** loại bỏ trường phiên; kèm theo đó Wazuh không lưu log thô. Không phải lỗi của AI hay prompt.

## 2. Cách liên kết sự kiện (không dựa vào giờ)

Tài liệu Wazuh mang `broker_file_id` (device:inode) và `broker_offset` (vị trí byte của dòng gốc) do chính Collector ghi. Backend đọc lại đúng dòng đó trong `broker.log` (chỉ đọc, qua lệnh `docker exec` cố định) và:

1. Kiểm chứng **hash SHA-256 của dòng đọc lại trùng từng byte** với `raw_sha256` Wazuh đã index. Với `ff937282`: `db13cfc6…70b16f80`, trùng khớp.
2. Dựng phiên theo **client id và thứ tự dòng log**. Với `use_username_as_clientid` mỗi client id chỉ có một phiên sống, nên việc gán là chính xác, không phải đoán theo thời gian.
3. Chỉ khi topic, client và hash đều khớp thì liên kết mới được dùng. Nếu lệch, toàn bộ dữ liệu broker bị loại và hồ sơ ghi `broker_line_does_not_match_alert`.

Mã: `collector/brokerlog.py` (bộ phân tích dùng chung), `soar/broker_log.py` + `DockerBroker.read_log_window` (đọc), `ai-agent/ai_agent/investigation.py` (liên kết và schema).

## 3. Schema hồ sơ điều tra

Mỗi trường có `value`, `status`, `sources`, `note`. Trạng thái:
- **CONFIRMED**: một bản ghi đáng tin nêu trực tiếp (kèm nguồn).
- **INFERRED**: suy ra từ dữ kiện đã xác nhận cộng một quy tắc nêu rõ, hoặc từ việc vắng mặt sự kiện.
- **UNKNOWN**: không có bằng chứng. Kèm `cause` (tầng làm mất) và hướng khắc phục.

Các nhóm trường: Source IP (trực tiếp tại broker / nguồn gốc), Username, Client ID (broker gán / máy gửi tự đặt), Action (CONNECT/PUBLISH/SUBSCRIBE), Target Topic, Payload Summary, ACL Decision, Evidence References, Timeline, Device Impact. Quy tắc: không điền giá trị cho trường UNKNOWN; trường CONFIRMED bắt buộc có nguồn (có test).

## 4. Kết quả thực tế cho incident `ff937282`

| Trường | Giá trị | Trạng thái | Nguồn / lý do |
|---|---|---|---|
| Username | `lab-denied-test` | CONFIRMED | log broker + Wazuh |
| IP nguồn **trực tiếp** tại broker | `172.20.0.1:60518` (cổng 8883) | CONFIRMED | log broker. Đây là **gateway mạng Docker (NAT)**, không phải máy gửi |
| IP máy gửi **gốc** | chưa biết | UNKNOWN | `docker_nat_hides_origin`: Docker chuyển tiếp cổng nên broker chỉ thấy gateway |
| Client ID do broker gán | `lab-denied-test` | CONFIRMED | log broker |
| Client ID do máy gửi tự đặt | chưa biết | UNKNOWN | `broker_overrides_client_id`: broker ghi đè bằng username và không ghi cái gốc |
| Hành động | CONNECT (MQTT 5, clean start, keepalive 20 s, CONNACK 0), 3 PUBLISH, 0 SUBSCRIBE, rồi DISCONNECT | CONFIRMED | log broker, phiên đầy đủ |
| Topic đích | `lab/requests/node-red/esp32-s3-01` | CONFIRMED | log broker + Wazuh khớp |
| Thiết bị đích | `esp32-s3-01` | INFERRED | suy từ cấu trúc topic |
| Kích thước / QoS | 116 byte / QoS 1 | CONFIRMED | log broker |
| Nội dung thông điệp, ý định điều khiển cụ thể | chưa biết | UNKNOWN | `payload_not_logged`: Mosquitto không ghi payload, TLS che khỏi Suricata, thông điệp bị từ chối nên không tới Gateway/Collector |
| Quyết định ACL | DENIED, PUBACK 135 "Not authorized" | CONFIRMED | log broker + Wazuh rule 110101 |
| Quy tắc ACL liên quan | tài khoản chỉ được ghi `lab/test/lab-denied-test/events`, không quy tắc nào khớp topic | INFERRED | ACL **hiện tại** (không phải ảnh chụp lúc xảy ra) |
| Thông điệp có tới Gateway/ESP32 | **Không** | CONFIRMED | không có dòng "Sending PUBLISH" cho topic trong cả phiên (phiên đầy đủ) |
| ESP32 thực thi lệnh trong phiên | không thấy | INFERRED | Wazuh không có `command_executed` trong khoảng thời gian của phiên; vắng mặt không phải bằng chứng tuyệt đối |
| Tác động vật lý | chưa biết | UNKNOWN | cần người quan sát |

Tóm tắt do mã tạo, AI dùng lại: *Tài khoản `lab-denied-test` đăng nhập vào broker từ địa chỉ `172.20.0.1:60518` mà broker nhìn thấy trực tiếp (gateway mạng Docker, không phải máy gửi) rồi gửi 3 lệnh PUBLISH (116 byte mỗi lệnh) tới topic `lab/requests/node-red/esp32-s3-01`. Broker từ chối (PUBACK 135) vì ACL của tài khoản chỉ cho ghi vào `lab/test/lab-denied-test/events`. Không có dòng log nào cho thấy lệnh được chuyển cho Gateway hay ESP32. Chưa biết: nội dung thông điệp, IP máy gửi gốc, client id do máy gửi tự đặt, tác động vật lý.*

## 5. AI và đề xuất SOAR

- AI nhận mục `dieu_tra` với từng dữ kiện gắn nhãn `[CONFIRMED]`/`[INFERRED]`/`[UNKNOWN]` và được yêu cầu nêu ai làm gì, từ đâu, nhằm vào đâu, hệ thống phản ứng thế nào, ảnh hưởng gì. Bộ lọc mới chặn: IP không kèm ngữ cảnh "broker nhìn thấy trực tiếp", IP gateway Docker bị gọi là máy tấn công, "máy tấn công", IP bịa. Khóa cache tự đổi khi prompt đổi.
- **Không đề xuất chặn khi ACL đã chặn thành công.** `contain_identity` chỉ được đưa ra khi có lý do: thông điệp bị chuyển cho client khác (ACL không chặn), ACL hiện tại lại cho phép topic đó, từ chối lặp từ 10 lần trong một phiên, hoặc thăm dò từ 3 topic được bảo vệ trở lên. Với SC01 không có lý do nào, nên lựa chọn này không xuất hiện trong lựa chọn của AI và đề xuất ghi `acl_already_blocked_no_additional_reason`.

## 6. Sửa gốc tại Collector (chờ phê duyệt triển khai)

`collector/main.py`, `collector/broker.py`, `collector/brokerlog.py`: Collector theo dõi phiên từ mọi dòng log và gắn vào mỗi sự kiện `mqtt_publish_denied` các trường `source_ip`, `source_port`, `listener_port`, `mqtt_protocol`, `keepalive`, `clean_start`, `session_started_at`, `mqtt_action`, `qos`, `mid`, `payload_bytes`, `source_ip_kind`. Các trường cũ mà rule 110101 dùng giữ nguyên. Đã tái tạo ngoại tuyến trên log thật: cả 3 sự kiện ra đủ trường.

Cân nhắc theo yêu cầu 11:
- **Không đổi cấu hình Mosquitto hay Wazuh.** Mosquitto đã ghi đủ (`log_type all`, `connection_messages`). Không bật `logall` hay archives của Wazuh: sẽ index mọi dòng PING/PUBLISH của ESP32 (log thô hiện khoảng 3–4 MB mỗi ngày, chưa kể nhân bản trong Indexer) mà không cần thiết.
- **Dung lượng**: thêm khoảng 250 byte cho mỗi sự kiện từ chối, không đáng kể. Trạng thái phiên lưu tối đa 64 mục trong volume của Collector.
- **Bảo mật dữ liệu**: không ghi nội dung thông điệp. IP là địa chỉ nội bộ lab. Giá trị đi qua kiểm tra định dạng trước khi vào AI.
- **Triển khai**: bind-mount 3 file (`.local-deploy/collector-sessions.override.yml`), chỉ khởi động lại container `collector` vài giây, không build lại, không đụng volume. Chưa áp dụng.

Cho tới khi triển khai, hồ sơ điều tra lấy dữ liệu bằng cách đọc lại log Mosquitto qua `file_id:offset`. Cách này phụ thuộc log chưa xoay vòng (kích thước mỗi file 5 MB, giữ 2 file cũ); khi log đã xoay mất thì các trường tương ứng chuyển về UNKNOWN với nguyên nhân `broker_log_file_rotated_out_or_unknown`.

## 7. Kiểm thử

- `tests/test_broker_correlation.py`: 35 test PASS. Dùng **các dòng log thật** của sự cố làm fixture; các biến thể (đã giao tới Gateway, phiên còn mở, trùng client id, IPv6, hash lệch, thiếu log) được ghi nhãn SYNTHETIC.
- Hồi quy có chọn lọc 17 file: 348 PASS, 3 FAIL có sẵn từ trước (2 test monitor dùng mốc giờ cố định đã quá hạn, 1 test bộ nạp Thonny).
- **NOT_RUN**: triển khai Collector mới và chạy lại SC01 từ Kali để thấy trường phiên trong chính tài liệu Wazuh (cần phê duyệt triển khai). Chưa áp dụng điều tra này cho rule 110190 và 110200.

## 8. Giới hạn còn lại

- IP máy gửi gốc vẫn **không biết** được ở lớp broker. Muốn có phải ghi log ở lớp host (ví dụ chụp kết nối cổng 8883 trên Windows) hoặc chạy broker không qua NAT: thay đổi hạ tầng, cần phê duyệt.
- Nội dung thông điệp **không thể** lấy với kiến trúc hiện tại (xem bảng ở trên). Phải thêm plugin hoặc proxy MQTT ghi payload, có ảnh hưởng quyền riêng tư và dung lượng.
- Quy tắc ACL là ảnh chụp hiện tại; chưa chứng minh ACL không đổi từ lúc sự kiện.
- File log Mosquitto xoay vòng: điều tra ngược cho sự cố rất cũ sẽ mất trường broker.

---

## 9. Cập nhật 13/11/2026: mở rộng cho cả ba kịch bản + leo quyền

Hồ sơ điều tra và các mức hỗ trợ nay áp dụng cho mọi kịch bản, không chỉ 110101:

| Mức hỗ trợ | 110101 ACL | 110190 Replay | 110200 Đèn/PIR | 110140 Leo quyền |
|---|---|---|---|---|
| AI ra báo cáo mô hình thật | Có | Có | Có | Có |
| Tự động phân tích (monitor) | Có | Có | Có | **Có** (thêm vào `ANALYZE_RULES`) |
| Khung đề xuất SOAR riêng | Có | Có | Có | **Có** (thêm vào `SCENARIO_ADVICE`) |
| Hồ sơ điều tra chi tiết | Có | **Có** | **Có** | **Có** |

Mỗi kịch bản có bộ dựng riêng trong `ai-agent/ai_agent/investigation.py`, cùng chung một schema `display_rows` (nhãn · giá trị · CONFIRMED/INFERRED/UNKNOWN · nguồn/ghi chú). Giao diện `/defender` và `/soar` vẽ chung từ `display_rows` nên không phụ thuộc kịch bản.

- **110190 (replay):** nối theo `command_id` (correlation_id), không theo thời gian: lệnh đầu được chuyển tiếp, bản lặp bị Gateway từ chối, số lần ESP32 thực thi. **Không** đề xuất khóa `node-red` (tài khoản dịch vụ).
- **110200 (đèn):** baseline AUTO + hai quan sát MANUAL/motion/đèn tắt + khoảng cách; trạng thái là mức phần mềm; tác động vật lý chỉ CONFIRMED khi người vận hành xác nhận.
- **110140 (leo quyền confused-deputy):** caller gốc (physical01-tester, chỉ được quyền quạt), dịch vụ chuyển tiếp (physical01-gateway), hành động yêu cầu (set_light), chế độ gateway (fixture), xác nhận vượt quyền từ chính rule, ESP32 thực thi lệnh đèn (nối theo correlation_id). Đề xuất hạn chế **caller gốc**, không phải gateway, và cần vá gateway (bật kiểm quyền caller).

**Honest về bằng chứng cũ:** incident 110140 cũ có tài liệu Wazuh đã xoay vòng khỏi index, nên các trường lấy từ payload cảnh báo (dịch vụ chuyển tiếp, hành động, chế độ) hiện UNKNOWN; "có phải vượt quyền" vẫn CONFIRMED vì suy từ chính rule. Chạy một lượt 110140 mới (theo `gateway-escalation-runbook.md`) sẽ cho các trường đó CONFIRMED.

Test: `tests/test_broker_correlation.py` (42 test, gồm replay/đèn/leo quyền) dùng payload mô phỏng đúng dạng thật của lab.

---

## 10. Cập nhật: Kịch bản 2 bản endpoint lộ (SC-REPLAY-01, rule 110150)

Nay hỗ trợ đầy đủ cả hai bản replay:

| | 110190 (Gateway đã vá) | 110150 (endpoint lộ, Gateway lỗ hổng) |
|---|---|---|
| AI phân tích + hồ sơ điều tra | Có | **Có (khung điều tra replay riêng)** |
| Tự động phân tích | Có | Có |
| Khung đề xuất SOAR | Có | Có |
| SOAR thu bằng chứng (chỉ đọc) | Có (`verify_replay_protection`) | **Có (`soar/replay_response.py`)** |

**Hồ sơ điều tra 110150** (`_replay_gateway` trong `investigation.py`) nêu: caller gốc (physical01-tester), dịch vụ chuyển tiếp, gói bị phát lại (original_request_id), chế độ chống phát lại của Gateway (off=lỗ hổng / on=đã vá), gateway có đúc nonce mới không, kết quả phát lại (THÀNH CÔNG = thiết bị thực thi lại / BỊ CHẶN), ESP32 thực thi lại hay không, và tác động vật lý (chỉ CONFIRMED khi người quan sát). Việc attacker lấy gói qua endpoint `/diag/replay-capture` được ghi là INFERRED vì gọi HTTP đó **nằm ngoài SIEM**, không có bản ghi Wazuh.

**Thu bằng chứng SOAR 110150** (`soar/replay_response.py`, chỉ đọc): nối theo `original_request_id`, đếm `replay_attempt_detected` + `fan_command_executed`, kết luận `replay_re_executed_vulnerable_gateway` hoặc `replay_rejected_gateway_preserved_nonce`. **Không** chặn/vá; khuyến nghị bản vá = Gateway giữ nonce gốc. Nếu cần hạn chế danh tính kẻ tấn công (physical01-tester) thì đi đường phê duyệt bình thường.

**Kiểm chứng:** 6 test trong `tests/test_replay_scenario.py` (collector + điều tra + đề xuất) dùng payload mô phỏng đúng dạng `build_replay_event`. **NOT_RUN:** chưa chạy trên incident 110150 thật vì chưa có trong DB và kịch bản cần board nạp `lab_physical01.py`/`arm_now.py` + áp ACL gateway + chạy gateway lỗ hổng (các bước chạm phần cứng/broker, cần phê duyệt).
