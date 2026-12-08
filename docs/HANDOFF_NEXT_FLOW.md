# Trình tự tiếp tục flow cho người nhận

Đọc `../START_HERE_CURRENT.md` trước. Đây là hướng dẫn thao tác có điều kiện, không phải script tự động tấn công/phê duyệt.

## 1. Kiểm tra môi trường

Trên máy hiện tại, ưu tiên tiếp tục thư mục gốc đang chạy. Gói `PROJECT` là bản sao bàn giao, không bật song song cùng port/volume với thư mục gốc.

```powershell
docker --context desktop-linux version
docker --context desktop-linux ps
Get-NetIPAddress -AddressFamily IPv4
```

Đối chiếu `.local-deploy/deployment.json` và bind MQTT với IP Wi-Fi thật. Chứng chỉ MQTT dùng tên `iot-broker.lab`, không tắt TLS verification để chữa sai IP. Kali `/etc/hosts` phải ánh xạ đúng IP hiện tại; `config.private.json` trong gói Kali cũng cần đúng host. Đổi Wi-Fi không tự chứng minh ESP32 đã dùng broker IP mới.

Kiểm tra board trong Thonny bằng cổng COM Windows đang thấy; chỉ mở/read log, không upload/reset firmware tự động. Yêu cầu user xác nhận PIR/đèn AUTO baseline trước khi có tấn công mới. Điểm này hiện **NOT_RUN** vì thiết bị chưa có telemetry mới.

## 2. Chạy hệ thống

- Docker configs: `infrastructure/docker-compose.yml`, `compose.collector.yml`, `compose.esp32.yml`, `compose.integrity.yml`, `compose.gateway-audit.yml`, `.local-deploy/core.override.yml`.
- Sensor: `infrastructure/compose.sensor.yml`, phải đặt `BROKER_CONTAINER_ID` bằng container broker hiện tại rồi kiểm `scripts/ensure_sensor_namespace.py --repair`.
- SIEM: `infrastructure/wazuh/local/compose.yml`, `infrastructure/compose.gateway-siem.yml`, `.local-deploy/siem.override.yml`.
- AI: `infrastructure/compose.ai.yml`, `.local-deploy/ai.override.yml`, sau đó `scripts/warm_agent_model.py`. Không kết luận ready chỉ vì container Running.
- Dashboard/monitor: `.venv\Scripts\python.exe scripts/demo_dashboard.py`; bind loopback8765. Không mở nhiều tiến trình trùng port.
- `.local-deploy/Start-Full.ps1` tổng hợp các bước, nhưng cần kiểm tra đường dẫn máy/IP/Python trước khi chạy bản sao trên máy khác.

Python: tạo lại venv nếu chuyển máy; dùng `python-installed.txt` của gói làm danh sách dependency tại thời điểm bàn giao. Có requirements theo thành phần trong collector, tests, scripts, attacker/kali. Không sao chép venv cũ sang máy khác và coi nó portable.

## 3. Test SC01 — quyền MQTT

1. User mở Kali, venv và gói `attacker/kali` đã có config riêng; không dùng credential admin.
2. User chạy `python attack.py acl --execute | tee kali-acl-NEW.jsonl`.
3. Lưu run_id, thời gian UTC và PUBACK. Kỳ vọng135; không có tác động phần cứng từ publish bị broker từ chối.
4. Wazuh chọn Last24hours/đúng timezone, lọc `rule.id:110101`; mở document gốc, kiểm actor/topic/timestamp.
5. Chọn đúng incident trên Defender, chờ Agent tự phân tích hoặc bấm Phân tích AI. Phải có `backend=ollama_agent`, evidence refs và truy vấn Wazuh live. Fallback không đạt bước AI.
6. SOAR review_acl chỉ kiểm chứng. Nếu cần hạn chế danh tính bổ sung, phải có mục tiêu được server xác minh, còn hạn và user duyệt. Đã bị ACL chặn không đồng nghĩa SOAR đã thay ACL.

## 4. Test SC02 — replay

1. User kiểm tra giờ Kali đúng, rồi chạy `python attack.py replay --execute | tee kali-replay-NEW.jsonl` theo README attacker. Không dùng `--on` khi chưa thống nhất tác động quạt.
2. Theo một command_id xuyên chuỗi. Phân biệt yêu cầu lần đầu được chấp nhận với lần trùng bị từ chối.
3. Wazuh `rule.id:110190`; kiểm Gateway reject, command_forward_enqueued, command_executed cùng correlation_id. Số log tổng không phải số lần thực thi vật lý.
4. Agent tự truy vấn và giải thích khả năng retry/replay, không suy đoán người thật từ actor node-red.
5. SOAR kiểm chứng chống replay, ghi audit kết quả chỉ đọc. Không gọi đây là thao tác khóa IP hoặc cô lập thiết bị.

## 5. Test SC03 — phần cứng đèn/PIR, chỉ ở phiên mới được phép

Case4fc988e1 chưa được user duyệt khôi phục; **không chạy recover cho case đó**.

1. Kết nối board thật và xác minh AUTO bằng Wazuh mới + quan sát đèn bật/tắt khi qua PIR.
2. Sau khi người vận hành đồng ý phiên thử mới, CLI hỗ trợ `scripts/light_defense.py arm --approve --operator TEN --baseline-observed`. Chỉ dùng cờ baseline-observed khi người quan sát thực sự đã xác nhận.
3. User Kali chạy `python attack.py light --execute | tee kali-light-NEW.jsonl` rồi đi trước PIR. Không nháy relay liên tục hoặc tự tăng tải.
4. Lưu bằng chứng MANUAL + motion + OFF của đúng boot/device, hai timestamp; Wazuh110200 là phát hiện của phiên hợp lệ. Xác nhận tác động đèn vật lý là lời người quan sát, không suy ra từ GPIO.
5. Agent đọc Wazuh và đề xuất riêng. Có thể chỉ đề xuất điều tra; không ép đề xuất restore để đẹp demo.
6. Chỉ nếu user duyệt cho **case mới**, SOAR mới được khôi phục. CLI recover yêu cầu incident, operator, approve; đường theo Agent phải có đề xuất restore hợp lệ. Nếu analyst quyết định riêng, dùng lý do analyst rõ ràng và ghi nhãn không phải AI đề xuất. Không tự thêm cờ override khi AI không đề xuất.
7. Kiểm hold ở Gateway chỉ chặn lệnh MQTT đổi đèn, không khóa quạt/cử chỉ hoặc HTTP trực tiếp. Wazuh phải xác nhận AUTO sau phản hồi.
8. User chạy lại script trên Kali, xác minh yêu cầu bị hạn chế, quan sát PIR/đèn hoạt động lại; chỉ sau quan sát mới ghi confirm-physical. Gỡ hold/kết thúc phiên là thao tác riêng cần người vận hành quyết định.

Giao diện đã cắt các nút phiên đèn theo yêu cầu user; backend CLI còn để người vận hành tiếp tục có kiểm soát, không được tự bỏ approval vì UI không có nút.

## 6. Bằng chứng phải bàn giao sau mỗi lần

| Tầng | Bằng chứng tối thiểu |
|---|---|
| Attacker | JSONL gốc Kali, UTC, run_id, command_id và broker response |
| IDS | EVE SID/timestamp/IP quan sát nếu kịch bản có dấu hiệu mạng; ghi không áp dụng nếu không quan sát được |
| SIEM | Wazuh index + document_id + rule + nguồn log + timestamp |
| Agent | JSON/Markdown thực tế, model digest, công cụ được chọn, thời gian, backend và fallback |
| SOAR | Incident + approval basis + audit/action + kết quả kiểm chứng, không dùng audit đọc làm bằng chứng chặn |
| Thiết bị | State mới và xác nhận người quan sát riêng; không gọi GPIO là cảm biến phản hồi |

Giữ file fail/fallback; không xóa log để biểu đồ đẹp. Không trộn hồ sơ cũ vào thành công của lần mới.

## 7. Prompt chuyển cho AI tiếp theo

> Đọc START_HERE_CURRENT.md và docs/HANDOFF_NEXT_FLOW.md trong PROJECT. Đây là bản hiện tại, không làm theo ưu tiên cũ trong AI_HANDOFF.md. Giữ nguyên firmware/UI Smart Home. Attacker do user chạy Kali; defender đọc log Wazuh thật. Tiếp tục từ kiểm tra IP/mạng/telemetry mới. Không khôi phục case4fc988e1 vì user chưa duyệt. Không bịa log hoặc biến Agent thành flow cố định. Mọi thay đổi chính sách/phần cứng cần đúng phê duyệt và có audit; báo PASS/FAIL/NOT_RUN từng tầng. Không chạy pytest toàn bộ trên lab thật. Báo cáo tiến độ và hoàn tất việc đã được cho phép.
