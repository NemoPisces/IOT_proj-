# SC-PHYSICAL-01 — Kiểm chứng phần mềm chuẩn bị remote lab

Ngày01/11/2026. Các file mới chưa được upload hoặc activate trên board.

Lệnh kiểm tra cuối:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_physical01_remote.py tests/test_physical01_mapping.py tests/test_esp32_web_access.py tests/test_master_scenarios.py tests/test_demo_dashboard.py tests/test_soar.py -q
```

Kết quả cuối: **87 passed in4.13s**. Nhóm physical01/web có32 test, nhóm regression
scenario/dashboard/SOAR trước đó có55 test. Không có MQTT publish, GPIO thật,
ACL mutation hoặc SIEM alert được tạo bởi các test này.

Một lần chạy đầy đủ trước đó gặp WinError10053 tại HTTP test token của dashboard
cũ:86 PASS/1 FAIL. Chạy lại module dashboard đạt10 PASS; chạy lại đầy đủ cuối đạt87 PASS.
Không sửa production dashboard hoặc tắt bảo vệ để làm test vượt qua.

## Đã kiểm tra offline

- Chưa local-arm thì request hợp lệ cũng bị từ chối.
- Local-arm chưa làm đổi mapping; phải có request đúng role/topic/session/boot.
- FAR khi đảo chỉ ghi một ALL_ON, không ghi OFF rồi ON để tạo hiệu ứng giả.
- NEAR khi đảo thực thi ALL_OFF; mapping chuẩn không đổi ngoài phiên lab.
- Wrong role/session/boot, stale, retained, replay và lease vượt giới hạn bị từ chối.
- Không cho invert lần hai để kéo dài lease.
- Responder topic khác tester; actor payload tự khai không được tin.
- Thời hạn local arm, TTL request, mất MQTT và giới hạn cử chỉ.
- Recovery lỗi không phát sự kiện restored thành công, thử từng OFF và khóa gesture.
- Fake bridge nhận request thật về hình dạng dữ liệu, thay mapping RAM, phát event;
  request không trực tiếp gọi GPIO.
- Request builder chỉ tạo một JSON, không publish, không gọi Wazuh/SOAR/AI.
- ACL candidate giữ nguyên các quyền cũ, không cấp commands hoặc wildcard cho tester.

## Đã kiểm tra trên Kali do người dùng tự thao tác

TCP/TLS tới10.33.162.2:8883 đạt. MQTT client có explicit ID nhận CONNACK0 và
PUBACK16 khi publish PHYSICAL01_KALI_BASELINE vào topic lab-denied-test được phép.
Đây là xác nhận transport/auth baseline, không phải thử request mapping.

## Chưa nghiệm thu

Upload/arm/request remote/gesture thật sau đảo: NOT_RUN.
Collector mapping trace thật, Wazuh mapping alert, AI điều tra mapping, SOAR
mapping restore sau approval, khôi phục vật lý: NOT_RUN.
Không dùng kết quả offline hoặc incident SC01 cũ để đánh dấu các mục trên PASS.
