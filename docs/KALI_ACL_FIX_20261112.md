# Sửa chuỗi ACL sau lượt Kali đầu — 12/11/2026

Lượt Kali `da22c3427e9246f8b2dd5ce35ceee7b8` nhận ba PUBACK135 và tạo ba Wazuh110101 thật. Chưa đạt end-to-end: actor được ghi là client ID `kali-...`, chưa phải username đã xác thực; SOAR không tìm được user ACL tương ứng. Không sửa lại alert gốc để làm như đã xác minh.

## Thay đổi đã thực hiện

- Bổ sung `use_username_as_clientid true` riêng trong block listener8883, giữ tùy chọn tương ứng ở1883. Restart broker có gián đoạn MQTT ngắn; không nạp firmware hoặc gửi lệnh actuator.
- Kiểm tra TLS thật với CA hợp lệ: client chủ động đặt ID khác, xác thực bằng healthcheck, broker ghi client ID healthcheck. Không publish/subscribe. Bằng chứng: `.local-deploy/validation/defense/tls-listener-identity.json`.
- Playbook ACL vẫn lưu ba denial cũ và hash ACL hiện tại; nếu không tìm thấy danh tính, ghi `attribution_unresolved`, không giả định user hay thực hiện containment. Tác vụ đọc hoàn tất không có nghĩa đã xác minh actor.
- Audit khi playbook lỗi có failure_code; dashboard chỉ hiển thị mã lỗi nội bộ đã lọc thay vì mất hoàn toàn chi tiết ở RuntimeError.
- Lượt Agent đầu hết thời hạn120giây trước khi gọi được công cụ. Model được warm thực tế; keep_alive đổi từ2phút thành30phút để giảm tải lại khi có lượt thử mới. Timeout vẫn được hiển thị là thất bại, không đổi thành báo cáo mô hình thành công.
- 153 kiểm thử backend/script qua sau sửa, gồm kiểm tra cả hai listener và trường hợp client ID lịch sử không có ACL entry.

## Kiểm chứng tiếp theo

Người vận hành chạy lại script hiện có trên Kali:

```bash
python attack.py acl --execute | tee kali-acl-2.jsonl
```

Lượt mới phải có username lab-denied-test trong log broker/Wazuh, metadata actor đúng trong incident, báo cáo Agent có nguồn live và artifact/audit SOAR review_acl. Chưa ghi PASS end-to-end trước khi có lượt mới và kiểm tra đủ các mắt xích. Các alert và lỗi của lượt cũ được giữ nguyên để đối chiếu.
