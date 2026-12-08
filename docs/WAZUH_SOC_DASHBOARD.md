# Wazuh SOC dashboard — 12/11/2026

Mở: https://127.0.0.1:8443/app/dashboards#/view/hybrid-iot-soc-v1

Đây là dashboard native trong Wazuh, không thay thế dashboard Agent/SOAR ở 8765.
Trang vào mặc định đã đổi sang dashboard này. Dùng tài khoản hiện có; không đổi mật khẩu.
Đăng nhập lại một lần sau thay đổi để có phiên mới. TTL cookie/session từ 15 phút
thành 8 giờ, keepalive bật. HTTPS/xác thực giữ nguyên, cookie Secure và HttpOnly.
Không thử chờ đủ 8 giờ; đã kiểm tra config trong container và đăng nhập mới thành công.

## Cách đọc

- Khung thời gian mặc định: Last 24 hours, timestamp theo Asia/Ho_Chi_Minh.
- Tự refresh 30 giây. Có thể đổi khoảng thời gian trực tiếp trên thanh lọc.
- SC01: rule 110101, broker ACL từ chối publish. SC02: 110190, Gateway chặn replay.
- SC03: 110200, vi phạm phiên bảo vệ đèn PIR. Không khẳng định hiệu ứng vật lý chỉ từ GPIO.
- IDS 110170 là vượt ngưỡng SYN, chưa chứng minh DoS hay đã chặn.
- IDS 110171 là quan sát plaintext ở mạng broker, có thể là lưu lượng nội bộ Gateway.
- Sáu metric lấy dữ liệu Indexer thật. Số alert không phải số cuộc tấn công duy nhất;
  dữ liệu lịch sử có thể chứa nhiều alert cho cùng giao dịch, không tự xóa hay sửa lại.
- Bảng cảnh báo chính chỉ có 110101/110190/110200. Audit SOAR, telemetry, marker,
  khôi phục nằm ở các bảng khác. Chọn/đối chiếu correlation_id để theo một giao dịch.
- SOAR recovery có audit không đồng nghĩa AI đã đề xuất hay đèn vật lý đã khôi phục.
  Xem approval_basis và log xác minh; web Agent/SOAR trình bày tiến trình từng case.

## Nhãn và nhóm rule

Các rule hiện tại được thêm nhãn BLOCKED / DETECT / TELEMETRY / AUDIT / ERROR.
Nhóm iot_security_detection cho 3 kịch bản; iot_device_telemetry cho vận hành;
iot_network_context cho ngữ cảnh IDS; iot_soar_audit cho audit.
Điều kiện phát hiện của ba kịch bản giữ nguyên; chỉ thay tên/nhóm.

| Rule mới | Nội dung |
|---|---|
| 110201 | Xác minh khôi phục AUTO bằng SIEM, chưa phải phản hồi quang học |
| 110202 | Người vận hành xác nhận đèn vật lý, không phải cảm biến độc lập |
| 110203 | Kiểm thử lại sau phản hồi, đúng phạm vi command IDs |
| 110204 | Playbook lỗi; cần xem nguyên nhân trước khi thử lại |
| 110205 | Quyết định phê duyệt, hiện approval_basis |

Tên rule mới áp dụng cho log được phân tích sau khi reload. Log lịch sử giữ nguyên.
Không có log test giả được đưa vào nguồn thu live. Kiểm thử wazuh-logtest là offline.

## Cấu hình và khôi phục

- infrastructure/wazuh/local/config/wazuh_dashboard/opensearch_dashboards.yml: TTL,
  keepalive, secure cookie và route mặc định.
- detections/wazuh/hybrid_iot_rules.xml: tên/nhóm/rule kết quả SOAR.
- scripts/setup_wazuh_soc_dashboard.py: tạo/cập nhật 14 saved objects có prefix
  hybrid-iot-, giữ nguyên saved objects khác. API kiểm tra CA và hostname TLS.
- .local-deploy/validation/wazuh-ui/: cấu hình trước thay đổi, saved objects trước
  cập nhật, gói NDJSON hiện tại, ảnh, kết quả kiểm chứng. Bản backup có timestamp.
- Muốn quay lại giao diện trang chủ Wazuh, phục hồi defaultRoute /app/wz-home từ
  config backup rồi restart riêng wazuh.dashboard. Không xóa index hay volume.

## Kiểm chứng

28 kiểm tra pytest cấu hình/mã nguồn và 14 hợp đồng rule offline đạt. Dashboard
đã đăng nhập và render trong browser: 13 panel, không có panel Error. Tại lúc kiểm
tra 24 giờ: ACL 12 alert, replay 4, đèn PIR 1, SYN 3; khớp aggregation Indexer.

Nguồn chính thức về session TTL và keepalive:
https://docs.opensearch.org/latest/install-and-configure/install-dashboards/tls/
Saved object API và references:
https://github.com/wazuh/wazuh-dashboard/blob/main/src/plugins/saved_objects/README.md
