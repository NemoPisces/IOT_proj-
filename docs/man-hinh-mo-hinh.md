# Màn hình mô hình giám sát lab (Lab IoT Dashboard)

Một trang web chạy localhost hiển thị **tất cả thiết bị trên một màn hình** — 5 thiết bị ảo + ESP32 thật —
với trạng thái sống. Dùng chung cho mọi kịch bản (KB4–KB7). Chỉ đọc, không AI.

## Chạy
Từ thư mục PROJECT (cần Docker + lab `hybrid-iot-security` đang chạy):
```
.\.venv\Scripts\python.exe scripts\lab_dashboard.py
```
Mở trình duyệt: **http://127.0.0.1:8099**

## Trang hiển thị gì
- **Lưới thiết bị**: mỗi thẻ có icon + tên + số đo/trạng thái sống, tự refresh 2 giây/lần.
  - 🟢 Bình thường · 🔴 Đang bị tấn công (viền đỏ nhấp nháy) · 🔒 Đã cô lập (viền xanh) · ⚪ Mất kết nối (xám).
- **Thanh trên**: số thiết bị đang hoạt động · số đang bị tấn công · số đã cô lập · giờ cập nhật.
- **Bảng phải (SOC feed)**: cảnh báo Wazuh mới nhất (rule + thiết bị + bao lâu trước).
- **Bấm vào một thiết bị → bản tổng hợp sự cố** (do code dựng, KHÔNG AI): chẩn đoán máy đang bị gì,
  **rule Wazuh làm bằng chứng** (số hiệu rule + mã cảnh báo + mức), bằng chứng quan sát (số đo thật),
  mức nguy hiểm, và **dòng thời gian tấn công → phát hiện → ứng phó** lấy thẳng từ nhật ký SOAR
  (ghi nhận → phê duyệt → đổi ACL → đã cô lập). Đây là thứ con AI agent từng viết, nay do quy tắc dựng.

## Nguồn dữ liệu (đều đọc trực tiếp, không dàn dựng)
- `collector /data/events.ndjson` → số đo/trạng thái mới nhất của từng thiết bị.
- Wazuh `alerts.json` → cảnh báo phát hiện (rule + thiết bị).
- ACL broker → thiết bị nào SOAR đã cô lập.

## Demo cho cô (kèm attack-chain KB4)
Mở dashboard ở một màn, gõ lệnh ở màn khác:
```
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py attack     # tile Cảm biến nhiệt -> 180°C, ĐỎ
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py respond --operator demo-analyst --approve   # tile -> 🔒 Đã cô lập
.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py restore    # tile -> 🟢 Bình thường
```
Người xem nhìn một màn hình thấy ngay: thiết bị nào đang bị tấn công, dấu hiệu gì (số đo bất khả thi +
cảnh báo Wazuh), và hệ thống đã cô lập thiết bị nào.

## Đã kiểm chứng (2026-11-18)
attack → header "1 bị tấn công", tile nhiệt 180°C đỏ, feed nổ 110104 → respond → "1 đã cô lập", tile 🔒,
feed 110101 (broker chặn) → restore → về sạch "0 bị tấn công".

Màn chuyên nghiệp bổ sung: Wazuh Dashboard `https://127.0.0.1:8443` (console SOC thật), lọc rule.id.
