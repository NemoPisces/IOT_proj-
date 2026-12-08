# Hướng dẫn demo cho cô — bộ kịch bản ảo (KB4 + KB-cửa)

Chủ đề: **Phát hiện và ứng phó sự cố IoT** — Wazuh phát hiện, SOAR/người vận hành ứng phó, **không dùng AI**.
Mô hình chung mọi kịch bản: **tấn công VÀO ĐƯỢC (hậu quả thật) → phát hiện → ứng phó → kiểm chứng**.

## Chuẩn bị (làm trước khi vào phòng)
1. Bật **Docker Desktop**, đợi lab lên (~1 phút).
2. Bấm đúp **`Mo-Dashboard-IoT.vbs`** trên Desktop → trình duyệt mở `http://127.0.0.1:8099`.
3. Mở **1 cửa sổ PowerShell**, gõ: `cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT`
4. Sắp 2 màn cạnh nhau: **trình duyệt (dashboard)** để cô nhìn, **PowerShell** để bạn gõ lệnh.

## Mở đầu (nói với cô)
"Đây là hệ SOC cho IoT: 5 thiết bị ảo, Wazuh phát hiện, SOAR ứng phó. Em demo 2 kịch bản tấn công đặc hữu
IoT — mỗi kịch bản tấn công *vào được thật* rồi hệ mới phát hiện và xử lý. Toàn bộ số liệu do code, hành
động do người duyệt, không dùng AI."

---

## KỊCH BẢN 1 — Giả mạo dữ liệu cảm biến (KB4)
*Tấn công vào tầng dữ liệu: cảm biến bị bơm số đo giả, hệ bị lừa.*

| Gõ ở PowerShell | Cô thấy trên dashboard / nói gì |
|---|---|
| `.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py attack` | Tile **Cảm biến nhiệt đỏ**: 180°C, "Đang bị tấn công". *"Cảm biến đang báo 180°C — bất khả thi. Tấn công đã vào được, dữ liệu giả đang chảy vào hệ."* |
| `.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py detect` | *"Wazuh đã phát hiện — rule 110104."* (bấm vào tile → xem bản tổng hợp: rule làm bằng chứng + dòng thời gian) |
| `.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py respond --operator demo-analyst --approve` | Tile chuyển **🔒 Đã cô lập**. *"Người vận hành duyệt, SOAR cô lập cảm biến giả — broker ngừng nhận dữ liệu của nó."* |
| `.\.venv\Scripts\python.exe scripts\kb4_attack_chain.py restore` | Tile về **xanh**. *"Khôi phục."* |

## KỊCH BẢN 2 — Mở khóa cửa trái phép (KB-cửa)
*Tấn công vào tầng điều khiển vật lý: cửa bị mở khóa thật.*

| Gõ ở PowerShell | Cô thấy / nói gì |
|---|---|
| `.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py attack` | Tile **Khóa cửa đỏ**: "mở khóa", "Cửa bị mở khóa trái phép (tấn công vào được)". *"Kẻ tấn công dùng credential bị lộ đã mở khóa cửa THẬT — hậu quả vật lý."* |
| `.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py detect` | *"Wazuh phát hiện cửa bị mở — rule 110210."* |
| `.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py respond --operator demo-analyst --approve` | *"Người vận hành duyệt → hệ khóa cửa lại ngay."* |
| `.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py verify` | Tile về **xanh "CLOSED · khóa"**. *"Cửa đã khóa lại — an toàn."* |

---

## Mẹo khi demo
- Với workflow cửa chạy qua Kali → Wazuh → Shuffle, hệ thống giữ trạng thái mở trong **1 phút** để chụp bằng chứng. Wazuh cảnh báo trước; Shuffle hiển thị execution ở trạng thái **RUNNING**, sau đó mới gọi action **Lock door-01**.
- Trình tự chụp: (1) cảnh báo rule `110210` trên Wazuh, (2) tile cửa đang mở trên dashboard, (3) execution Shuffle đang chạy, (4) kết quả `status: 200` với `observed_locked: true`, (5) tile **CLOSED · khóa**.
- **Bấm vào một tile** → hiện **bản tổng hợp sự cố** (chẩn đoán + rule Wazuh làm bằng chứng + dòng thời gian).
  Nhấn mạnh: *"Bản này do code dựng, không phải AI."*
- Muốn cho thấy "SOC thật": mở **Wazuh Dashboard** `https://127.0.0.1:8443`, lọc `rule.id: 110104` hoặc `110210`.
- Nếu workflow cửa đang **RUNNING**, không chạy lại lần nữa; chờ đủ 1 phút để action khóa cửa hoàn tất rồi chụp phần **Executions**.

## Câu hỏi cô có thể hỏi — trả lời sẵn
- *"SOAR làm gì khi bấm duyệt?"* → Sửa ACL của broker (thêm `topic deny #`) bằng token dùng một lần +
  kiểm hash trước/sau, có nhật ký, khôi phục được. Với cửa thì gửi lệnh khóa lại.
- *"Sao không dùng AI?"* → Wazuh + SOAR đã đủ phát hiện–ứng phó; giảng viên góp ý nên bỏ, hệ gọn và trung thực hơn.
- *"Có chặn được thật không?"* → Có bằng chứng: log broker `Denied PUBLISH`, trạng thái thiết bị đổi lại, ACL đổi.
