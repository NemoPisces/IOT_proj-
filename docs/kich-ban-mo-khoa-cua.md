# KB-cửa — Mở khóa cửa trái phép (tấn công VÀO ĐƯỢC → phòng thủ)

**Loại:** đặc hiệu IoT — điều khiển thiết bị chấp hành (cyber→physical). **Thật/ảo:** ảo — `door-01`.
**Phát hiện:** Wazuh rule **110210**. **Ứng phó:** khóa cửa lại (có phê duyệt). **Không dùng AI.**

> Mô hình: **tấn công vào được (có hậu quả vật lý thật) RỒI mới phát hiện + phòng thủ** — không phải chặn ngay từ cổng.

## Cơ chế
Kẻ tấn công dùng **credential bộ điều khiển bị lộ** (`command-gateway`) gửi một lệnh **mở khóa hợp lệ**
(`set_lock: false`) tới `door-01`. Vì credential hợp lệ, broker cho qua → **cửa MỞ THẬT** (`locked=false`).
Hậu quả vật lý đã xảy ra. Collector thấy `door-01` báo `locked=false` → **Wazuh rule 110210** (“cửa bị mở
khóa trái phép”). Người vận hành phê duyệt → **khóa cửa lại** (`set_lock: true`) → cửa về `locked=true`.

So với kịch bản gateway (KB1/KB2): ở đây mục tiêu là **tầng điều khiển thiết bị chấp hành**, hậu quả là
**vật lý (cửa mở)**, và **tấn công thành công trước** rồi hệ mới phát hiện–ứng phó.

## Tách attacker Kali và defender Windows
Kali chạy `python attack.py door --execute` bằng credential lab `command-gateway` (giả định bị lộ).
Lệnh này mở khóa cửa ảo `door-01`. Windows chỉ phát hiện, duyệt ứng phó, khóa lại và kiểm tra trạng thái.
`respond` cần `--operator <tên> --approve`.

| Lệnh | Việc | Bằng chứng |
|---|---|---|
| Kali: `python attack.py door --execute` | Mở cửa ảo bằng credential lab bị lộ | telemetry door báo `locked=false` |
| Windows: `... detect` | Chờ Wazuh rule 110210 | alert mới cùng thời điểm |
| Windows: `... respond --operator X --approve` | Gửi `set_lock=true` | telemetry mới báo `locked=true` |
| Windows: `... verify` | Kiểm tra trạng thái cửa | LOCKED |
| Windows: `... restore` | Khóa cửa để dọn lab | LOCKED |

## Hướng dẫn chạy
```
cd F:\iot_new\BAN_GIAO_IOT_20261112_1920\PROJECT
.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py detect      # Wazuh 110210
.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py respond --operator demo-analyst --approve   # khóa lại
.\.venv\Scripts\python.exe scripts\kb_door_attack_chain.py verify      # LOCKED (an toàn)
```
Trên Kali chạy riêng:
```bash
python attack.py door --execute | tee kali-door.jsonl
```
Trên **dashboard** (`http://127.0.0.1:8099`): lúc tấn công tile **Khóa cửa đỏ** "Cửa bị mở khóa trái phép
(tấn công vào được)" + giá trị "mở khóa"; sau khi ứng phó tile về **xanh "Bình thường"** (CLOSED · khóa).

## Ghi chú trung thực
- Ứng phó ở đây là **khóa cửa lại bằng lệnh** (gửi `set_lock=true`), có **phê duyệt của người vận hành**
  (`--operator --approve`) — khác với KB4 (ứng phó bằng **cô lập ACL** qua engine SOAR token/compare-and-swap).
- Credential bị lộ là **giả định/fixture lab** (dùng tài khoản `command-gateway`), không phải khai thác thật của
  sản phẩm thương mại.

## Đã kiểm chứng chạy thật (2026-11-25)
Lượt lịch sử chạy trên host: cửa `locked=false` (CỬA MỞ) → Wazuh 110210 nổ → respond: `set_lock=true` → cửa `locked=true` →
verify LOCKED. Dashboard: tile đỏ → (ứng phó) → xanh.

Lượt lịch sử này chạy attack ở host; nó không chứng minh Kali đã phát lệnh. Từ bản hướng dẫn mới,
chỉ lượt có log `kali-door.jsonl` khớp Wazuh/telemetry mới được tính là attacker chạy từ Kali.

## File cho KB-cửa
- `scripts/kb_door_attack_chain.py` — attack-chain (tấn công vào được → khóa lại).
- `detections/wazuh/hybrid_iot_rules.xml` — **rule 110210** mới (door-01 báo locked=false).
- `scripts/lab_dashboard.py` — tile cửa đỏ khi `locked=false`, chẩn đoán + tổng hợp.
