"""Live IoT lab model dashboard (read-only). Shows every device — virtual + the real ESP32 —
on one page, lighting up when a device is under attack and locking when SOAR isolates it.

Reads three live sources every poll, all read-only via docker:
  - collector /data/events.ndjson  -> latest state per device
  - Wazuh alerts.json              -> recent detection signals (rule + device)
  - broker ACL                     -> which device identities SOAR has contained

Run from PROJECT with the venv:
    .venv\\Scripts\\python.exe scripts/lab_dashboard.py          (http://127.0.0.1:8099)
"""
import http.server
import json
from pathlib import Path
import socketserver
import sqlite3
import subprocess
import time
import urllib.parse
from datetime import datetime, timezone

PORT = 8099
ROOT = Path(__file__).resolve().parents[1]
SOAR_DB = ROOT / 'evidence' / 'local' / 'soar' / 'incidents.sqlite3'
COLLECTOR = 'hybrid-iot-security-collector-1'
BROKER = 'hybrid-iot-security-mosquitto-1'
MANAGER = 'hybrid-iot-siem-wazuh.manager-1'

# device_id, display name, icon, kind
DEVICES = [
    ('temperature-01', 'Cảm biến nhiệt', '🌡️', 'temperature'),
    ('door-01', 'Khóa cửa', '🚪', 'door'),
    ('motion-01', 'Chuyển động', '🏃', 'motion'),
    ('plug-01', 'Ổ cắm thông minh', '🔌', 'plug'),
    ('smoke-01', 'Báo khói', '🔥', 'smoke'),
    ('esp32-s3-01', 'ESP32 (thật)', '📟', 'esp32'),
]
IDS = [d[0] for d in DEVICES]
RULE_DESC = {
    '110104': 'Số đo cảm biến bất thường', '110101': 'Publish bị ACL chặn',
    '110103': 'Thiết bị mất tín hiệu', '110108': 'Thiết bị offline',
    '110107': 'Dồn lệnh điều khiển', '110140': 'Leo quyền qua Gateway',
    '110150': 'Phát lại lệnh', '110190': 'Gateway chặn lệnh lặp',
    '110170': 'Dồn kết nối broker (IDS cũ)', '110172': 'Dồn kết nối broker',
    '110102': 'Đăng nhập bị từ chối',
    '110210': 'Cửa bị mở khóa trái phép',
}
ANOMALY_RULES = set(RULE_DESC) - {'110190'}
# Rules that light a DEVICE tile red. Excludes 110101 (fires against the contained device's own
# account during containment — an artifact, not a new attack) and the offline rules 110103/110108.
# 110101 included: it marks a device only for an EXTERNAL attacker (actor != device, guarded in
# read_alerts), so an unauthorized command attempt lights the target tile, while a contained
# device's own denials (actor == device) do not re-mark it.
MARK_RULES = {'110101', '110104', '110107', '110140', '110150', '110170', '110130', '110102', '110210'}
DIAG_WINDOW = 120   # giữ chẩn đoán gần nhất của thiết bị hiển thị trong bao lâu (giây)
# rule -> (thiết bị đang bị gì, đề xuất ứng phó) — để collector "nói" cho người vận hành trước khi chạy SOAR
DIAG = {
    '110101': ('Nỗ lực điều khiển/mở khóa trái phép (phân quyền chặn)', 'Khóa tài khoản kẻ tấn công (SOAR)'),
    '110210': ('Cửa bị mở khóa trái phép (tấn công vào được)', 'Khóa cửa lại (SOAR)'),
    '110104': ('Giả mạo dữ liệu cảm biến', 'Cô lập thiết bị (SOAR)'),
    '110107': ('Dồn lệnh điều khiển', 'Giới hạn tần suất (SOAR)'),
    '110140': ('Leo quyền qua Gateway', 'Cô lập tài khoản gọi (SOAR)'),
    '110150': ('Phát lại lệnh điều khiển', 'Kiểm chứng chống phát lại (SOAR)'),
    '110170': ('Dồn kết nối tới broker (IDS cũ)', 'Thu bằng chứng mạng'),
    '110172': ('Dồn kết nối tới broker', 'Ghi nhận cooldown và kiểm tra khả dụng'),
    '110102': ('Đăng nhập sai nhiều lần', 'Điều tra tài khoản'),
    '110130': ('Yêu cầu lab trái phép', 'Cô lập tài khoản gọi (SOAR)'),
}
OFFLINE_AFTER = 40       # seconds without any event -> offline
ALERT_FRESH = 35         # an alert within this many seconds marks the device under attack

_cache = {'at': 0.0, 'data': None}
# When the server runs windowless (pythonw), each child console process (docker.exe) would pop
# its own black window. CREATE_NO_WINDOW keeps every docker call hidden. 0 on non-Windows.
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


def docker_text(container, shell):
    try:
        r = subprocess.run(['docker', 'exec', container, 'sh', '-c', shell],
                           capture_output=True, text=True, timeout=12, creationflags=NO_WINDOW)
        return r.stdout
    except Exception:
        return ''


def age(iso):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(str(iso).replace('Z', '+00:00'))).total_seconds()
    except (ValueError, TypeError):
        return 1e9


def plausible_temp(p):
    t, h = p.get('temperature_c'), p.get('humidity_percent')
    ok_t = isinstance(t, (int, float)) and -40 <= t <= 85
    ok_h = isinstance(h, (int, float)) and 0 <= h <= 100
    return ok_t and ok_h


def value_text(kind, p):
    if not isinstance(p, dict):
        return '—'
    if kind == 'temperature':
        return '%s°C · %s%%' % (p.get('temperature_c', '—'), p.get('humidity_percent', '—'))
    if kind == 'door':
        return '%s · %s' % (p.get('door', '—'), 'khóa' if p.get('locked') else 'mở khóa')
    if kind == 'motion':
        return 'có người' if p.get('motion') else 'trống'
    if kind == 'plug':
        return '%s · %sW' % (p.get('state', '—'), p.get('power_w', '—'))
    if kind == 'smoke':
        return p.get('smoke', '—')
    return p.get('status') or p.get('health') or '—'


def read_states():
    latest, value_payload, status = {}, {}, {}
    text = docker_text(COLLECTOR, 'tail -n 1200 /data/events.ndjson')
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        dev = e.get('device_id')
        if dev not in IDS:
            continue
        ca = e.get('collected_at')
        if dev not in latest or str(ca) > str(latest[dev]):
            latest[dev] = ca
        et = e.get('event_type')
        if et in ('telemetry', 'state') and isinstance(e.get('payload'), dict):
            value_payload[dev] = (ca, e['payload'])
        if et in ('heartbeat', 'availability') and isinstance(e.get('payload'), dict):
            status[dev] = e['payload'].get('status')
    return latest, {k: v[1] for k, v in value_payload.items()}, status


def read_alerts():
    feed, by_device, diag_by_device = [], {}, {}
    text = docker_text(MANAGER, 'tail -n 500 /var/ossec/logs/alerts/alerts.json')
    for line in text.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        rid = str(a.get('rule', {}).get('id'))
        if rid not in RULE_DESC:
            continue
        data = a.get('data', {})
        payload = data.get('payload') or {}
        actor = payload.get('actor_id')
        dev = data.get('device_id') or actor
        ts = a.get('timestamp')
        a_age = age(ts)
        feed.append({'rule': rid, 'desc': RULE_DESC[rid], 'device': dev if dev in IDS else None,
                     'age': round(a_age)})
        # A denied publish (110101) marks the TARGET device only when an external account is
        # denied (actor != device); a device's own denials while contained are not a new attack.
        mark_ok = (actor != dev) if rid == '110101' else True
        if dev in IDS and rid in MARK_RULES and mark_ok and a_age <= DIAG_WINDOW:
            prev = diag_by_device.get(dev)
            if prev is None or a_age < prev[1]:
                diag_by_device[dev] = (rid, a_age)
            if a_age <= ALERT_FRESH:
                by_device.setdefault(dev, set()).add(rid)
    feed.sort(key=lambda x: x['age'])
    return feed[:12], by_device, diag_by_device


def read_contained():
    text = docker_text(BROKER, 'cat /tmp/broker-auth/acl')
    contained, current = set(), None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith('user '):
            current = s[5:].strip()
        elif s == 'topic deny #' and current:
            contained.add(current)
    return contained


def build_state():
    now = time.monotonic()
    if _cache['data'] is not None and now - _cache['at'] < 1.3:
        return _cache['data']
    latest, values, status = read_states()
    feed, alert_dev, diag_dev = read_alerts()
    contained = read_contained()
    devices = []
    online = attacks = 0
    for dev, name, icon, kind in DEVICES:
        seen = latest.get(dev)
        a = age(seen) if seen else 1e9
        p = values.get(dev)
        is_contained = dev in contained
        is_offline = (a > OFFLINE_AFTER) or (status.get(dev) == 'OFFLINE')
        implausible = kind == 'temperature' and p is not None and not plausible_temp(p)
        door_open = kind == 'door' and isinstance(p, dict) and p.get('locked') is False
        # Sensor + door tiles follow the LIVE physical state (clears the instant it is safe again);
        # other devices follow fresh detection alerts.
        if kind == 'temperature':
            under_attack = implausible
        elif kind == 'door':
            under_attack = door_open
        else:
            under_attack = bool(alert_dev.get(dev))
        if is_contained:
            st = 'contained'
        elif is_offline:
            st = 'offline'
        elif under_attack:
            st = 'attack'; attacks += 1
        else:
            st = 'normal'
        if not is_offline and not is_contained:
            online += 1
        diag_rule = '110104' if implausible else '110210' if door_open else (diag_dev[dev][0] if dev in diag_dev else None)
        diag = DIAG.get(diag_rule) if diag_rule else None
        show_diag = diag if st in ('attack', 'contained') else None
        devices.append({'id': dev, 'name': name, 'icon': icon, 'kind': kind,
                        'status': st, 'value': value_text(kind, p) if p else ('—' if is_offline else '…'),
                        'age': round(a) if a < 1e8 else None,
                        'diag': show_diag[0] if show_diag else None,
                        'recommend': show_diag[1] if show_diag else None,
                        'alerts': sorted(alert_dev.get(dev, []))})
    data = {'devices': devices, 'feed': feed,
            'summary': {'total': len(DEVICES), 'online': online, 'attacks': attacks,
                        'contained': len(contained & set(IDS))},
            'updated': datetime.now(timezone.utc).strftime('%H:%M:%S')}
    _cache.update(at=now, data=data)
    return data


# ---- incident synthesis (deterministic — the write-up the AI agent used to produce, by code) ----
NAME = {d[0]: d[1] for d in DEVICES}
SEVERITY = {
    '110101': ('Trung bình', 'Kẻ tấn công cố chiếm quyền điều khiển thiết bị (mở khóa); phân quyền broker đã chặn.'),
    '110210': ('Cao', 'Cửa thông minh đã bị mở khóa trái phép — nguy cơ xâm nhập vật lý; cần khóa lại ngay.'),
    '110104': ('Trung bình', 'Toàn vẹn dữ liệu cảm biến bị phá: hệ có thể ra quyết định sai theo số đo giả.'),
    '110107': ('Trung bình', 'Lạm dụng lệnh điều khiển có thể làm thiết bị quá tải.'),
    '110140': ('Cao', 'Leo quyền: lệnh vượt quyền của người gọi được thực thi trên thiết bị.'),
    '110150': ('Cao', 'Phát lại lệnh điều khiển có thể gây tái thực thi vật lý.'),
    '110170': ('Trung bình', 'Dồn kết nối có thể ảnh hưởng khả dụng của broker (nhánh IDS cũ).'),
    '110172': ('Trung bình', 'Dồn kết nối có thể ảnh hưởng khả dụng của broker; chưa kết luận DoS.'),
}
MILESTONE = {
    'incident_created': 'Sự cố được ghi nhận (từ cảnh báo Wazuh)',
    'response_eligibility_assessed': 'Xác nhận đủ điều kiện ứng phó (đúng tài khoản, cảnh báo còn tươi ≤10 phút)',
    'analyst_review_required': 'Cần phân tích viên xem (chưa đủ điều kiện tự ứng phó)',
    'approval_granted': 'Người vận hành PHÊ DUYỆT (cấp token một lần)',
    'action_started': 'Bắt đầu đổi ACL (compare-and-swap)',
}


def device_alert_detail(device):
    """Latest detection alert for this device: the Wazuh rule that is the evidence."""
    text = docker_text(MANAGER, 'tail -n 600 /var/ossec/logs/alerts/alerts.json')
    best = None
    for line in text.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        rid = str(a.get('rule', {}).get('id'))
        if rid not in RULE_DESC:
            continue
        data = a.get('data', {})
        dev = data.get('device_id') or (data.get('payload', {}) or {}).get('actor_id')
        if dev != device or rid not in MARK_RULES:
            continue
        a_age = age(a.get('timestamp'))
        if best is None or a_age < best['age']:
            best = {'rule': rid, 'desc': RULE_DESC[rid], 'wazuh_id': a.get('id'),
                    'level': a.get('rule', {}).get('level'), 'age': round(a_age),
                    'actor': (data.get('payload', {}) or {}).get('actor_id'),
                    'topic': (data.get('payload', {}) or {}).get('topic'),
                    'reasons': (data.get('payload', {}) or {}).get('reasons') or []}
    return best


def soar_timeline(device):
    """The attack→detect→respond lifecycle straight from the SOAR audit journal (proof, not narration).
    Looked up by the incident's target device, so an access-control attack (actor = attacker,
    device = the targeted device) is found and the contained account (actor) is shown."""
    if not SOAR_DB.exists() or not device:
        return None, []
    try:
        d = sqlite3.connect('file:%s?mode=ro' % SOAR_DB.as_posix(), uri=True)
    except sqlite3.Error:
        return None, []
    d.row_factory = sqlite3.Row
    try:
        inc = d.execute("SELECT id, rule_id, status, actor FROM incidents WHERE device=? ORDER BY alert_time DESC LIMIT 1",
                        (device,)).fetchone()
        if not inc:
            return None, []
        rows = d.execute("SELECT timestamp, event_type, details FROM audit WHERE incident=? ORDER BY seq", (inc['id'],)).fetchall()
    finally:
        d.close()
    steps = []
    for r in rows:
        et = r['event_type']
        label = MILESTONE.get(et)
        if et == 'action_completed':
            try:
                act = json.loads(r['details']).get('action')
            except ValueError:
                act = None
            label = 'ĐÃ CÔ LẬP: broker thêm "topic deny #" cho tài khoản' if act == 'restrict' else \
                    'ĐÃ KHÔI PHỤC: gỡ cô lập, trả quyền như cũ' if act == 'restore' else 'Hành động hoàn tất'
        if not label:
            continue
        steps.append({'time': (r['timestamp'] or '')[11:19], 'label': label})
    return dict(inc), steps


def synthesize(device):
    """Deterministic incident write-up for one device — no AI, assembled from Wazuh + collector + SOAR."""
    if device not in IDS:
        return {'error': 'unknown_device'}
    _, values, _ = read_states()
    p = values.get(device)
    t = p.get('temperature_c') if isinstance(p, dict) else None
    h = p.get('humidity_percent') if isinstance(p, dict) else None
    implausible = device == 'temperature-01' and isinstance(p, dict) and not plausible_temp(p)
    detection = device_alert_detail(device)
    inc, steps = soar_timeline(device)
    rule = (detection or {}).get('rule') or (inc or {}).get('rule_id')
    diag = DIAG.get(rule)
    sev = SEVERITY.get(rule)
    attacker = ((detection or {}).get('actor') or (inc or {}).get('actor')) if rule == '110101' else None
    evidence = []
    if device == 'temperature-01' and t is not None:
        evidence.append('Số đo ghi nhận: nhiệt %s°C, độ ẩm %s%% (ngưỡng hợp lý: −40…85°C, 0…100%%).' % (t, h))
    if detection and detection.get('reasons'):
        evidence.append('Collector gắn cờ: ' + ', '.join(detection['reasons']) + '.')
    if rule == '110101':
        tp = (detection or {}).get('topic') or 'topic điều khiển của thiết bị'
        evidence.append('Tài khoản "%s" cố gửi lệnh tới %s → broker TỪ CHỐI (không đủ quyền).' % (attacker or 'không rõ', tp))
    if device == 'door-01' and isinstance(p, dict) and p.get('locked') is False:
        evidence.append('Cửa đang ở trạng thái MỞ KHÓA (locked=false) — hậu quả vật lý: tấn công đã VÀO ĐƯỢC.')
    return {
        'device': device, 'name': NAME.get(device, device),
        'under_attack': implausible or bool(detection),
        'detection': detection, 'attacker': attacker,
        'diagnosis': diag[0] if diag else 'Chưa xác định',
        'evidence': evidence,
        'severity': {'level': sev[0], 'reason': sev[1]} if sev else None,
        'recommend': diag[1] if diag else None,
        'incident': {'id': (inc or {}).get('id'), 'status': (inc or {}).get('status')} if inc else None,
        'timeline': steps,
        'note': 'Bản tổng hợp do hệ thống dựng bằng quy tắc (Wazuh + Collector + nhật ký SOAR). Không dùng AI.',
    }


PAGE = """<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lab IoT — Giám sát</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--line:#2b3340;--tx:#e6edf3;--mut:#8b949e;
--green:#2ea043;--red:#f85149;--amber:#d29922;--gray:#484f58;--blue:#388bfd;}
*{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--tx);
font-family:-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:16px 22px;border-bottom:1px solid var(--line);display:flex;
align-items:center;gap:18px;flex-wrap:wrap}
h1{font-size:18px;margin:0;font-weight:650} .sub{color:var(--mut);font-size:13px}
.stats{margin-left:auto;display:flex;gap:18px;font-size:13px}
.stat b{font-size:18px;display:block} .stat.red b{color:var(--red)}
.wrap{display:flex;gap:18px;padding:18px 22px;flex-wrap:wrap}
.grid{flex:1;min-width:300px;display:grid;gap:14px;
grid-template-columns:repeat(auto-fill,minmax(190px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:14px;position:relative;transition:.2s;cursor:pointer}
.card:hover{border-color:var(--blue)}
.card .ico{font-size:30px} .card .nm{font-weight:600;margin-top:6px}
.card .val{color:var(--mut);font-size:13px;margin-top:4px;min-height:18px}
.card .badge{margin-top:10px;display:inline-block;font-size:12px;font-weight:600;
padding:3px 10px;border-radius:20px}
.card .diag{margin-top:10px;font-size:12px;line-height:1.55;border-top:1px solid var(--line);padding-top:8px}
.card .diag .d{color:#ff9b94;font-weight:600} .card .diag .r{color:#79c0ff}
.b-normal{background:rgba(46,160,67,.15);color:#56d364}
.b-attack{background:rgba(248,81,73,.18);color:#ff7b72}
.b-contained{background:rgba(56,139,253,.16);color:#79c0ff}
.b-offline{background:rgba(72,79,88,.25);color:#8b949e}
.card.attack{border-color:var(--red);animation:pulse 1.1s infinite}
.card.contained{border-color:var(--blue)} .card.offline{opacity:.55}
@keyframes pulse{0%,100%{box-shadow:0 0 0 0 rgba(248,81,73,.5)}
50%{box-shadow:0 0 0 7px rgba(248,81,73,0)}}
.feed{width:300px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.feed h2{font-size:13px;margin:0 0 10px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}
.ev{display:flex;gap:9px;align-items:baseline;padding:7px 0;border-top:1px solid var(--line);font-size:13px}
.ev:first-of-type{border-top:0} .ev .rid{color:var(--amber);font-variant-numeric:tabular-nums}
.ev .dv{color:var(--mut);margin-left:auto;font-size:12px}
.empty{color:var(--mut);font-size:13px;padding:8px 0}
.age{color:var(--gray);font-size:11px;position:absolute;top:12px;right:14px}
.hint{color:var(--gray);font-size:11px;margin-top:8px}
.ovl{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:flex-start;
justify-content:center;overflow:auto;padding:30px 16px;z-index:50}
.ovl.show{display:flex}
.modal{background:var(--card);border:1px solid var(--line);border-radius:14px;max-width:640px;width:100%;padding:22px}
.modal h2{margin:0;font-size:19px} .modal .close{float:right;cursor:pointer;color:var(--mut);font-size:22px;line-height:1}
.sec{margin-top:16px} .sec .lbl{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}
.pill{display:inline-block;padding:2px 9px;border-radius:14px;font-size:12px;font-weight:600;margin-left:6px}
.p-red{background:rgba(248,81,73,.18);color:#ff7b72} .p-amber{background:rgba(210,153,34,.18);color:#e3b341}
.evi{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-size:13px;line-height:1.6}
.evi .rule{color:var(--amber);font-weight:600}
.tl{list-style:none;margin:0;padding:0} .tl li{position:relative;padding:0 0 12px 20px;border-left:2px solid var(--line);margin-left:4px}
.tl li:last-child{border-left-color:transparent} .tl li::before{content:'';position:absolute;left:-7px;top:3px;
width:11px;height:11px;border-radius:50%;background:var(--blue)} .tl .t{color:var(--gray);font-size:12px;margin-right:8px;font-variant-numeric:tabular-nums}
.modal .note{color:var(--gray);font-size:12px;margin-top:16px;border-top:1px solid var(--line);padding-top:10px}
</style></head><body>
<header><h1>🛰️ Lab IoT — Mô hình giám sát</h1>
<span class="sub">Phát hiện (Wazuh) · Ứng phó (SOAR) — không AI</span>
<div class="stats">
<div class="stat"><b id="s_online">–</b><span>đang hoạt động</span></div>
<div class="stat red"><b id="s_attack">–</b><span>bị tấn công</span></div>
<div class="stat"><b id="s_cont">–</b><span>đã cô lập</span></div>
<div class="stat"><b id="s_upd" style="font-size:13px">–</b><span>cập nhật</span></div>
</div></header>
<div class="wrap"><div class="grid" id="grid"></div>
<div class="feed"><h2>Cảnh báo gần đây</h2><div id="feed"></div></div></div>
<div class="ovl" id="ovl" onclick="if(event.target===this)this.classList.remove('show')"><div class="modal" id="modal"></div></div>
<script>
const LABEL={normal:'Bình thường',attack:'⚠ Đang bị tấn công',contained:'🔒 Đã cô lập',offline:'Mất kết nối'};
async function tick(){
 let d; try{ d=await (await fetch('/api/state')).json(); }catch(e){ return; }
 s_online.textContent=d.summary.online; s_attack.textContent=d.summary.attacks;
 s_cont.textContent=d.summary.contained; s_upd.textContent=d.updated;
 grid.innerHTML=d.devices.map(x=>`
  <div class="card ${x.status}" onclick="openIncident('${x.id}')">
   <div class="age">${x.age!=null?x.age+'s':''}</div>
   <div class="ico">${x.icon}</div><div class="nm">${x.name}</div>
   <div class="val">${x.value}</div>
   <span class="badge b-${x.status}">${LABEL[x.status]}</span>
   ${x.diag?`<div class="diag"><div class="d">🔎 Collector: ${x.diag}</div><div class="r">→ Ứng phó: ${x.recommend}</div></div>`:''}
  </div>`).join('');
 feed.innerHTML = d.feed.length? d.feed.map(e=>`
  <div class="ev"><span class="rid">${e.rule}</span><span>${e.desc}</span>
   <span class="dv">${e.device||''} · ${e.age}s</span></div>`).join('')
  : '<div class="empty">Chưa có cảnh báo.</div>';
}
async function openIncident(id){
 let d; try{ d=await (await fetch('/api/incident?device='+id)).json(); }catch(e){ return; }
 if(d.error) return;
 const det=d.detection;
 const sevPill = d.severity? `<span class="pill ${d.severity.level==='Cao'?'p-red':'p-amber'}">${d.severity.level}</span>`:'';
 modal.innerHTML=`
  <span class="close" onclick="ovl.classList.remove('show')">×</span>
  <h2>${d.name} ${sevPill}</h2>
  <div class="sec"><div class="lbl">Chẩn đoán (máy đang bị gì)</div>
   <div>${d.diagnosis}${d.recommend?` — <b>Đề xuất:</b> ${d.recommend}`:''}</div></div>
  ${det?`<div class="sec"><div class="lbl">Bằng chứng phát hiện — Wazuh rule</div>
    <div class="evi"><span class="rule">Rule ${det.rule}</span> · ${det.desc} · mức ${det.level||'—'}<br>
    Mã cảnh báo Wazuh: ${det.wazuh_id||'—'} · ${det.age}s trước</div></div>`:''}
  ${d.evidence&&d.evidence.length?`<div class="sec"><div class="lbl">Bằng chứng quan sát</div>
    <div class="evi">${d.evidence.join('<br>')}</div></div>`:''}
  ${d.severity?`<div class="sec"><div class="lbl">Mức nguy hiểm</div><div>${d.severity.reason}</div></div>`:''}
  <div class="sec"><div class="lbl">Diễn biến: tấn công → phát hiện → ứng phó${d.incident&&d.incident.status?' · ['+d.incident.status+']':''}</div>
   ${d.timeline&&d.timeline.length?`<ul class="tl">${d.timeline.map(s=>`<li><span class="t">${s.time}</span>${s.label}</li>`).join('')}</ul>`
     :'<div class="hint">Chưa có sự cố trong nhật ký SOAR cho thiết bị này (chạy respond để tạo).</div>'}</div>
  <div class="note">${d.note}</div>`;
 ovl.classList.add('show');
}
tick(); setInterval(tick, 2000);
</script></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype):
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith('/api/state'):
            self._send(json.dumps(build_state()).encode('utf-8'), 'application/json; charset=utf-8')
        elif self.path.startswith('/api/incident'):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            self._send(json.dumps(synthesize(q.get('device', [''])[0])).encode('utf-8'),
                       'application/json; charset=utf-8')
        elif self.path in ('/', '/index.html'):
            self._send(PAGE.encode('utf-8'), 'text/html; charset=utf-8')
        else:
            self.send_error(404)


def main():
    # Singleton: if the port is already taken, another instance is serving — exit quietly
    # so double-clicking the launcher never spawns a second server.
    try:
        httpd = socketserver.ThreadingTCPServer(('127.0.0.1', PORT), Handler)
    except OSError:
        print('Dashboard da chay san o http://127.0.0.1:%d' % PORT, flush=True)
        return
    with httpd:
        print('Lab dashboard: http://127.0.0.1:%d  (Ctrl+C de dung)' % PORT, flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
