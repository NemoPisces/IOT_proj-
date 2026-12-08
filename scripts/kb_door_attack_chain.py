"""KB-door — attacker runs on Kali; this script runs only defender-side steps, no AI.

Mô hình: tấn công VÀO ĐƯỢC rồi mới phòng thủ.
  attack  : chạy trên Kali bằng `attack.py door --execute`; dùng credential command-gateway của lab.
  detect  : collector thấy door-01 báo locked=false -> Wazuh rule 110210 (cửa ảo bị mở khóa).
  respond : người vận hành phê duyệt -> khóa cửa lại (gửi set_lock=true) -> cửa về LOCKED.
  verify  : cửa locked=true trở lại.

Run from PROJECT with the venv:
    .\\.venv\\Scripts\\python.exe scripts\\kb_door_attack_chain.py respond --operator <name> --approve
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CREDS = ROOT / 'infrastructure' / 'secrets' / 'credentials.json'
BROKER = 'hybrid-iot-security-mosquitto-1'
COLLECTOR = 'hybrid-iot-security-collector-1'
MANAGER = 'hybrid-iot-siem-wazuh.manager-1'
MQTT_IMAGE = 'eclipse-mosquitto:2.0.22'
DEVICE = 'door-01'
CONTROLLER = 'command-gateway'          # credential bộ điều khiển (giả định bị lộ)
TOPIC = 'lab/devices/door-01/commands'
RULE = '110210'
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


def docker(*args, timeout=45):
    return subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout, creationflags=NO_WINDOW)


def net_name():
    out = docker('inspect', BROKER, '--format',
                 '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')
    return (out.stdout or '').strip() or 'hybrid-iot-security_iot_net'


def send_lock(locked, cid):
    """Publish a set_lock command to the door as the controller credential."""
    pw = json.loads(CREDS.read_text(encoding='utf-8'))[CONTROLLER]
    now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    msg = json.dumps({'command_id': cid, 'issued_at': now, 'ttl_seconds': 45,
                      'action': 'set_lock', 'locked': locked}, separators=(',', ':'))
    docker('run', '--rm', '--network', net_name(), MQTT_IMAGE, 'mosquitto_pub',
           '-h', 'mosquitto', '-p', '1883', '-i', CONTROLLER, '-u', CONTROLLER, '-P', pw,
           '-t', TOPIC, '-m', msg, '-q', '1')


def door_locked():
    """Latest reported lock state of the door (True/False/None)."""
    out = docker('exec', COLLECTOR, 'sh', '-c',
                 'tail -n 120 /data/events.ndjson | grep -a \'"event_type":"state"\' '
                 '| grep -a \'"device_id":"door-01"\' | tail -n 1')
    try:
        return json.loads(out.stdout.strip()).get('payload', {}).get('locked')
    except (ValueError, AttributeError):
        return None


def wazuh_count(rule):
    out = docker('exec', MANAGER, 'sh', '-c',
                 "tail -n 500 /var/ossec/logs/alerts/alerts.json | grep -Fc '" + rule + "'")
    try:
        return int((out.stdout or '0').strip() or '0')
    except ValueError:
        return 0


def cmd_detect(args):
    print('Waiting up to %ds for Wazuh rule %s (cửa bị mở khóa) ...' % (args.timeout, RULE), flush=True)
    deadline = time.monotonic() + args.timeout
    n = 0
    while time.monotonic() < deadline:
        n = wazuh_count(RULE)
        if n > 0:
            break
        time.sleep(3)
    print(json.dumps({'step': 'detect', 'rule': RULE, 'alerts_in_recent_window': n, 'detected': n > 0}, indent=2))
    return 0 if n > 0 else 1


def cmd_respond(args):
    if not args.operator or not args.approve:
        print('Refusing: response needs --operator <name> and --approve (human-in-the-loop).', file=sys.stderr)
        return 2
    send_lock(True, 'resp-relock-' + str(int(time.time())))   # khóa cửa lại
    time.sleep(6)
    locked = door_locked()
    print(json.dumps({'step': 'respond', 'operator': args.operator, 'action': 're-lock door (set_lock=true)',
                      'door_locked_now': locked,
                      'result': 'ĐÃ KHÓA LẠI — khôi phục trạng thái an toàn' if locked is True else 'chưa khóa được'},
                     ensure_ascii=False, indent=2))
    return 0 if locked is True else 1


def cmd_verify(args):
    locked = door_locked()
    print(json.dumps({'step': 'verify', 'door_locked': locked,
                      'state': 'LOCKED (an toàn)' if locked is True else 'UNLOCKED (còn phơi nhiễm)' if locked is False else 'chưa rõ'},
                     ensure_ascii=False, indent=2))
    return 0 if locked is True else 1


def cmd_restore(args):
    send_lock(True, 'restore-' + str(int(time.time())))
    time.sleep(5)
    print(json.dumps({'step': 'restore', 'door_locked': door_locked()}, indent=2))
    return 0


def cmd_status(args):
    print(json.dumps({'door_locked': door_locked(), 'recent_110210_alerts': wazuh_count(RULE)}, indent=2))
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    d = sub.add_parser('detect'); d.add_argument('--timeout', type=int, default=50)
    r = sub.add_parser('respond'); r.add_argument('--operator'); r.add_argument('--approve', action='store_true')
    sub.add_parser('verify')
    sub.add_parser('restore')
    sub.add_parser('status')
    args = p.parse_args()
    return {'detect': cmd_detect, 'respond': cmd_respond,
            'verify': cmd_verify, 'restore': cmd_restore, 'status': cmd_status}[args.command](args) or 0


if __name__ == '__main__':
    sys.exit(main())
