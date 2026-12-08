"""KB4 defender-side workflow for a sensor spoof sent from Kali (virtual IoT, no AI).

Chain: Kali attack -> detect -> respond (operator-approved) -> verify -> restore.
Detection is Wazuh rule 110104; response is the audited SOAR CLI (one-time token + ACL
compare-and-swap). This Windows script never creates the attack; it only handles defense and cleanup.

Run from the PROJECT directory with the project venv, e.g.:
    .venv\\Scripts\\python.exe scripts/kb4_attack_chain.py respond --operator <name> --approve
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'virtual-devices' / 'temperature' / 'config.json'
DB = ROOT / 'evidence' / 'local' / 'soar' / 'incidents.sqlite3'
SENSOR = 'hybrid-iot-security-temperature-1'
BROKER = 'hybrid-iot-security-mosquitto-1'
MANAGER = 'hybrid-iot-siem-wazuh.manager-1'
DEVICE = 'temperature-01'
RULE = '110104'


def docker(*args, timeout=30):
    return subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)


def soar(*args, timeout=120):
    return subprocess.run([sys.executable, '-m', 'soar', *args], cwd=str(ROOT),
                          capture_output=True, text=True, timeout=timeout)


def set_mode(mode):
    cfg = json.loads(CONFIG.read_text(encoding='utf-8'))
    old = cfg.get('mode')
    cfg['mode'] = mode
    CONFIG.write_text(json.dumps(cfg, separators=(',', ':')), encoding='utf-8')
    docker('restart', SENSOR)
    return old


def wazuh_count(rule):
    out = docker('exec', MANAGER, 'sh', '-c',
                 "tail -n 600 /var/ossec/logs/alerts/alerts.json | grep -Fc '" + rule + "'")
    try:
        return int((out.stdout or '0').strip() or '0')
    except ValueError:
        return 0


def latest_incident(status):
    if not DB.exists():
        return None
    d = sqlite3.connect(str(DB)); d.row_factory = sqlite3.Row
    try:
        row = d.execute("SELECT id FROM incidents WHERE rule_id=? AND actor=? AND status=? "
                        "ORDER BY alert_time DESC LIMIT 1", (RULE, DEVICE, status)).fetchone()
        return row['id'] if row else None
    finally:
        d.close()


def contained():
    out = docker('exec', BROKER, 'sh', '-c', "grep -c 'SOAR managed containment' /tmp/broker-auth/acl")
    return (out.stdout or '0').strip() not in ('', '0')


def cmd_detect(args):
    print('Waiting up to %ds for Wazuh rule %s ...' % (args.timeout, RULE), flush=True)
    deadline = time.monotonic() + args.timeout
    count = 0
    while time.monotonic() < deadline:
        count = wazuh_count(RULE)
        if count > 0:
            break
        time.sleep(3)
    print(json.dumps({'step': 'detect', 'rule': RULE, 'alerts_in_recent_window': count,
                      'detected': count > 0}, indent=2))
    return 0 if count > 0 else 1


def cmd_respond(args):
    if not args.operator or not args.approve:
        print('Refusing: response needs --operator <name> and --approve (human-in-the-loop).', file=sys.stderr)
        return 2
    sync = soar('sync')
    iid = latest_incident('awaiting_approval')
    if not iid:
        print(json.dumps({'step': 'respond', 'status': 'no_eligible_incident',
                          'hint': 'run attack + detect first; alert must be < 10 min old'}, indent=2))
        return 1
    reason = 'KB4: isolate spoofing sensor ' + DEVICE + ' (false data injection)'
    appr = soar('approve', iid, '--action', 'restrict', '--reason', reason, '--confirm-target', DEVICE)
    try:
        approval_file = json.loads(appr.stdout)['approval_file']
    except (ValueError, KeyError):
        print('approve failed:\n' + (appr.stdout or '') + (appr.stderr or ''), file=sys.stderr)
        return 1
    ex = soar('execute', iid, '--action', 'restrict', '--approval-file', approval_file)
    print(json.dumps({'step': 'respond', 'incident': iid, 'operator': args.operator,
                      'execute': ex.stdout.strip(), 'contained': contained()}, indent=2))
    return 0


def cmd_verify(args):
    out = docker('exec', BROKER, 'sh', '-c',
                 "grep -i '" + DEVICE + "' /mosquitto/log/broker.log | grep -i denied | tail -n 3")
    lines = [l for l in (out.stdout or '').splitlines() if l.strip()]
    print(json.dumps({'step': 'verify', 'acl_contained': contained(),
                      'recent_denials': lines}, indent=2))
    return 0 if lines else 1


def cmd_restore(args):
    iid = latest_incident('contained_pending_verification')
    result = {'step': 'restore'}
    if iid:
        appr = soar('approve', iid, '--action', 'restore', '--reason', 'KB4 cleanup: lift containment',
                    '--confirm-target', DEVICE)
        try:
            approval_file = json.loads(appr.stdout)['approval_file']
            soar('execute', iid, '--action', 'restore', '--approval-file', approval_file)
            result['containment_lifted'] = not contained()
        except (ValueError, KeyError):
            result['containment_lifted'] = False
    else:
        result['note'] = 'no contained incident to restore'
    old = set_mode('normal')
    result.update(sensor_mode_before=old, sensor_mode_now='normal')
    print(json.dumps(result, indent=2))
    return 0


def _plausible(t, h):
    return (isinstance(t, (int, float)) and -40 <= t <= 85) and (isinstance(h, (int, float)) and 0 <= h <= 100)


def _age_seconds(iso):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(str(iso).replace('Z', '+00:00'))).total_seconds()
    except (ValueError, TypeError):
        return 1e9


def latest_reading():
    out = docker('exec', 'hybrid-iot-security-collector-1', 'sh', '-c',
                 'grep -a \'"event_type":"telemetry"\' /data/events.ndjson '
                 '| grep -a \'"device_id":"temperature-01"\' | tail -n 1')
    try:
        e = json.loads(out.stdout.strip()); p = e.get('payload', {})
        return p.get('temperature_c'), p.get('humidity_percent'), _age_seconds(e.get('collected_at'))
    except (ValueError, AttributeError):
        return None, None, 1e9


def cmd_watch(args):
    """Live observation panel: run `attack`/`respond` in another window and watch the signals change."""
    try:
        while True:
            t, h, age = latest_reading()
            fresh = age < 20
            spoof = (t is not None and not _plausible(t, h))
            cont = contained()
            n = wazuh_count(RULE)
            if cont:
                banner = 'DA CHAN  -  cam bien bi co lap, khong con nhan du lieu'
            elif spoof and fresh:
                banner = '>>>  DANG BI TAN CONG  <<<  (so do vuot nguong vat ly)'
            elif spoof:
                banner = 'Nghi van: so do bat thuong nhung khong con moi'
            else:
                banner = 'Binh thuong'
            os.system('cls' if os.name == 'nt' else 'clear')
            print('============  KB4 - GIAM SAT CAM BIEN  temperature-01  ============')
            print('')
            print('  So do moi nhat : temperature = %-7s C   humidity = %-7s %%' % (t, h))
            print('  Moi cach day   : %s giay' % ('%.0f' % age if age < 1e8 else '--'))
            print('  Tinh hop ly    : %s' % ('BAT THUONG (false data injection)' if spoof else 'hop ly'))
            print('  Wazuh 110104   : %d canh bao (cua so gan day)' % n)
            print('  Co lap SOAR    : %s' % ('DA CHAN publish cua cam bien' if cont else 'chua co lap'))
            print('')
            print('  TRANG THAI >>>  %s' % banner)
            print('')
            print('  (cap nhat %.0fs/lan - Ctrl+C de dung)' % args.interval)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print('')
        return 0


def cmd_status(args):
    cfg = json.loads(CONFIG.read_text(encoding='utf-8'))
    print(json.dumps({'sensor_mode': cfg.get('mode'), 'acl_contained': contained(),
                      'recent_110104_alerts': wazuh_count(RULE)}, indent=2))
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    d = sub.add_parser('detect'); d.add_argument('--timeout', type=int, default=45)
    r = sub.add_parser('respond'); r.add_argument('--operator'); r.add_argument('--approve', action='store_true')
    sub.add_parser('verify')
    sub.add_parser('restore')
    sub.add_parser('status')
    w = sub.add_parser('watch'); w.add_argument('--interval', type=float, default=2.0)
    args = p.parse_args()
    return {'detect': cmd_detect, 'respond': cmd_respond,
            'verify': cmd_verify, 'restore': cmd_restore, 'status': cmd_status,
            'watch': cmd_watch}[args.command](args) or 0


if __name__ == '__main__':
    sys.exit(main())
