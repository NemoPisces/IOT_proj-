"""Defender recovery helper: publish a restore_baseline request as physical01-responder.

Reads the latest device state from the Collector to learn the current session_id and
boot_id, builds exactly one restore_baseline request, and publishes it to the restore
topic through the responder account (over the broker's loopback listener inside the
container). Fixed command, no caller-supplied arguments; never prints the password.
"""
import binascii
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BROKER = 'hybrid-iot-security-mosquitto-1'
COLLECTOR = 'hybrid-iot-security-collector-1'
DEVICE = 'esp32-s3-01'
RESTORE_TOPIC = 'lab/physical01/' + DEVICE + '/restore'
RESPONDER_CONF = ROOT / 'infrastructure/secrets/physical01/responder.conf'


def _docker(args, data=None):
    flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    result = subprocess.run(['docker'] + args, input=data, capture_output=True,
                            timeout=15, creationflags=flags)
    if result.returncode:
        raise RuntimeError('docker_command_failed')
    return result.stdout.decode('utf-8', 'replace')


def latest_state():
    out = _docker(['exec', COLLECTOR, 'sh', '-c', 'tail -n 120 /data/events.ndjson'])
    state = None
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get('event_type') == 'state' and event.get('device_id') == DEVICE:
            state = event
    if state is None:
        raise RuntimeError('no_recent_device_state')
    physical01 = (state.get('payload') or {}).get('physical01') or {}
    session_id = physical01.get('session_id')
    boot_id = (state.get('device_metadata') or {}).get('boot_id') or state.get('boot_id')
    if not isinstance(session_id, str) or len(session_id) != 32 or not isinstance(boot_id, str) or not boot_id:
        raise RuntimeError('session_or_boot_unavailable')
    return session_id, boot_id, bool(physical01.get('light_suppressed')), physical01.get('mapping_state')


def responder_password():
    for line in RESPONDER_CONF.read_text(encoding='utf-8').splitlines():
        if line.startswith('-P '):
            return line[3:]
    raise RuntimeError('responder_password_missing')


def main():
    session_id, boot_id, suppressed, mapping_state = latest_state()
    request = {'scenario_id': 'SC-PHYSICAL-01', 'session_id': session_id, 'boot_id': boot_id,
               'request_id': binascii.hexlify(os.urandom(8)).decode(), 'issued_at_epoch': int(time.time()),
               'ttl_seconds': 30, 'action': 'restore_baseline'}
    password = responder_password()
    _docker(['exec', BROKER, 'mosquitto_pub', '-h', '127.0.0.1', '-p', '1883',
             '-i', 'physical01-responder', '-u', 'physical01-responder', '-P', password,
             '-t', RESTORE_TOPIC, '-m', json.dumps(request)])
    print(json.dumps({'published': True, 'request_id': request['request_id'],
                      'session_id': session_id, 'boot_id': boot_id,
                      'was_suppressed': suppressed, 'mapping_state': mapping_state}))


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError) as exc:
        print(json.dumps({'published': False, 'error': str(exc)[:120]}))
        sys.exit(1)
