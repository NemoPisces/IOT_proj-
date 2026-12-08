"""SC-TAMPER-01: host-side USB readback and authenticated Collector observations."""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from collector.integrity import FILES, canonical


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def mp(port, *args):
    result = subprocess.run([sys.executable, '-m', 'mpremote', 'connect', port, 'resume', *args],
                            capture_output=True, timeout=90)
    if result.returncode:
        # Firmware/config contents must never be copied into diagnostics.
        raise RuntimeError('usb_operation_failed_' + str(result.returncode))
    return result.stdout


def readback(port, folder):
    folder.mkdir(parents=True, exist_ok=True)
    mp(port, 'fs', 'cp', *[':/'+f for f in sorted(FILES)], str(folder))
    return {f: sha(folder/f) for f in sorted(FILES)}


def restart(port):
    now = datetime.now(timezone.utc)
    rtc = (now.year, now.month, now.day, now.weekday(), now.hour, now.minute, now.second, 0)
    mp(port, 'exec', 'import machine; machine.RTC().datetime('+repr(rtc)+')')
    subprocess.run([sys.executable, '-m', 'mpremote', 'connect', port, 'resume', 'reset'],
                   check=True, capture_output=True, timeout=15)


def observe(run, port='COM7', restored=False):
    run = Path(run).resolve()
    manifest = json.loads((run/'manifest.json').read_text())
    for name in FILES:
        if sha(run/'golden'/name) != manifest['hashes'][name]:
            raise ValueError('approved_backup_modified')
    event_id = uuid.uuid4().hex
    actual = readback(port, run/'readback'/event_id)
    changed = sorted(f for f in FILES if actual[f] != manifest['hashes'][f])
    kind = ('device_code_integrity_mismatch' if changed else
            'device_code_integrity_restored' if restored else 'device_code_integrity_match')
    observation = {'event_id':event_id, 'observed_at':datetime.now(timezone.utc).isoformat(),
        'device_id':'esp32-s3-01', 'event_type':kind, 'run_id':manifest['run_id'],
        'approved_release':manifest['release'], 'expected_hashes':manifest['hashes'],
        'observed_hashes':actual}
    key = (ROOT/'.local-deploy/integrity-hmac.key').read_bytes()
    envelope = {'observation':observation,
                'signature':hmac.new(key, canonical(observation), hashlib.sha256).hexdigest()}
    queue = ROOT/'.local-deploy/integrity-queue'
    queue.mkdir(parents=True, exist_ok=True)
    temporary = queue/(event_id+'.tmp')
    temporary.write_text(json.dumps(envelope))
    os.replace(temporary, queue/(event_id+'.json'))
    (run/(kind+'-'+event_id+'.json')).write_text(json.dumps(observation, indent=2))
    restart(port)
    return {'event_id':event_id, 'event_type':kind, 'changed_files':changed,
            'run_id':manifest['run_id'], 'manifest_release':manifest['release']}


def recover(run, port='COM7'):
    run = Path(run)
    manifest = json.loads((run/'manifest.json').read_text())
    for name in FILES:
        if sha(run/'golden'/name) != manifest['hashes'][name]:
            raise ValueError('approved_backup_modified')
    mp(port, 'fs', 'cp', *[str(run/'golden'/f) for f in sorted(FILES)], ':/')
    result = observe(run, port, restored=True)
    if result['changed_files']:
        raise RuntimeError('restore_hash_mismatch')
    (run/'application-restored.json').write_text(json.dumps(result,indent=2))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check','recover'])
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--port', default='COM7')
    args = parser.parse_args()
    print(json.dumps((recover if args.action=='recover' else observe)(args.run, args.port)))


if __name__ == '__main__':
    main()
