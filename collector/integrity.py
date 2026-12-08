"""Authenticate USB readback observations from the trusted host, never MQTT claims."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from pathlib import Path
from collector.schema import base_event

KINDS = {'device_code_integrity_match', 'device_code_integrity_mismatch',
         'device_code_integrity_restored'}
FILES = {'main.py', 'mqtt_bridge.py', 'command_policy.py'}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def verify_record(record, key, now=None):
    if set(record) != {'observation', 'signature'}:
        raise ValueError('invalid_envelope')
    observation = record['observation']
    if not hmac.compare_digest(hmac.new(key, canonical(observation), hashlib.sha256).hexdigest(),
                               str(record['signature'])):
        raise ValueError('invalid_host_signature')
    expected = {'event_id', 'observed_at', 'device_id', 'event_type', 'run_id',
                'approved_release', 'expected_hashes', 'observed_hashes'}
    if set(observation) != expected or observation['device_id'] != 'esp32-s3-01':
        raise ValueError('invalid_observation')
    if observation['event_type'] not in KINDS:
        raise ValueError('unsupported_observation')
    for field in ('event_id', 'run_id', 'approved_release'):
        if not re.fullmatch(r'[0-9a-f]{32,64}', str(observation[field])):
            raise ValueError('invalid_identifier')
    stamp = datetime.fromisoformat(observation['observed_at'].replace('Z', '+00:00'))
    if stamp.tzinfo is None or not -5 <= (now or datetime.now(timezone.utc)).timestamp()-stamp.timestamp() <= 3600:
        raise ValueError('observation_expired')
    for field in ('expected_hashes', 'observed_hashes'):
        values = observation[field]
        if set(values) != FILES or any(not re.fullmatch('[0-9a-f]{64}', str(v)) for v in values.values()):
            raise ValueError('invalid_hashes')
    changed = sorted(f for f in FILES if observation['expected_hashes'][f] != observation['observed_hashes'][f])
    if bool(changed) != (observation['event_type'] == 'device_code_integrity_mismatch'):
        raise ValueError('hash_verdict_mismatch')
    event = base_event('host_integrity', observation['event_type'], {
        'verification_method': 'usb_host_readback', 'changed_files': changed,
        'approved_release': observation['approved_release'],
        'expected_hashes': observation['expected_hashes'], 'observed_hashes': observation['observed_hashes'],
        'authorization_status': 'controlled_lab_change', 'attacker_identity': 'unknown'},
        device_id='esp32-s3-01', correlation_id=observation['run_id'])
    event.update(event_id=observation['event_id'], observed_at=observation['observed_at'],
                 identity_basis='verified_host_hmac', validation_status='valid')
    return event


class IntegrityTail:
    def __init__(self, directory, keyfile, checkpoint):
        self.directory, self.keyfile, self.checkpoint = Path(directory), Path(keyfile), Path(checkpoint)
        try:
            self.seen = json.loads(self.checkpoint.read_text())
        except FileNotFoundError:
            self.seen = []

    def poll(self, emit):
        if not self.directory.exists() or not self.keyfile.exists():
            return
        key = self.keyfile.read_bytes()
        for path in sorted(self.directory.glob('*.json'), key=lambda p:p.stat().st_mtime)[-256:]:
            if path.name in self.seen or path.stat().st_size > 16384:
                continue
            try:
                event = verify_record(json.loads(path.read_bytes()), key)
            except (ValueError, TypeError, KeyError):
                # An unauthenticated file can never become a containment-eligible alert.
                self.seen.append(path.name)
                continue
            emit(event)
            self.seen.append(path.name)
            self.seen = self.seen[-512:]
            self.checkpoint.write_text(json.dumps(self.seen))
