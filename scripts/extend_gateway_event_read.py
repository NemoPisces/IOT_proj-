"""Safely add the device-events read permission to an existing physical01-gateway ACL.

This is a narrow migration for the gesture-to-MQTT replay demo. It changes only the
running ACL, keeps a backup, uses a compare-and-swap hash check, reloads Mosquitto,
and verifies the canonical and runtime files match.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from soar.broker_policy import DockerBroker  # noqa: E402
from deploy_physical01_access import (  # noqa: E402
    runtime_read, runtime_replace, reload_auth, write_canonical, sha)

ACL = ROOT / 'infrastructure/mosquitto/acl'
USER = 'user physical01-gateway'
EVENT_READ = 'topic read lab/devices/esp32-s3-01/events'
RECORD = ROOT / 'evidence/local/physical01/gateway-event-read-deployment.json'


def candidate(text):
    lines = text.splitlines()
    hits = [i for i, line in enumerate(lines) if line.strip() == USER]
    if len(hits) != 1:
        raise ValueError('gateway_identity_missing_or_ambiguous')
    start = hits[0]
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].startswith('user ')), len(lines))
    block = lines[start:end]
    if EVENT_READ in block:
        raise ValueError('event_read_already_present')
    # Keep the service scope explicit and append exactly one read permission.
    block.append(EVENT_READ)
    lines[start:end] = block
    return '\n'.join(lines) + '\n'


def main():
    backend = DockerBroker()
    container = backend.identity()
    original = ACL.read_bytes()
    runtime = runtime_read(backend, container, 'acl')
    if original != runtime:
        raise RuntimeError('runtime_canonical_mismatch')
    built = candidate(original.decode()).encode()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup = ROOT / 'infrastructure/secrets' / ('gateway-event-read-backup-' + stamp)
    backup.mkdir(parents=True)
    (backup / 'acl.before').write_bytes(original)
    record = {'status': 'PREPARED', 'container': container, 'backup_directory': str(backup),
              'before_sha256': sha(original), 'after_sha256': sha(built),
              'permission': EVENT_READ}
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    RECORD.write_text(json.dumps(record, indent=2), encoding='utf-8')
    try:
        runtime_replace(backend, container, 'acl', sha(original), built)
        write_canonical(ACL, sha(original), built)
        reload_auth(backend, container)
        if runtime_read(backend, container, 'acl') != built or ACL.read_bytes() != built:
            raise RuntimeError('deployment_not_verified')
        record['status'] = 'DEPLOYED'
        RECORD.write_text(json.dumps(record, indent=2), encoding='utf-8')
        print(json.dumps({'status': 'DEPLOYED', 'permission': EVENT_READ,
                          'container_unchanged': backend.identity() == container}))
    except BaseException:
        current = runtime_read(backend, container, 'acl')
        if sha(current) == sha(built):
            runtime_replace(backend, container, 'acl', sha(built), original)
            write_canonical(ACL, sha(built), original)
            reload_auth(backend, container)
        record['status'] = 'ROLLED_BACK'
        RECORD.write_text(json.dumps(record, indent=2), encoding='utf-8')
        raise


if __name__ == '__main__':
    main()
