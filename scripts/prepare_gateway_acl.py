"""Build a reviewable ACL candidate for the lab confused-deputy gateway. Never writes the
running config or any credential. Additive only: it keeps every existing line, grants the
EXISTING physical01-tester one extra request topic (to reach the gateway, NOT device commands),
subscribes the device to the FORWARD topic, and appends a new physical01-gateway service block."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TESTER_REQUEST = 'topic write lab/requests/physical01-tester/esp32-s3-01'
DEVICE_FORWARD = 'topic read lab/physical01/esp32-s3-01/forward'
GATEWAY_BLOCK = ['user physical01-gateway',
                 'topic read lab/requests/physical01-tester/esp32-s3-01',
                 'topic read lab/devices/esp32-s3-01/state',
                 'topic read lab/devices/esp32-s3-01/status',
                 'topic read lab/devices/esp32-s3-01/events',
                 'topic write lab/physical01/esp32-s3-01/forward',
                 'topic write lab/devices/esp32-s3-01/events']


def _one(lines, needle):
    hits = [i for i, line in enumerate(lines) if line.strip() == needle]
    if len(hits) != 1:
        raise ValueError('ambiguous_or_missing_' + needle.replace(' ', '_'))
    return hits[0]


def candidate(acl):
    lines = acl.splitlines()
    if any(line.strip() == 'user physical01-gateway' for line in lines):
        raise ValueError('gateway_identity_already_present_review_manually')
    if not any(line.strip() == 'user physical01-tester' for line in lines):
        raise ValueError('tester_identity_absent_run_deploy_physical01_access_first')
    # Device subscribes FORWARD (insert right after its unique user line).
    device = _one(lines, 'user esp32-s3-01')
    lines[device + 1:device + 1] = [DEVICE_FORWARD]
    # Tester gains exactly one extra request topic toward the gateway. Recompute the index
    # after the earlier insertion so the write lands inside the tester block.
    tester = _one(lines, 'user physical01-tester')
    lines[tester + 1:tester + 1] = [TESTER_REQUEST]
    out = '\n'.join(lines) + '\n'
    # Hard invariant: the tester block must still never reach device commands or restore.
    block = out.split('user physical01-tester\n', 1)[1].split('\nuser ', 1)[0]
    if '/commands' in block or '/restore' in block:
        raise ValueError('tester_block_would_gain_forbidden_write')
    return out + '\n'.join(GATEWAY_BLOCK) + '\n'


def main():
    path = ROOT / 'infrastructure/mosquitto/acl'
    original = path.read_text(encoding='utf-8')
    folder = ROOT / 'evidence/local/physical01/gateway-plan'
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / 'acl.candidate'
    built = candidate(original)
    target.write_text(built, encoding='utf-8')
    print(json.dumps({'candidate': str(target),
                      'baseline_sha256': hashlib.sha256(original.encode()).hexdigest(),
                      'candidate_sha256': hashlib.sha256(built.encode()).hexdigest(),
                      'running_acl_modified': False, 'credentials_modified': False}))


if __name__ == '__main__':
    main()
