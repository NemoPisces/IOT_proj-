"""Approved lab GATEWAY auth/ACL deployment: add the physical01-gateway service identity and
its least-privilege ACL scope, with snapshots, CAS checks, in-container password hashing and a
guarded rollback. Mirrors scripts/deploy_physical01_access.py and reuses its audited primitives.

Preconditions: physical01-tester/responder already deployed (DEPLOYED). Never weakens TLS/auth;
the gateway account only reads the tester request + device state/status and writes the FORWARD and
device events topics. Run with --apply-approved or --rollback-approved after the diff is reviewed.
"""
import argparse
from datetime import datetime, timezone
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from soar.broker_policy import DockerBroker  # noqa: E402
from prepare_gateway_acl import candidate  # noqa: E402
from provision_mqtt import restrict_directory  # noqa: E402
from deploy_physical01_access import (  # noqa: E402
    sha, usernames, runtime_read, runtime_replace, reload_auth, write_canonical, docker)

USER = 'physical01-gateway'
ACL = ROOT / 'infrastructure/mosquitto/acl'
PASSWORDS = ROOT / 'infrastructure/secrets/password_file'
LOCAL = ROOT / 'infrastructure/secrets/physical01'
ACTIVE = ROOT / 'evidence/local/physical01/gateway-deployment.json'


def append_hash(original, additional):
    existing = usernames(original)
    if USER in existing:
        raise ValueError('gateway_identity_already_exists')
    if usernames(additional) != [USER]:
        raise ValueError('unexpected_new_identity')
    body = [line for line in additional.decode().splitlines() if line]
    if len(body) != 1 or not body[0].split(':', 1)[1].startswith('$7$'):
        raise ValueError('new_password_not_hashed')
    return original + (b'' if original.endswith(b'\n') else b'\n') + additional


def rollback(record, backend):
    container = record['container']
    if backend.identity() != container:
        raise RuntimeError('rollback_broker_identity_changed')
    folder = Path(record['backup_directory'])
    for name, path in (('acl', ACL), ('password_file', PASSWORDS)):
        expected = {record['before'][name], record['after'][name]}
        if sha(path.read_bytes()) not in expected or sha(runtime_read(backend, container, name)) not in expected:
            raise RuntimeError('rollback_conflict_requires_reconciliation')
    for name, path in (('password_file', PASSWORDS), ('acl', ACL)):
        original = (folder / (name + '.before')).read_bytes()
        current = runtime_read(backend, container, name)
        runtime_replace(backend, container, name, sha(current), original)
        write_canonical(path, sha(path.read_bytes()), original)
    reload_auth(backend, container)
    record['status'] = 'ROLLED_BACK'
    ACTIVE.write_text(json.dumps(record, indent=2), encoding='utf-8')


def deploy():
    backend = DockerBroker()
    container = backend.identity()
    if ACTIVE.exists():
        record = json.loads(ACTIVE.read_text())
        if record['status'] == 'DEPLOYED':
            if record['container'] != container:
                raise RuntimeError('deployment_container_changed')
            for name, path in (('acl', ACL), ('password_file', PASSWORDS)):
                if sha(path.read_bytes()) != record['after'][name] or sha(runtime_read(backend, container, name)) != record['after'][name]:
                    raise RuntimeError('deployment_drift_requires_review')
            print(json.dumps({'status': 'DEPLOYED', 'idempotent': True, 'account': USER}))
            return
        raise RuntimeError('existing_deployment_requires_review')
    if not LOCAL.exists():
        raise RuntimeError('run_deploy_physical01_access_first')
    before = {'acl': ACL.read_bytes(), 'password_file': PASSWORDS.read_bytes()}
    for name, data in before.items():
        if runtime_read(backend, container, name) != data:
            raise RuntimeError('runtime_canonical_mismatch')
    # candidate() enforces: tester present, gateway absent, additive, tester keeps no command/restore.
    next_acl = candidate(before['acl'].decode()).encode()
    if USER in usernames(before['password_file']):
        raise ValueError('identity_already_exists')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    folder = ROOT / 'infrastructure/secrets' / ('gateway-backup-' + stamp)
    folder.mkdir()
    restrict_directory(folder)
    for name, data in before.items():
        (folder / (name + '.before')).write_bytes(data)
    credential = secrets.token_urlsafe(32)
    (LOCAL / 'gateway.conf').write_text('-u ' + USER + '\n-P ' + credential + '\n', encoding='utf-8')
    (LOCAL / 'gateway.pw').write_text(credential + '\n', encoding='utf-8')
    restrict_directory(LOCAL)
    # Hash the new user inside the running image; no secret in argv/output.
    program = ('set -eu; umask 077; stage=$(mktemp /tmp/gateway-password.XXXXXX); '
               'trap \'rm -f "$stage"\' EXIT; cat > "$stage"; '
               'mosquitto_passwd -U "$stage"; cat "$stage"')
    plain = (USER + ':' + credential + '\n').encode()
    hashed = docker(backend, ['exec', '-i', container, '/bin/sh', '-c', program], plain).encode()
    after = {'acl': next_acl, 'password_file': append_hash(before['password_file'], hashed)}
    record = {'status': 'PREPARED', 'timestamp': datetime.now(timezone.utc).isoformat(), 'container': container,
              'backup_directory': str(folder), 'private_profiles': str(LOCAL),
              'before': {name: sha(value) for name, value in before.items()},
              'after': {name: sha(value) for name, value in after.items()}, 'account': USER}
    ACTIVE.parent.mkdir(parents=True, exist_ok=True)
    ACTIVE.write_text(json.dumps(record, indent=2), encoding='utf-8')
    try:
        for name, path in (('password_file', PASSWORDS), ('acl', ACL)):
            runtime_replace(backend, container, name, record['before'][name], after[name])
            write_canonical(path, record['before'][name], after[name])
        reload_auth(backend, container)
        for name, path in (('acl', ACL), ('password_file', PASSWORDS)):
            if runtime_read(backend, container, name) != after[name] or path.read_bytes() != after[name]:
                raise RuntimeError('deployment_not_verified')
        record['status'] = 'DEPLOYED'
        ACTIVE.write_text(json.dumps(record, indent=2), encoding='utf-8')
    except BaseException:
        try:
            rollback(record, backend)
        except Exception:
            record['status'] = 'ROLLBACK_FAILED'
            ACTIVE.write_text(json.dumps(record, indent=2), encoding='utf-8')
        raise
    print(json.dumps({'status': record['status'], 'account': USER, 'private_profiles': str(LOCAL),
                      'container_unchanged': backend.identity() == container,
                      'broker_restart_performed': False, 'forward_request_sent': False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--apply-approved', action='store_true')
    group.add_argument('--rollback-approved', action='store_true')
    args = parser.parse_args()
    if args.apply_approved:
        deploy()
    else:
        record = json.loads(ACTIVE.read_text())
        rollback(record, DockerBroker())
        print(json.dumps({'status': record['status']}))


if __name__ == '__main__':
    main()
