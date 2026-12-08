"""Fixed defensive Docker operations; alert text never becomes a command."""
import hashlib
import json
import subprocess

TARGETS = frozenset({'lab-denied-test', 'lab-rate-test', 'physical01-tester'})


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def restricted_acl(original, target):
    if target not in TARGETS:
        raise ValueError('identity_not_allowlisted')
    # Mosquitto accepts comments as whole lines, not trailing directive text.
    directive = 'topic deny #'
    lines = original.splitlines()
    matching = [i for i, line in enumerate(lines) if line.strip() == 'user '+target]
    if len(matching) != 1:
        raise ValueError('ambiguous_or_missing_identity')
    start = matching[0]+1
    end = next((i for i in range(start, len(lines)) if lines[i].strip().startswith('user ')), len(lines))
    if directive in (line.strip() for line in lines[start:end]):
        raise ValueError('identity_already_restricted_outside_this_incident')
    lines[start:start] = ['# SOAR managed containment', directive]
    return '\n'.join(lines)+'\n'


class DockerBroker:
    def __init__(self, sandbox=False):
        self.name = 'hybrid-iot-soar-testbroker' if sandbox else 'hybrid-iot-security-mosquitto-1'
        self.sandbox = sandbox

    def _run(self, args, data=None):
        result = subprocess.run(['docker']+args, input=data, capture_output=True,
                                timeout=10, check=False)
        if result.returncode:
            # Do not leak arbitrary process output into incident records.
            raise RuntimeError('broker_operation_failed_'+str(result.returncode))
        return result.stdout.decode('utf-8')

    def identity(self):
        result = json.loads(self._run(['inspect', self.name]))[0]
        labels = result['Config'].get('Labels') or {}
        allowed = (labels.get('hybrid-iot.soar-sandbox') == 'true') if self.sandbox else (
            labels.get('com.docker.compose.project') == 'hybrid-iot-security' and
            labels.get('com.docker.compose.service') == 'mosquitto')
        if not allowed or not result['State']['Running']:
            raise RuntimeError('unexpected_broker_identity_or_state')
        return result['Id']

    def read(self):
        container = self.identity()
        acl = self._run(['exec', container, 'cat', '/tmp/broker-auth/acl'])
        if len(acl.encode()) > 65536:
            raise ValueError('acl_too_large')
        return container, acl

    def replace(self, container, expected_hash, candidate):
        if self.identity() != container:
            raise RuntimeError('broker_recreated')
        if len(candidate.encode()) > 65536 or len(expected_hash) != 64:
            raise ValueError('invalid_policy_snapshot')
        # Constant shell program. Only validated SHA256 is a positional argument;
        # ACL bytes are stdin, never shell code. CAS refuses concurrent edits.
        command = ('test "$(sha256sum /tmp/broker-auth/acl | cut -d " " -f1)" = "$1" || exit 42; '
                   'umask 077; cat > /tmp/broker-auth/acl.soar-next && '
                   'chmod 600 /tmp/broker-auth/acl.soar-next && '
                   'mv /tmp/broker-auth/acl.soar-next /tmp/broker-auth/acl')
        self._run(['exec', '-i', container, '/bin/sh', '-c', command, 'soar', expected_hash], candidate.encode())
        # Signal the actual Mosquitto child, not the PID-1 wrapper shell.
        self._run(['exec', container, '/bin/sh', '-c', 'kill -HUP "$(pidof mosquitto)"'])
        current_container, actual = self.read()
        if current_container != container or digest(actual) != digest(candidate):
            raise RuntimeError('policy_install_not_verified')
