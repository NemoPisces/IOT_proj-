"""Fixed defensive Docker operations; alert text never becomes a command."""
import hashlib
import json
import subprocess

# Virtual device accounts (temperature-01 … smoke-01) are containable because a KB4-style
# sensor-spoofing / false-data-injection incident isolates the device's own broker identity.
TARGETS = frozenset({'lab-denied-test', 'lab-rate-test', 'physical01-tester', 'esp32-s3-01',
                     'temperature-01', 'door-01', 'motion-01', 'plug-01', 'smoke-01'})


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


def identity_directives(acl, user):
    """`topic ...` lines of exactly one `user` block, or None if the identity is missing/ambiguous."""
    lines = acl.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == 'user ' + user]
    if len(starts) != 1:
        return None
    end = next((i for i in range(starts[0] + 1, len(lines)) if lines[i].strip().startswith('user ')), len(lines))
    return [line.strip() for line in lines[starts[0] + 1:end] if line.strip().startswith('topic ')]


class DockerBroker:
    def __init__(self, sandbox=False):
        self.name = 'hybrid-iot-soar-testbroker' if sandbox else 'hybrid-iot-security-mosquitto-1'
        self.sandbox = sandbox

    def _run(self, args, data=None):
        # Docker Desktop can briefly queue inspect/exec calls while Wazuh and
        # Shuffle process the same alert burst.  Keep the operation bounded,
        # but avoid failing a legitimate containment merely because the engine
        # needed a few extra seconds.
        result = subprocess.run(['docker']+args, input=data, capture_output=True,
                                timeout=30, check=False)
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

    def read_log_window(self, file_id, offset, before=200000, after=60000):
        """Read-only slice of the Mosquitto log that contains `offset` in the file whose
        device:inode is `file_id` (the same id the Collector recorded). Fixed shell program;
        numbers and the file name are validated and passed as positional arguments."""
        import re
        if not re.fullmatch(r'\d{1,12}:\d{1,12}', str(file_id)) or not isinstance(offset, int) or offset < 0:
            raise ValueError('invalid_log_position')
        container = self.identity()
        listing = self._run(['exec', container, 'sh', '-c', "stat -c '%d:%i %n' /mosquitto/log/broker.log*"])
        names = [line.split(' ', 1)[1].strip() for line in listing.splitlines() if line.split(' ', 1)[0] == file_id]
        if not names or not re.fullmatch(r'/mosquitto/log/broker\.log(\.\d+)?', names[0]):
            raise LookupError('broker_log_file_rotated_out_or_unknown')
        start = max(0, offset - before)
        result = subprocess.run(['docker', 'exec', container, 'sh', '-c', 'tail -c +"$1" "$2" | head -c "$3"', 'soar',
                                 str(start + 1), names[0], str(before + after)], capture_output=True, timeout=20, check=False)
        if result.returncode:
            raise RuntimeError('broker_log_read_failed_' + str(result.returncode))
        return names[0], start, result.stdout

    def health_snapshot(self):
        """Fixed read-only operational check; never accepts a model-selected container."""
        names=[self.name,'hybrid-iot-security-collector-1','hybrid-iot-security-command-gateway-1']
        states=json.loads(self._run(['inspect']+names))
        return [{'service':item['Name'].lstrip('/'),'container_id':item['Id'],
            'running':item['State']['Running'],
            'health':item['State'].get('Health',{}).get('Status','not_configured'),
            'restart_count':item['RestartCount']} for item in states]

    def network_topology(self):
        """Fixed read-only topology check: which Docker network(s) the broker sits on, with each
        network's subnet, gateway and the broker's own address. Lets the analysis say whether an
        address Suricata saw is the Docker gateway (NAT) instead of guessing from its shape."""
        import re
        info = json.loads(self._run(['inspect', self.name]))[0]
        topology = []
        for name, data in (info['NetworkSettings'].get('Networks') or {}).items():
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,80}', name):
                continue
            config = json.loads(self._run(['network', 'inspect', name]))[0]
            for pool in (config.get('IPAM', {}).get('Config') or []):
                topology.append({'network': name, 'subnet': pool.get('Subnet'), 'gateway': pool.get('Gateway'),
                                 'broker_address': data.get('IPAddress')})
        return topology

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
