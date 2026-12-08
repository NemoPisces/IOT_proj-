"""Mosquitto log parser and session resolver. Standard library only.

Shared by the Collector (forward enrichment) and the SOAR/AI investigation (read-back of the
raw broker log), so both interpret the log identically. Facts here are exactly what Mosquitto
wrote; nothing is guessed. Mosquitto does not log message payloads or the client-supplied
client id when `use_username_as_clientid true`, so those are never produced by this module.
"""
import hashlib
import re
from datetime import datetime

LINE = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z): (?P<msg>.*)$')
PUB = r"\(d(?P<dup>\d), q(?P<qos>\d), r(?P<retain>\d), m(?P<mid>\d+), '(?P<topic>.*)', \.\.\. \((?P<bytes>\d+) bytes\)\)"
RULES = (
    ('conn_attempt', re.compile(r'^New connection from (?P<peer>\S+) on port (?P<lport>\d+)\.$')),
    # A client that closes immediately after the TCP connect may never send
    # enough TLS bytes for Mosquitto to print "New connection ... on port".
    # Mosquitto logs those attempts as an SSL handshake failure instead.  In
    # this lab the SSL listener is 8883, so these lines are equivalent bounded
    # connection attempts for the rate detector.
    ('conn_attempt', re.compile(r'^Client connection from (?P<source_ip>[0-9A-Fa-f:.]+) failed: .*SSL routines::')),
    ('connect', re.compile(r"^New client connected from (?P<peer>\S+) as (?P<client_id>\S+) \(p(?P<proto>\d+), c(?P<clean>\d+), k(?P<keepalive>\d+)(?:, u'(?P<username>[^']*)')?\)\.$")),
    ('connack', re.compile(r'^Sending CONNACK to (?P<client_id>\S+) \((?P<session_present>\d+), (?P<rc>\d+)\)$')),
    ('denied_publish', re.compile(r'^Denied PUBLISH from (?P<client_id>\S+) ' + PUB + '$')),
    ('recv_publish', re.compile(r'^Received PUBLISH from (?P<client_id>\S+) ' + PUB + '$')),
    ('send_publish', re.compile(r'^Sending PUBLISH to (?P<client_id>\S+) ' + PUB + '$')),
    ('puback', re.compile(r'^Sending PUBACK to (?P<client_id>\S+) \(m(?P<mid>\d+), rc(?P<rc>\d+)\)$')),
    ('subscribe', re.compile(r'^Received SUBSCRIBE from (?P<client_id>\S+)$')),
    ('disconnect_req', re.compile(r'^Received DISCONNECT from (?P<client_id>\S+)$')),
    ('disconnect', re.compile(r'^Client (?P<client_id>\S+) (?:disconnected|closed its connection)\.$')),
    ('disconnect', re.compile(r'^Client (?P<client_id>\S+) has exceeded timeout, disconnecting\.$')),
    ('disconnect', re.compile(r'^Socket error on client (?P<client_id>\S+), disconnecting\.$')),
)
PROTOCOLS = {'3': 'MQTT 3.1', '4': 'MQTT 3.1.1', '5': 'MQTT 5'}
PUBACK_REASONS = {'0': 'Success', '16': 'No matching subscribers', '128': 'Unspecified error', '135': 'Not authorized'}
INTERNAL_CLIENTS = {'healthcheck', 'collector', 'command-gateway'}


def split_peer(peer):
    """`ip:port` -> (ip, port). Mosquitto prints IPv6 without brackets, so split on the last colon."""
    ip, _, port = peer.rpartition(':')
    return ip, int(port) if port.isdigit() else None


def parse_line(line, offset=None):
    """Return a normalized event dict or None. `line` may carry a trailing newline."""
    text = line.rstrip('\r\n')
    match = LINE.match(text)
    if not match:
        return None
    for kind, rule in RULES:
        found = rule.match(match['msg'])
        if not found:
            continue
        event = {'kind': kind, 'ts': match['ts'], 'offset': offset,
                 # Same hash the Collector stores as raw_sha256: it hashes the line including its newline.
                 'line_sha256': hashlib.sha256((text + '\n').encode('utf-8', 'replace')).hexdigest()}
        data = found.groupdict()
        if 'source_ip' in data:
            event['ip'] = data.pop('source_ip')
            event['port'] = None
            event['lport'] = 8883
            event['connection_result'] = 'tls_handshake_failed'
        if 'peer' in data:
            event['ip'], event['port'] = split_peer(data.pop('peer'))
        for key, value in data.items():
            if value is None:
                continue
            event[key] = int(value) if key in ('lport', 'keepalive', 'mid', 'bytes', 'qos', 'rc') and value.isdigit() else value
        if kind == 'connect':
            event['protocol'] = PROTOCOLS.get(event.pop('proto', ''), 'MQTT (không rõ phiên bản)')
            event['clean_start'] = event.pop('clean', None) == '1'
        if 'retain' in event:
            event['retain'] = event['retain'] == '1'
            event['dup'] = event.get('dup') == '1'
        return event
    return None


def parse_lines(raw_lines, base_offset=0):
    """Parse lines of a byte window; offsets are byte offsets of each line start in the file."""
    events, offset = [], base_offset
    for raw in raw_lines:
        data = raw if isinstance(raw, (bytes, bytearray)) else raw.encode('utf-8')
        event = parse_line(data.decode('utf-8', 'replace'), offset)
        if event:
            events.append(event)
        offset += len(data)
    return events


def build_sessions(events):
    """Group events into client sessions in file order.

    A session starts at `connect` and ends at `disconnect` for the same client id. With
    use_username_as_clientid only one live session per client id can exist, so assigning
    later events by client id is exact, not a timing guess. A new connect with a client id
    that is still live closes the old session as 'replaced'."""
    live, sessions, attempts = {}, [], {}
    for event in events:
        kind, cid = event['kind'], event.get('client_id')
        if kind == 'conn_attempt':
            attempts[(event['ip'], event['port'])] = event
            continue
        if kind == 'connect':
            if cid in live:
                live[cid]['closed_by'] = 'replaced_by_new_connection'
            session = {'client_id': cid, 'username': event.get('username'), 'ip': event['ip'], 'port': event['port'],
                       'protocol': event['protocol'], 'clean_start': event['clean_start'], 'keepalive': event['keepalive'],
                       'listener_port': (attempts.get((event['ip'], event['port'])) or {}).get('lport'),
                       'connected_at': event['ts'], 'connect_offset': event['offset'], 'closed_at': None, 'closed_by': None,
                       'events': [event]}
            live[cid] = session
            sessions.append(session)
            continue
        session = live.get(cid)
        if session is None:
            continue
        session['events'].append(event)
        if kind == 'disconnect':
            session['closed_at'], session['closed_by'] = event['ts'], 'client_or_broker_disconnect'
            del live[cid]
    return sessions


def find_session(sessions, offset):
    """Session that contains the event written at `offset` (exact, by log position)."""
    for session in sessions:
        if any(e['offset'] == offset for e in session['events']):
            return session
    return None


def mqtt_topic_matches(topic_filter, topic):
    """MQTT wildcard match (+ single level, # multi level)."""
    f, t = topic_filter.split('/'), topic.split('/')
    for i, part in enumerate(f):
        if part == '#':
            return True
        if i >= len(t) or (part != '+' and part != t[i]):
            return False
    return len(f) == len(t)


def session_report(events, offset):
    """Everything the broker log proves about the session that wrote the event at `offset`.

    Pure function over parsed events (tests feed it fixtures). `complete` is True only when both
    the connect line and the session end were inside the window, which is what makes statements
    about absent events (no SUBSCRIBE, no delivery) safe to call confirmed."""
    session = find_session(build_sessions(events), offset)
    if session is None:
        return {'available': False, 'reason': 'event_or_its_session_not_in_log_window'}
    first, last = session['connect_offset'], session['events'][-1]['offset']
    target = next(e for e in session['events'] if e['offset'] == offset)
    span = [e for e in events if first <= e['offset'] <= last]
    denied = [e for e in session['events'] if e['kind'] == 'denied_publish']
    pubacks = {e['mid']: e['rc'] for e in session['events'] if e['kind'] == 'puback'}
    topic = target.get('topic')
    delivered = [{'to': e['client_id'], 'topic': e['topic'], 'offset': e['offset'], 'ts': e['ts']}
                 for e in span if e['kind'] == 'send_publish' and topic and e['topic'] == topic]
    return {'available': True, 'complete': bool(session['closed_at']), 'target': target,
            'session': {k: v for k, v in session.items() if k != 'events'},
            'timeline': [{'kind': e['kind'], 'ts': e['ts'], 'offset': e['offset'], 'line_sha256': e['line_sha256'],
                          **{k: e[k] for k in ('mid', 'rc', 'topic', 'bytes', 'qos') if k in e}} for e in session['events']],
            'denied_in_session': [{'mid': e['mid'], 'topic': e['topic'], 'bytes': e['bytes'], 'qos': e['qos'], 'ts': e['ts'],
                                   'offset': e['offset'], 'puback_rc': pubacks.get(e['mid'])} for e in denied],
            'subscribes': [e['ts'] for e in session['events'] if e['kind'] == 'subscribe'],
            'delivered_target_topic': delivered}


def classify_address(ip):
    """What kind of address the broker saw. A Docker bridge gateway means NAT, not the sender."""
    import ipaddress
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return 'invalid'
    if address.is_loopback:
        return 'loopback'
    if address.version == 4 and address in ipaddress.ip_network('172.16.0.0/12') and int(address) % 256 == 1:
        return 'docker_bridge_gateway'
    if address.is_private:
        return 'private_lan'
    return 'public'


class SessionTracker:
    """Remembers, per client id, the connection a later 'Denied PUBLISH' belongs to.

    Fed with EVERY broker log line in file order. With use_username_as_clientid there is at most
    one live session per client id, so the match is exact. State is persisted (bounded) so a
    Collector restart does not lose sessions that are still open."""
    LIMIT = 64
    BURST_THRESHOLD = 20
    BURST_WINDOW_SECONDS = 5
    BURST_COOLDOWN_SECONDS = 10

    def __init__(self, path=None):
        import json
        self.path, self.live, self.attempts = path, {}, {}
        self.rate_attempts, self.rate_last_emit = {}, {}
        if path is not None:
            try:
                self.live = json.loads(open(path, encoding='utf-8').read())
            except (OSError, ValueError):
                self.live = {}

    def _save(self):
        if self.path is None:
            return
        import json
        import os
        try:
            if len(self.live) > self.LIMIT:
                for key in sorted(self.live, key=lambda k: self.live[k]['connected_at'])[:len(self.live) - self.LIMIT]:
                    del self.live[key]
            temp = str(self.path) + '.tmp'
            with open(temp, 'w', encoding='utf-8') as stream:
                stream.write(json.dumps(self.live))
            os.replace(temp, self.path)
        except OSError:
            pass  # losing the cache only costs session context, never an event

    def observe(self, line, offset=None):
        event = parse_line(line, offset)
        if event is None:
            return None
        kind = event['kind']
        if kind == 'conn_attempt':
            self.attempts[(event['ip'], event['port'])] = event['lport']
            if len(self.attempts) > 256:
                self.attempts.pop(next(iter(self.attempts)))
            # This derives a bounded connection-rate signal from Mosquitto's
            # own log, so detection does not depend on Suricata. It proves a
            # burst only; it does not prove service disruption or intent.
            try:
                stamp = datetime.fromisoformat(event['ts'].replace('Z', '+00:00')).timestamp()
            except (KeyError, TypeError, ValueError):
                stamp = None
            if stamp is not None:
                history = [item for item in self.rate_attempts.get(event['ip'], [])
                           if 0 <= stamp - item[0] <= self.BURST_WINDOW_SECONDS]
                history.append((stamp, event))
                self.rate_attempts[event['ip']] = history[-128:]
                last = self.rate_last_emit.get(event['ip'], float('-inf'))
                if len(history) >= self.BURST_THRESHOLD and stamp - last >= self.BURST_COOLDOWN_SECONDS:
                    event['connection_burst'] = {
                        'attempts': len(history),
                        'threshold': self.BURST_THRESHOLD,
                        'window_seconds': self.BURST_WINDOW_SECONDS,
                        'source_ip': event['ip'],
                        'listener_port': event['lport'],
                    }
                    self.rate_last_emit[event['ip']] = stamp
        elif kind == 'connect':
            self.live[event['client_id']] = {
                'ip': event['ip'], 'port': event['port'], 'protocol': event['protocol'], 'keepalive': event['keepalive'],
                'clean_start': event['clean_start'], 'listener_port': self.attempts.get((event['ip'], event['port'])),
                'connected_at': event['ts'], 'username': event.get('username')}
            self._save()
        elif kind == 'disconnect' and event['client_id'] in self.live:
            del self.live[event['client_id']]
            self._save()
        return event

    def session_for(self, client_id):
        return self.live.get(client_id)
