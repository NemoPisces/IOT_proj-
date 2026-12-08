"""Bounded SIEM validation using lab identities and virtual devices only."""
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import ssl
import subprocess
import time
import urllib.request
import uuid

import paho.mqtt.client as mqtt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'evidence/local/phase6/live'
SIEM = ['docker', 'compose', '-f', str(ROOT/'infrastructure/wazuh/local/compose.yml')]


def run(args, check=True, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, check=check, timeout=60, **kwargs)


def index_query(credentials, started, rule_ids=None):
    allowed={'110101','110102','110103','110104','110105','110107','110108','110110','110120','110121'}
    selected=['110101','110103','110104','110105','110107','110108','110110'] if rule_ids is None else rule_ids
    if not isinstance(selected,list) or not selected or not all(isinstance(rule,str) and rule in allowed for rule in selected):
        raise ValueError('unsupported_read_only_rule_query')
    body = {'size': 100, 'query': {'bool': {'filter': [
        {'range': {'timestamp': {'gte': started}}},
        {'terms': {'rule.id': selected}}
    ]}}}
    config = '\n'.join(['silent', 'show-error', 'fail',
        'cacert = "/usr/share/wazuh-indexer/config/certs/root-ca.pem"',
        f'user = "admin:{credentials["admin"]}"',
        'url = "https://wazuh.indexer:9200/wazuh-alerts-*/_search"',
        'header = "Content-Type: application/json"',
        'data = ' + json.dumps(json.dumps(body))])
    # Binary stdin preserves LF across Windows -> Linux; curl config rejects CRLF.
    result = subprocess.run(SIEM + ['exec', '-T', 'wazuh.indexer', 'curl', '--config', '-'],
                            input=(config+'\n').encode(), capture_output=True, check=True, timeout=60)
    return json.loads(result.stdout)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    credentials = json.loads((ROOT/'infrastructure/wazuh/local/credentials.json').read_text())
    mqtt_creds = json.loads((ROOT/'infrastructure/secrets/credentials.json').read_text())
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                         client_id='command-gateway', protocol=mqtt.MQTTv5)
    client.username_pw_set('command-gateway', mqtt_creds['command-gateway'])
    connected = queue.Queue()
    client.on_connect = lambda c, u, f, reason, p: connected.put(reason.value)
    changed_temperature = False
    gateway_stopped = False
    smoke_stopped = False
    sensor_started = False
    command_ids = []

    def command(device, mode):
        cid = uuid.uuid4().hex
        data = {'command_id': cid, 'issued_at': datetime.now(timezone.utc).isoformat(),
                'ttl_seconds': 30, 'action': 'set_mode', 'mode': mode}
        info = client.publish(f'lab/devices/{device}/commands', json.dumps(data), qos=1, retain=False)
        info.wait_for_publish(timeout=5)
        if not info.is_published():
            raise RuntimeError('Lab command acknowledgement timed out')
        command_ids.append(cid)

    try:
        denied = run([str(ROOT/'.venv/Scripts/python.exe'), str(ROOT/'scripts/mqtt_client.py'),
            'pub', '--user', 'lab-denied-test', '--topic', 'lab/devices/esp32-s3-01/commands',
            '--message', 'PHASE6_DENIED_MARKER'], check=False)
        if denied.returncode != 1 or '135' not in denied.stdout:
            raise RuntimeError('Expected ACL denial reason 135 not observed')
        (OUT/'acl-denial.txt').write_text(denied.stdout)
        # Avoid replacing the live gateway's same-username session.
        run(['docker', 'stop', 'hybrid-iot-security-command-gateway-1'])
        gateway_stopped = True
        client.connect('127.0.0.1', 1884, 20)
        client.loop_start()
        if connected.get(timeout=10) != 0:
            raise RuntimeError('Lab gateway identity rejected')
        changed_temperature = True
        command('temperature-01', 'unrealistic')
        # 25 harmless mode settings to a simulated plug, at 3 commands/second.
        # No physical fan topic is used, and no plug ON/OFF state is changed.
        for _ in range(25):
            command('plug-01', 'normal')
            time.sleep(1/3)
        command('temperature-01', 'normal')
        changed_temperature = False
        client.disconnect()
        client.loop_stop()
        run(['docker', 'start', 'hybrid-iot-security-command-gateway-1'])
        gateway_stopped = False

        run(['docker', 'stop', 'hybrid-iot-security-smoke-1'])
        smoke_stopped = True
        time.sleep(5)
        run(['docker', 'start', 'hybrid-iot-security-smoke-1'])
        smoke_stopped = False
        broker = run(['docker', 'ps', '--filter', 'label=com.docker.compose.project=hybrid-iot-security',
                      '--filter', 'label=com.docker.compose.service=mosquitto', '--format', '{{.ID}}']).stdout.strip()
        env = dict(os.environ, BROKER_CONTAINER_ID=broker)
        sensor = ['docker', 'compose', '-f', str(ROOT/'infrastructure/compose.sensor.yml')]
        run(sensor+['up', '-d', '--force-recreate'], env=env)
        sensor_started = True
        time.sleep(4)
        run([str(ROOT/'.venv/Scripts/python.exe'), str(ROOT/'scripts/mqtt_client.py'),
             'pub', '--user', 'lab-denied-test', '--topic', 'lab/test/lab-denied-test/events',
             '--message', 'PHASE5_VISIBILITY_MARKER'])
        deadline = time.monotonic()+60
        expected = {'110101', '110104', '110106', '110108', '110110'}
        while True:
            response = index_query(credentials, started)
            hits = response.get('hits', {}).get('hits', [])
            found = {hit['_source']['rule']['id'] for hit in hits}
            if expected <= found or time.monotonic() > deadline:
                break
            time.sleep(3)
        (OUT/'indexed-alerts.json').write_text(json.dumps(response, indent=2), encoding='utf-8')
        context = ssl.create_default_context(cafile=str(ROOT/'infrastructure/wazuh/local/config/wazuh_indexer_ssl_certs/root-ca.pem'))
        request = urllib.request.Request('https://localhost:8443/api/status')
        request.add_header('Authorization', 'Basic '+base64.b64encode(
            ('admin:'+credentials['admin']).encode()).decode())
        with urllib.request.urlopen(request, context=context, timeout=30) as result:
            dashboard_status = result.status
            status = json.load(result)
        (OUT/'dashboard-status.json').write_text(json.dumps(status, indent=2))
        summary = {'started_utc': started, 'indexed_rule_ids': sorted(found),
            'expected_rule_ids': sorted(expected), 'missing_rules': sorted(expected-found),
            'dashboard_http_status': dashboard_status, 'command_ids': command_ids,
            'rate_test': {'count': 25, 'rate_per_second': 3, 'device': 'plug-01',
                          'note': 'Simulated device, no physical switching'},
            'evidence_type': 'live_producer_to_collector_to_wazuh_to_indexer'}
        (OUT/'summary.json').write_text(json.dumps(summary, indent=2))
        print(json.dumps({k: v for k, v in summary.items() if k != 'command_ids'}, indent=2))
        if expected-found or dashboard_status != 200:
            raise SystemExit(1)
    finally:
        try:
            if changed_temperature and client.is_connected():
                command('temperature-01', 'normal')
        finally:
            client.disconnect()
            client.loop_stop()
            if gateway_stopped:
                run(['docker', 'start', 'hybrid-iot-security-command-gateway-1'])
            if smoke_stopped:
                run(['docker', 'start', 'hybrid-iot-security-smoke-1'])
            if sensor_started:
                run(['docker', 'compose', '-f', str(ROOT/'infrastructure/compose.sensor.yml'), 'stop'], env=env)


def report_existing(started):
    """Verify already generated evidence without repeating device operations."""
    credentials = json.loads((ROOT/'infrastructure/wazuh/local/credentials.json').read_text())
    response = index_query(credentials, started)
    hits = response.get('hits', {}).get('hits', [])
    found = sorted({hit['_source']['rule']['id'] for hit in hits})
    (OUT/'indexed-alerts.json').write_text(json.dumps(response, indent=2))
    context = ssl.create_default_context(cafile=str(ROOT/'infrastructure/wazuh/local/config/wazuh_indexer_ssl_certs/root-ca.pem'))
    request = urllib.request.Request('https://localhost:8443/api/status')
    request.add_header('Authorization', 'Basic '+base64.b64encode(('admin:'+credentials['admin']).encode()).decode())
    with urllib.request.urlopen(request, context=context, timeout=30) as result:
        status = json.load(result)
        dashboard_http_status = result.status
    (OUT/'dashboard-status.json').write_text(json.dumps(status, indent=2))
    expected = {'110101', '110104', '110106', '110108', '110110'}
    summary = {'evidence_since_utc': started, 'indexed_rule_ids': found,
        'missing_rules': sorted(expected-set(found)), 'dashboard_http_status': dashboard_http_status,
        'evidence_type': 'live_producer_to_collector_to_wazuh_to_indexer',
        'scope': 'Availability via graceful OFFLINE; heartbeat timeout separately tested with logtest only'}
    (OUT/'summary.json').write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    if expected-set(found):
        raise SystemExit(1)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-since', help='Read evidence only; UTC ISO timestamp')
    args = parser.parse_args()
    if args.report_since:
        report_existing(args.report_since)
    else:
        main()
