"""Run labeled synthetic fixtures through Wazuh logtest, never live ingestion."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = str(ROOT / 'infrastructure/wazuh/local/compose.yml')


def fixtures():
    cases = [('acl_denied', 'mqtt_publish_denied', 'mosquitto', 110101, {'actor_id': 'lab-denied-test'}),
             ('offline', 'device_timeout', 'collector', 110103, {'timeout_seconds': 35}),
             ('integrity', 'telemetry_integrity_anomaly', 'collector', 110104,
              {'reasons': ['temperature_c_implausible']}),
             ('recovery', 'device_recovered', 'collector', 110105, {})]
    for name, kind, source, expected, payload in cases:
        yield name, [dict(schema_version=1, event_type=kind, source=source,
                         device_id='fixture-01', payload=payload, test_fixture=True)], expected
    yield 'rate', [dict(schema_version=1, event_type='gateway_request_rejected',
                       source='command_gateway', identity_basis='mqtt_acl_request_topic',
                       device_id='plug-01', payload={'reason':'rate_limited'},
                       test_fixture=True, event_id=f'fixture-rate-{i}') for i in range(5)], 110107
    yield 'suricata_marker', [dict(timestamp='2026-10-31T06:00:00Z', event_type='alert', alert={'signature_id': 1000001},
                                  test_fixture=True)], 110110
    yield 'normal_negative', [dict(schema_version=1, event_type='heartbeat',
                                   source='device', device_id='fixture-normal',
                                   payload={'status': 'ONLINE'}, test_fixture=True)], None
    yield 'rate_separate_devices_negative', [dict(schema_version=1,
        event_type='command_executed', source='mqtt', device_id=f'fixture-separated-{i}',
        payload={}, test_fixture=True, event_id=f'fixture-separated-event-{i}')
        for i in range(25)], None
    yield 'soar_audit', [dict(schema_version=1, source='soar', event_type='action_dry_run',
        payload={}, test_fixture=True)], 110120
    yield 'soar_failure', [dict(schema_version=1, source='soar', event_type='action_failed',
        payload={}, test_fixture=True)], 110121


def main():
    out = ROOT / 'evidence/local/phase6/logtest'
    out.mkdir(parents=True, exist_ok=True)
    results = []
    for name, events, expected in fixtures():
        data = '\n'.join(json.dumps(e) for e in events) + '\n'
        result = subprocess.run(['docker', 'compose', '-f', COMPOSE, 'exec', '-T',
            'wazuh.manager', '/var/ossec/bin/wazuh-logtest'], input=data,
            text=True, capture_output=True, timeout=60)
        output = result.stdout + result.stderr
        (out / (name + '.txt')).write_text(output, encoding='utf-8')
        if expected is None:
            forbidden = (110101, 110103, 110104, 110107, 110110)
            passed = result.returncode == 0 and not any(f"id: '{rule}'" in output for rule in forbidden)
        else:
            passed = result.returncode == 0 and f"id: '{expected}'" in output
        results.append({'case': name, 'expected_rule': expected, 'passed': passed,
                        'evidence_type': 'synthetic_logtest_not_live_ingestion'})
    (out / 'results.json').write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
    if not all(r['passed'] for r in results):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
