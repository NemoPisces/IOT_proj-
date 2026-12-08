"""Read-only SOAR playbook for SC-REPLAY-01 (rule 110150).

Correlates the replayed caller request with any device re-execution, by the caller's original
request_id (nonce) — never by timestamp. It is read-only: it records evidence and whether the
device re-executed; it does NOT block or patch. The fix for replay is at the gateway (preserve
the caller nonce), which this report recommends; containment of the attacker identity, if any,
goes through the normal approve/execute path, not this collector.
"""
from datetime import datetime, timedelta, timezone
import json
import re

RULE = '110150'
REEXEC_EVENTS = {'fan_command_executed', 'command_executed', 'light_command_executed'}


def collect(engine, iid, query):
    row = engine.get(iid)
    if row['rule_id'] != RULE:
        raise ValueError('replay_incident_required')
    evidence = json.loads(row['evidence'])
    primary = query({'size': 2, 'query': {'bool': {'filter': [
        {'ids': {'values': [evidence['document_id']]}}, {'term': {'_index': evidence['index']}}]}}})['hits']['hits']
    if len(primary) != 1:
        raise ValueError('exact_replay_alert_unavailable')
    hit = primary[0]
    s = hit['_source']
    d = s.get('data', {})
    p = d.get('payload', {})
    if (hit.get('_id') != evidence['document_id'] or hit.get('_index') != evidence['index']
            or s.get('manager', {}).get('name') != 'wazuh.manager' or s.get('agent', {}).get('id') != '000'
            or str(s.get('rule', {}).get('id')) != RULE or d.get('source') != 'device'
            or d.get('device_source') != 'gateway_lab' or d.get('event_type') != 'replay_attempt_detected'
            or p.get('identity_basis') != 'broker_acl_protected_topic'):
        raise ValueError('untrusted_replay_evidence')
    nonce = p.get('original_request_id')
    if not isinstance(nonce, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', nonce):
        raise ValueError('untrusted_original_request_id')
    stamp = datetime.fromtimestamp(row['alert_time'], timezone.utc)
    engine.audit(iid, 'evidence_collection_started', action='verify_replay_protection')
    engine.flush_audit()
    try:
        result = query({'size': 100, 'track_total_hits': True, 'sort': [{'timestamp': 'asc'}],
            'query': {'bool': {'filter': [
                {'term': {'manager.name': 'wazuh.manager'}}, {'term': {'agent.id': '000'}},
                {'term': {'data.device_id': 'esp32-s3-01'}},
                {'range': {'timestamp': {'gte': (stamp - timedelta(seconds=120)).isoformat(),
                                         'lte': (stamp + timedelta(seconds=120)).isoformat()}}}]}}})['hits']
        total = result['total']
        replays, reexecs = [], []
        for item in result['hits']:
            src = item['_source']
            data = src.get('data', {})
            pay = data.get('payload', {})
            if (src.get('manager', {}).get('name') != 'wazuh.manager' or src.get('agent', {}).get('id') != '000'
                    or data.get('test_fixture') in (True, 'true')):
                continue
            when = datetime.fromisoformat(src['timestamp'].replace('Z', '+00:00'))
            if when.tzinfo is None or abs((when - stamp).total_seconds()) > 120:
                continue
            etype = data.get('event_type')
            if etype == 'replay_attempt_detected' and pay.get('original_request_id') == nonce:
                replays.append({'index': item['_index'], 'document_id': item['_id'], 'timestamp': src['timestamp'],
                                'result': data.get('result'), 'forwarded_as_fresh_nonce': pay.get('forwarded_as_fresh_nonce'),
                                'gateway_replay_guard': pay.get('gateway_replay_guard')})
            elif etype in REEXEC_EVENTS and data.get('correlation_id') == nonce:
                reexecs.append({'index': item['_index'], 'document_id': item['_id'], 'timestamp': src['timestamp'], 'event_type': etype})
        guard_off = any(r.get('gateway_replay_guard') == 'off' for r in replays)
        device_reexecuted = bool(reexecs) or any(r.get('forwarded_as_fresh_nonce') in (True, 'true') for r in replays)
        verification = ('replay_re_executed_vulnerable_gateway' if device_reexecuted and guard_off else
                        'replay_rejected_gateway_preserved_nonce' if replays and not device_reexecuted else
                        'insufficient_correlated_replay_evidence')
        report = {'kind': 'soar_readonly_replay_evidence', 'action': 'verify_replay_protection', 'incident': iid,
                  'source': 'wazuh_indexer_tls_verified', 'original_request_id': nonce, 'primary': evidence,
                  'replay_events': replays, 'device_reexecutions': reexecs, 'device_reexecuted': device_reexecuted,
                  'gateway_replay_guard_off_observed': guard_off, 'verification': verification,
                  'containment_executed': False, 'physical_effect_verified': False,
                  'fix': 'Gateway phải GIỮ nguyên request_id (nonce) gốc của caller; thiết bị đã chống trùng + TTL nên sẽ loại gói phát lại.',
                  'total_matches': total, 'truncated': total['relation'] != 'eq' or total['value'] > 100,
                  'absence_is_not_proof_of_no_execution': True, 'created_utc': datetime.now(timezone.utc).isoformat()}
        folder = engine.directory / 'investigations'
        folder.mkdir(exist_ok=True)
        path = folder / (iid + '-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.json')
        path.write_text(json.dumps(report, indent=2), encoding='utf-8')
        engine.audit(iid, 'evidence_collection_completed', action='verify_replay_protection', artifact=path.name,
                     records=len(replays) + len(reexecs), verification=verification)
        engine.flush_audit()
        return path
    except Exception as exc:
        code = str(exc) if isinstance(exc, ValueError) and re.fullmatch('[a-z_]{1,80}', str(exc)) else type(exc).__name__
        engine.audit(iid, 'evidence_collection_failed', action='verify_replay_protection', failure_code=code)
        engine.flush_audit()
        raise
