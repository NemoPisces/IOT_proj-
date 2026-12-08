"""SC-REPLAY-01 (rule 110150): read-only SOAR replay collector + proposal mapping + investigation.

Offline. A temp SQLite engine and a fake Indexer query (no Docker/Wazuh/device). Alert shapes
mirror lab-fixtures/gateway_policy.build_replay_event output.
"""
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'ai-agent'))
from ai_agent.context import build_context
from ai_agent.investigation import build_investigation, CONFIRMED, INFERRED, UNKNOWN
from ai_agent.reasoning import response_proposals
from soar.engine import Engine
from soar.replay_response import collect as collect_replay

NOW = 1_800_000_000.0
IID = 'a' * 32
NONCE = 'fan-R1'
INDEX = 'wazuh-alerts-4.x'
DOC = 'replay-doc-1'


def primary_source(result='success', fresh=True, guard='off'):
    return {'rule': {'id': '110150'}, 'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'},
            'location': '/iot/events.ndjson', 'timestamp': '2027-01-15T08:00:00Z',
            'data': {'source': 'device', 'device_source': 'gateway_lab', 'device_id': 'esp32-s3-01',
                     'event_type': 'replay_attempt_detected', 'result': result, 'correlation_id': NONCE,
                     'payload': {'actor_origin': 'physical01-tester', 'identity_basis': 'broker_acl_protected_topic',
                                 'forwarded_service_identity': 'physical01-gateway', 'original_request_id': NONCE,
                                 'gateway_replay_guard': guard, 'forwarded_as_fresh_nonce': fresh}}}


def reexec_hit():
    return {'_index': INDEX, '_id': 'exec-1', '_source': {'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'},
            'rule': {'id': '110143'}, 'timestamp': '2027-01-15T08:00:01Z',
            'data': {'device_id': 'esp32-s3-01', 'event_type': 'fan_command_executed', 'correlation_id': NONCE, 'payload': {}}}}


def fake_query(fresh=True, guard='off', with_reexec=True):
    primary = {'_index': INDEX, '_id': DOC, '_source': primary_source(fresh=fresh, guard=guard)}

    def query(body):
        flt = body['query']['bool']['filter']
        if any('ids' in f for f in flt):
            return {'hits': {'total': {'value': 1, 'relation': 'eq'}, 'hits': [primary]}}
        hits = [primary] + ([reexec_hit()] if with_reexec else [])
        return {'hits': {'total': {'value': len(hits), 'relation': 'eq'}, 'hits': hits}}
    return query


@pytest.fixture
def engine(tmp_path):
    e = Engine(tmp_path, object(), clock=lambda: NOW)
    e.db.execute('INSERT INTO incidents(id,alert_key,rule_id,device,actor,eligible,status,alert_time,evidence) VALUES(?,?,?,?,?,?,?,?,?)',
                 (IID, 'k', '110150', 'esp32-s3-01', 'physical01-tester', 1, 'awaiting_approval', NOW,
                  json.dumps({'index': INDEX, 'document_id': DOC, 'correlation_id': NONCE})))
    e.flush_audit()
    yield e
    e.db.close()


def audits(engine):
    return [r[0] for r in engine.db.execute('SELECT event_type FROM audit WHERE incident=? ORDER BY seq', (IID,))]


def test_collector_records_replay_re_execution_on_vulnerable_gateway(engine):
    path = collect_replay(engine, IID, fake_query(fresh=True, guard='off', with_reexec=True))
    report = json.loads(Path(path).read_text(encoding='utf-8'))
    assert report['original_request_id'] == NONCE
    assert report['device_reexecuted'] is True and report['gateway_replay_guard_off_observed'] is True
    assert report['verification'] == 'replay_re_executed_vulnerable_gateway'
    assert report['containment_executed'] is False and 'GIỮ' in report['fix']
    assert audits(engine)[-2:] == ['evidence_collection_started', 'evidence_collection_completed']


def test_collector_sees_blocked_replay_when_gateway_preserves_nonce(engine):
    path = collect_replay(engine, IID, fake_query(fresh=False, guard='on', with_reexec=False))
    report = json.loads(Path(path).read_text(encoding='utf-8'))
    assert report['device_reexecuted'] is False and report['verification'] == 'replay_rejected_gateway_preserved_nonce'


def test_collector_rejects_a_non_replay_producer(engine):
    def bad(body):
        hit = {'_index': INDEX, '_id': DOC, '_source': dict(primary_source(), data={'source': 'mosquitto', 'event_type': 'mqtt_publish_denied', 'payload': {}})}
        return {'hits': {'total': {'value': 1, 'relation': 'eq'}, 'hits': [hit]}}
    with pytest.raises(ValueError, match='untrusted_replay_evidence'):
        collect_replay(engine, IID, bad)
    assert 'evidence_collection_failed' not in audits(engine)  # rejected before the started audit


def test_collector_requires_the_matching_rule(engine):
    engine.db.execute("UPDATE incidents SET rule_id='110190' WHERE id=?", (IID,))
    with pytest.raises(ValueError, match='replay_incident_required'):
        collect_replay(engine, IID, fake_query())


def _ctx(payload, actor='physical01-tester'):
    row = {'id': IID, 'rule_id': '110150', 'device': 'esp32-s3-01', 'actor': actor, 'status': 'awaiting_approval',
           'alert_time': 1000, 'evidence': {'index': INDEX, 'document_id': DOC}}
    hit = {'_index': INDEX, '_id': DOC, '_source': {'rule': {'id': '110150'}, 'manager': {'name': 'wazuh.manager'},
           'agent': {'id': '000'}, 'location': '/iot/events.ndjson', 'timestamp': '1970-01-01T00:16:40Z',
           'data': {'source': 'device', 'device_source': 'gateway_lab', 'identity_basis': 'topic_acl_namespace',
                    'event_type': 'replay_attempt_detected', 'correlation_id': NONCE, 'payload': payload}}}
    return build_context(row, hit, [])


def test_investigation_distinguishes_success_from_blocked():
    payload = {'actor_origin': 'physical01-tester', 'identity_basis': 'broker_acl_protected_topic',
               'forwarded_service_identity': 'physical01-gateway', 'original_request_id': NONCE,
               'gateway_replay_guard': 'off', 'forwarded_as_fresh_nonce': True}
    inv = build_investigation(_ctx(payload), [{'event_type': 'fan_command_executed', 'correlation_id': NONCE, 'timestamp': '1970-01-01T00:16:35Z', 'ref': 'alert:x'}],
                              None, None, {'index': INDEX, 'document_id': DOC})
    by = {r['label']: r for r in inv['display_rows']}
    assert 'lỗ hổng' in by['Chế độ chống phát lại của Gateway']['value']
    assert 'THÀNH CÔNG' in by['Kết quả phát lại']['value'] and by['Kết quả phát lại']['status'] == CONFIRMED
    assert by['ESP32 thực thi lại lệnh']['value'] == 'Có'
    assert inv['response_basis']['contain_identity_justified'] is True
    # patched variant
    inv2 = build_investigation(_ctx(dict(payload, gateway_replay_guard='on', forwarded_as_fresh_nonce=False)), [], None, None, {'index': INDEX, 'document_id': DOC})
    by2 = {r['label']: r for r in inv2['display_rows']}
    assert 'BỊ CHẶN' in by2['Kết quả phát lại']['value']


def test_proposal_maps_verify_replay_protection_to_a_readonly_adapter_for_110150():
    ctx = _ctx({'actor_origin': 'physical01-tester', 'original_request_id': NONCE})
    plans = {p['recommendation']: p for p in response_proposals({'recommendation_codes': ['verify_replay_protection']}, ctx)}
    assert plans['verify_replay_protection']['soar_action'] == 'verify_replay_protection'
    assert plans['verify_replay_protection']['requires_operator_approval'] is False
