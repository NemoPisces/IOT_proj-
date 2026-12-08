"""Offline tests for the SOAR run projection, playbook catalogue, rejection and the HTTP views.

Temporary SQLite journal only. No Docker, broker, Wazuh, model or device is touched.
"""
import http.client
import json
from pathlib import Path
import sqlite3
import sys
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'ai-agent')); sys.path.insert(0, str(ROOT / 'scenario-runner'))
from soar import playbooks, runs
from soar.engine import Engine

NOW = 1_800_000_000.0
IID = 'a' * 32


@pytest.fixture
def engine(tmp_path):
    e = Engine(tmp_path, object(), clock=lambda: NOW)
    yield e
    e.db.close()


def add(engine, rule='110101', status='review_required', eligible=0, age=60, iid=IID, actor='lab-denied-test'):
    engine.db.execute('INSERT INTO incidents(id,alert_key,rule_id,device,actor,eligible,status,alert_time,evidence) VALUES(?,?,?,?,?,?,?,?,?)',
                      (iid, 'key-' + iid, rule, 'esp32-s3-01', actor, eligible, status, NOW - age,
                       json.dumps({'index': 'wazuh-alerts-test', 'document_id': 'doc-' + iid[:4], 'correlation_id': 'cid-1'})))
    engine.audit(iid, 'incident_created', rule_id=rule)
    engine.flush_audit()
    return iid


def view(engine, iid=IID, report=None, jobs=None):
    ro = sqlite3.connect(engine.directory / 'incidents.sqlite3')
    try:
        return runs.build_run(ro, iid, report, jobs, now=NOW)
    finally:
        ro.close()


def node(run, key):
    return next(n for n in run['nodes'] if n['key'] == key)


def status(run):
    return {n['key']: n['status'] for n in run['nodes']}


def llm_report(proposals):
    return {'backend': 'ollama_agent', 'fallback_reason': None, 'schema_version': 2, 'response_proposals': proposals}


def proposal(code, action, executable, mutating=True):
    return {'recommendation': code, 'soar_action': action, 'target': None, 'executable_after_approval': executable,
            'requires_operator_approval': mutating, 'policy_reason': 'ok' if executable else 'identity_status_or_freshness_gate_failed'}


def test_fresh_incident_shows_only_what_happened(engine):
    s = status(view(engine, add(engine)))
    assert s['alert_received'] == s['incident_created'] == 'success'
    assert s['ai_analysis'] == 'pending' and s['evidence_collection'] == 'pending'
    assert s['execute_response'] == 'skipped' and s['approval'] == 'skipped'
    assert s['verification'] == 'pending' and s['report_closure'] == 'pending'


def test_every_node_has_an_allowed_status_and_a_component(engine):
    run = view(engine, add(engine))
    assert [n['key'] for n in run['nodes']] == ['alert_received', 'incident_created', 'rule_analysis', 'ai_analysis', 'evidence_collection',
                                                'recommendation', 'approval', 'execute_response', 'verification', 'report_closure']
    assert all(n['status'] in runs.STATUSES and n['component'] and n['title'] for n in run['nodes'])


def test_waiting_for_approval_only_while_the_gate_is_open(engine):
    fresh = add(engine, status='awaiting_approval', eligible=1, age=60)
    assert node(view(engine, fresh), 'approval')['status'] == 'waiting_approval'
    stale = add(engine, status='awaiting_approval', eligible=1, age=3600, iid='b' * 32)
    n = node(view(engine, stale), 'approval')
    assert n['status'] == 'skipped' and 'Hết hạn' in n['label']


def test_ai_suggestion_is_not_an_execution(engine):
    add(engine, rule='110200', status='review_required', age=120)
    report = llm_report([proposal('restore_light_auto', 'restore_light_auto', True)])
    run = view(engine, report=report)
    options = node(run, 'recommendation')['output']['options']
    assert options[0]['mutating'] is True
    assert node(run, 'recommendation')['status'] == 'success'
    assert node(run, 'approval')['status'] == 'waiting_approval'
    assert node(run, 'execute_response')['status'] == 'skipped' and 'chưa được phê duyệt' in node(run, 'execute_response')['label']


def test_fallback_report_is_never_shown_as_ai_success(engine):
    add(engine)
    run = view(engine, report={'backend': 'deterministic_fallback', 'fallback_reason': 'local_model_unavailable_or_timeout'})
    assert node(run, 'ai_analysis')['status'] == 'failed' and node(run, 'recommendation')['status'] == 'skipped'


def test_ai_lifecycle_from_audit(engine):
    add(engine)
    engine.audit(IID, 'analysis_started', provider='ollama', model='m', mode='fast_two_layer')
    assert node(view(engine, jobs={'ai_job': {'active': True, 'incident': IID}}), 'ai_analysis')['status'] == 'running'
    engine.audit(IID, 'analysis_completed', backend='ollama_agent', provider='ollama', latency_ms={'total_ms': 5000}, secret_token='SHOULD-NOT-SHOW')
    engine.flush_audit()
    run = view(engine)
    ai = node(run, 'ai_analysis')
    assert ai['status'] == 'success' and ai['output']['latency_ms'] == {'total_ms': 5000}
    assert 'SHOULD-NOT-SHOW' not in json.dumps(run)
    engine.audit(IID, 'analysis_failed', backend='deterministic_fallback', fallback_reason='local_model_unavailable_or_timeout')
    engine.flush_audit()
    assert node(view(engine), 'ai_analysis')['status'] == 'failed'


def test_other_incidents_running_job_does_not_light_this_node(engine):
    add(engine)
    assert node(view(engine, jobs={'ai_job': {'active': True, 'incident': 'f' * 32}}), 'ai_analysis')['status'] == 'pending'


def test_evidence_collection_states_come_from_audit(engine):
    add(engine)
    engine.audit(IID, 'evidence_collection_started', action='review_acl'); engine.flush_audit()
    assert node(view(engine), 'evidence_collection')['status'] == 'running'
    engine.audit(IID, 'evidence_collection_failed', action='review_acl', failure_code='exact_primary_alert_unavailable'); engine.flush_audit()
    n = node(view(engine), 'evidence_collection')
    assert n['status'] == 'failed' and n['error'] == 'exact_primary_alert_unavailable'
    engine.audit(IID, 'evidence_collection_completed', action='review_acl', verification='broker_denial_correlated_and_current_acl_read'); engine.flush_audit()
    assert node(view(engine), 'evidence_collection')['status'] == 'success'


def test_rejection_is_recorded_and_final(engine):
    add(engine, status='awaiting_approval', eligible=1)
    with pytest.raises(ValueError, match='invalid_rejection_reason'):
        engine.reject(IID, 'op', 'x')
    assert engine.reject(IID, 'analyst-1', 'Bằng chứng chưa đủ để cô lập') == 'rejected'
    with pytest.raises(ValueError, match='response_already_rejected'):
        engine.reject(IID, 'analyst-1', 'Bằng chứng chưa đủ để cô lập')
    with pytest.raises(ValueError, match='operator_rejected_response_for_this_incident'):
        engine.approve(IID, 'restrict', 'analyst-1', 'phê duyệt sau khi đã từ chối')
    engine.flush_audit()
    run = view(engine)
    assert node(run, 'approval')['status'] == 'success' and 'TỪ CHỐI' in node(run, 'approval')['label']
    assert node(run, 'approval')['output']['operator'] == 'analyst-1'
    assert node(run, 'execute_response')['status'] == 'skipped' and 'bị từ chối' in node(run, 'execute_response')['label']


def test_cannot_reject_a_closed_incident(engine):
    add(engine, status='closed')
    with pytest.raises(ValueError, match='incident_already_closed'):
        engine.reject(IID, 'op', 'Không cần phản hồi')


def test_light_recovery_not_blocked_after_rejection(engine):
    from soar import light_response
    add(engine, rule='110200')
    engine.reject(IID, 'op', 'Không muốn khôi phục lúc này')
    with pytest.raises(ValueError, match='operator_rejected_response_for_this_incident'):
        light_response.recover(engine, IID, lambda q: {}, lambda c: None, ROOT, 'op', advice_validated=True)


def test_one_time_token_cannot_be_replayed(tmp_path):
    """The demo claims duplicate approval/replay is blocked: a second execute must not touch the broker again."""
    class Broker:
        def __init__(self): self.acl = 'user lab-denied-test\ntopic write lab/test/lab-denied-test/events\n'; self.replaced = 0
        def read(self): return 'c1', self.acl
        def replace(self, container, expected_hash, candidate): self.acl = candidate; self.replaced += 1
    broker = Broker(); e = Engine(tmp_path, broker, clock=lambda: NOW)
    add(e, status='awaiting_approval', eligible=1, age=60)
    token = e.approve(IID, 'restrict', 'op', 'Wazuh evidence reviewed')
    assert e.execute(IID, 'restrict', token, dry_run=False)['status'] == 'contained_pending_verification'
    assert e.execute(IID, 'restrict', token, dry_run=False)['idempotent'] is True
    assert broker.replaced == 1
    with pytest.raises(ValueError):
        e.execute(IID, 'restore', token, dry_run=False)  # a token is scoped to its own action
    assert broker.replaced == 1
    e.db.close()


def test_physical_effect_stays_unverified_until_the_operator_confirms(engine):
    add(engine, rule='110200')
    engine.audit(IID, 'light_recovery_approved', operator='op', approval_basis='analyst_override'); engine.flush_audit()
    engine.audit(IID, 'light_recovery_request_published', command_id='c1', mode='auto'); engine.flush_audit()
    ladder = {l['key']: l['state'] for l in view(engine)['verification_ladder']}
    assert ladder['accepted'] == 'confirmed' and ladder['device_ack'] == 'not_observed' and ladder['state_verified'] == 'not_observed'
    assert status(view(engine))['verification'] != 'success'
    engine.audit(IID, 'light_auto_restored_verified', command_id='c1'); engine.flush_audit()
    run = view(engine)
    ladder = {l['key']: l['state'] for l in run['verification_ladder']}
    assert ladder['device_ack'] == ladder['state_verified'] == 'confirmed' and ladder['physical_effect'] == 'not_verified'
    assert node(run, 'verification')['status'] == 'success' and 'vật lý: chưa xác minh' in node(run, 'verification')['label']
    engine.audit(IID, 'light_physical_recovery_operator_confirmed', operator='op'); engine.flush_audit()
    assert {l['key']: l['state'] for l in view(engine)['verification_ladder']}['physical_effect'] == 'confirmed'


def test_device_silent_means_unverified_not_success(engine):
    add(engine, rule='110200')
    engine.audit(IID, 'light_recovery_approved', operator='op', approval_basis='analyst_override'); engine.flush_audit()
    engine.audit(IID, 'light_recovery_request_published', command_id='c1'); engine.flush_audit()
    engine.audit(IID, 'light_recovery_failed', command_id='c1', hold_retained=True); engine.flush_audit()
    run = view(engine)
    assert node(run, 'execute_response')['status'] == 'failed'
    assert {l['key']: l['state'] for l in run['verification_ladder']}['device_ack'] == 'failed'
    assert node(run, 'verification')['status'] == 'failed'


def test_acl_change_is_not_presented_as_an_esp32_effect(engine):
    add(engine)
    engine.audit(IID, 'approval_granted', action='restrict', operator='op'); engine.flush_audit()
    engine.audit(IID, 'action_started', action='restrict'); engine.flush_audit()
    engine.audit(IID, 'action_completed', action='restrict', verification='policy_hash_only_requires_mqtt_probe'); engine.flush_audit()
    ladder = {l['key']: l['state'] for l in view(engine)['verification_ladder']}
    assert ladder['device_ack'] == 'not_applicable' and ladder['physical_effect'] == 'not_applicable'


def test_timeline_is_ordered_labelled_and_redacted(engine):
    add(engine)
    engine.audit(IID, 'evidence_collection_started', action='review_acl', token='SECRET', before_acl='user x'); engine.flush_audit()
    timeline = view(engine)['timeline']
    assert [t['event_type'] for t in timeline][:3] == ['alert_received', 'incident_created', 'evidence_collection_started']
    assert all(t['label'] for t in timeline) and 'SECRET' not in json.dumps(timeline) and 'user x' not in json.dumps(timeline)


def test_overview_counts_come_from_the_journal(engine):
    add(engine, status='awaiting_approval', eligible=1, age=30)
    add(engine, iid='b' * 32, status='awaiting_approval', eligible=1, age=7200)
    engine.audit(IID, 'analysis_completed', latency_ms={'total_ms': 4000}); engine.audit(IID, 'analysis_completed', latency_ms={'total_ms': 8000})
    engine.audit(IID, 'evidence_collection_failed', failure_code='x'); engine.flush_audit()
    ro = sqlite3.connect(engine.directory / 'incidents.sqlite3')
    o = runs.overview(ro, {'job': {'active': True}, 'ai_job': {}}, now=NOW)
    assert o['total_incidents'] == 2 and o['waiting_approval'] == 1 and o['running_workflows'] == 1
    assert o['ai_analyses_24h'] == 2 and o['ai_latency_ms_median_24h'] == 6000 and o['ai_latency_ms_max_24h'] == 8000
    assert o['failed_workflows_24h'] == 1


def test_overview_has_no_invented_numbers_when_empty(engine):
    o = runs.overview(sqlite3.connect(engine.directory / 'incidents.sqlite3'), None, now=NOW)
    assert o['total_incidents'] == 0 and o['ai_latency_ms_median_24h'] is None and o['failed_workflows_24h'] == 0


# ---- playbook catalogue ------------------------------------------------------------------

def test_playbooks_describe_real_code():
    ids = [p['id'] for p in playbooks.PLAYBOOKS]
    assert len(ids) == len(set(ids))
    for p in playbooks.PLAYBOOKS:
        assert p['steps'] and all(s['title'] and s['component'] and s['kind'] in ('read', 'decision', 'write') for s in p['steps'])
        assert all((ROOT / path).exists() for path in p['implemented_in']), p['id']
        if p['mutating']:
            assert p['requires_approval'] and p['trigger']['auto'].startswith('Không')
        else:
            assert all(s['kind'] != 'write' or 'audit' in s['component'].lower() or 'collect' in s['component'].lower() or 'Audit' in s['title'] or 'lưu' in s['title'].lower() for s in p['steps'])


def test_playbook_history_counts_audit_events(engine):
    add(engine)
    engine.audit(IID, 'evidence_collection_completed', action='review_acl'); engine.audit(IID, 'evidence_collection_failed'); engine.flush_audit()
    by_id = {p['id']: p for p in playbooks.describe(sqlite3.connect(engine.directory / 'incidents.sqlite3'))}
    assert by_id['review_acl']['history']['completed'] == 1 and by_id['review_acl']['history']['failed'] == 1
    assert by_id['contain_identity']['history']['last_event'] is None


# ---- HTTP views --------------------------------------------------------------------------

@pytest.fixture
def web(tmp_path, monkeypatch):
    from demo import server
    e = Engine(tmp_path, object(), clock=lambda: NOW)
    add(e); e.db.close()
    monkeypatch.setattr(server, 'PHYS_DB', tmp_path / 'incidents.sqlite3')
    app = server.ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
    app.controller = server.Controller()
    threading.Thread(target=app.serve_forever, daemon=True).start()
    yield app
    app.shutdown(); app.server_close()


def fetch(web, path, method='GET', payload=None, headers=None):
    c = http.client.HTTPConnection('127.0.0.1', web.server_port, timeout=5)
    c.request(method, path, json.dumps(payload) if payload is not None else None,
              dict({'Host': '127.0.0.1:%d' % web.server_port}, **(headers or {})))
    r = c.getresponse(); body = r.read(); c.close()
    return r.status, body


def test_soar_views_are_served_read_only(web):
    s, body = fetch(web, '/api/soar/overview'); assert s == 200 and json.loads(body)['total_incidents'] == 1
    s, body = fetch(web, '/api/soar/runs'); assert s == 200 and json.loads(body)['runs'][0]['id'] == IID
    s, body = fetch(web, '/api/soar/playbooks'); assert s == 200 and 'không dùng n8n' in json.loads(body)['engine']
    s, body = fetch(web, '/api/soar/run?incident=' + IID); assert s == 200 and len(json.loads(body)['nodes']) == 10
    assert fetch(web, '/api/soar/run?incident=bad')[0] == 400
    assert fetch(web, '/api/soar/run?incident=' + 'c' * 32)[0] == 404
    assert fetch(web, '/api/soar/nonsense')[0] == 400
    # The separate SOAR page is retired: its workflow lives inside Defender.
    s, _ = fetch(web, '/soar'); assert s == 302


def test_reject_requires_same_origin_token_and_consent(web, tmp_path):
    body = {'incident': IID, 'operator': 'op', 'reason': 'Không cần cô lập', 'consent': True}
    assert fetch(web, '/api/action/phys/reject_response', 'POST', body, {'Content-Type': 'application/json'})[0] == 403
