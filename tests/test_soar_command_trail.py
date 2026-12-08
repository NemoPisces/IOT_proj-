"""Offline tests: the /soar run shows which SOAR commands ran (or would run), their purpose and result.

Temporary SQLite journal only. No Docker, broker, Wazuh, model or device is touched.
"""
import json
from pathlib import Path
import sqlite3
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from soar import runs
from soar.engine import Engine

NOW = 1_800_000_000.0
IID = 'c' * 32
CONTAINER = '07549452c2d104e5e67ae68a7d82a0367696c37c147aa8e5e0a1331ac42a4c8e'
BEFORE = 'a' * 64
AFTER = 'b' * 64


@pytest.fixture
def engine(tmp_path):
    e = Engine(tmp_path, object(), clock=lambda: NOW)
    yield e
    e.db.close()


def add(engine, status='review_required', eligible=0, age=60):
    engine.db.execute('INSERT INTO incidents(id,alert_key,rule_id,device,actor,eligible,status,alert_time,evidence) VALUES(?,?,?,?,?,?,?,?,?)',
                      (IID, 'key-' + IID, '110140', 'esp32-s3-01', 'physical01-tester', eligible, status, NOW - age,
                       json.dumps({'index': 'wazuh-alerts-test', 'document_id': 'doc', 'correlation_id': 'cid-1'})))
    engine.audit(IID, 'incident_created', rule_id='110140')
    engine.flush_audit()


def view(engine, report=None):
    ro = sqlite3.connect(engine.directory / 'incidents.sqlite3')
    try:
        return runs.build_run(ro, IID, report, None, now=NOW)
    finally:
        ro.close()


def llm_report(action):
    return {'backend': 'ollama_agent', 'fallback_reason': None, 'schema_version': 2, 'response_proposals': [
        {'recommendation': 'contain_identity', 'soar_action': action, 'target': None, 'executable_after_approval': True,
         'requires_operator_approval': True, 'policy_reason': 'ok'}]}


def test_completed_restrict_lists_each_command_with_result(engine):
    add(engine, status='contained_pending_verification', eligible=1)
    engine.audit(IID, 'approval_granted', action='restrict', target='physical01-tester', operator='analyst',
                 reason='Dashboard analyst analyst: Wazuh evidence reviewed', expires=NOW + 300, policy_hash='x' * 64)
    engine.audit(IID, 'action_started', action='restrict', target='physical01-tester', container=CONTAINER,
                 before_sha256=BEFORE, after_sha256=AFTER)
    engine.audit(IID, 'action_completed', action='restrict', target='physical01-tester',
                 status='contained_pending_verification', verification='policy_hash_only_requires_mqtt_probe')
    engine.flush_audit()
    cmds = view(engine)['commands']
    assert [c['status'] for c in cmds] == ['done'] * 5
    assert cmds[0]['command'].startswith('python -m soar approve ' + IID + ' --action restrict --confirm-target physical01-tester')
    assert 'hết hạn' in cmds[0]['result'] and 'analyst' in cmds[0]['result']
    assert cmds[1]['command'].startswith('python -m soar execute ' + IID + ' --action restrict')
    write = next(c for c in cmds if 'acl.soar-next' in c['command'])
    assert CONTAINER[:12] in write['command'] and write['result'] == 'Dấu vân tay file quyền ' + BEFORE[:12] + ' → ' + AFTER[:12]
    assert any('kill -HUP' in c['command'] for c in cmds)
    verify = cmds[-1]
    assert 'cat /tmp/broker-auth/acl' in verify['command'] and AFTER[:12] in verify['result']
    assert 'chưa thử gửi lệnh thật' in verify['result']


def test_restore_is_listed_with_its_own_commands(engine):
    add(engine, status='restored_pending_verification', eligible=1)
    engine.audit(IID, 'approval_granted', action='restore', target='physical01-tester', operator='analyst',
                 reason='Dashboard analyst analyst: restore ACL after demo containment', expires=NOW + 300, policy_hash='x' * 64)
    engine.audit(IID, 'action_started', action='restore', target='physical01-tester', container=CONTAINER,
                 before_sha256=AFTER, after_sha256=BEFORE)
    engine.audit(IID, 'action_completed', action='restore', target='physical01-tester',
                 status='restored_pending_verification', verification='policy_hash_only_requires_mqtt_probe')
    engine.flush_audit()
    cmds = view(engine)['commands']
    assert any('--action restore' in c['command'] for c in cmds)
    assert all(c['status'] == 'done' for c in cmds)


def test_failed_execution_is_shown_as_failed_not_done(engine):
    add(engine, status='action_failed', eligible=1)
    engine.audit(IID, 'approval_granted', action='restrict', target='physical01-tester', operator='analyst',
                 reason='Dashboard analyst analyst: Wazuh evidence reviewed', expires=NOW + 300, policy_hash='x' * 64)
    engine.audit(IID, 'action_started', action='restrict', target='physical01-tester', container=CONTAINER,
                 before_sha256=BEFORE, after_sha256=AFTER)
    engine.audit(IID, 'action_failed', action='restrict', outcome='uncertain_reconcile_before_retry')
    engine.flush_audit()
    cmds = view(engine)['commands']
    running = [c for c in cmds if c['status'] == 'failed']
    assert len(running) == 4
    assert 'Thất bại' in running[-1]['result'] and 'kiểm tra lại' in running[-1]['result']
    assert not any(c['status'] == 'done' for c in cmds[1:])


def test_waiting_approval_shows_planned_commands_without_running_them(engine):
    add(engine, status='awaiting_approval', eligible=1, age=60)
    cmds = view(engine, report=llm_report('restrict'))['commands']
    assert [c['status'] for c in cmds] == ['not_run'] * 5
    assert cmds[0]['command'].startswith('python -m soar approve ' + IID)
    assert 'Chờ người vận hành đồng ý' in cmds[0]['purpose']


def test_rejected_incident_lists_no_planned_commands(engine):
    add(engine, status='awaiting_approval', eligible=1, age=60)
    engine.audit(IID, 'approval_rejected', operator='analyst', reason='Không cần phản hồi trong bài test', status_at_decision='awaiting_approval')
    engine.flush_audit()
    cmds = view(engine, report=llm_report('restrict'))['commands']
    assert len(cmds) == 1 and 'reject_response' in cmds[0]['command'] and cmds[0]['status'] == 'done'


def test_no_secret_or_raw_acl_in_commands(engine):
    add(engine, status='contained_pending_verification', eligible=1)
    engine.audit(IID, 'action_started', action='restrict', target='physical01-tester', container=CONTAINER,
                 before_sha256=BEFORE, after_sha256=AFTER, acl_text='SECRET-ACL-LINE', password='SHOULD-NOT-SHOW')
    engine.flush_audit()
    text = json.dumps(view(engine)['commands'], ensure_ascii=False)
    assert 'SECRET-ACL-LINE' not in text and 'SHOULD-NOT-SHOW' not in text
