import json
import sqlite3

import pytest

from soar.broker_policy import digest, restricted_acl
from soar.engine import Engine

ACL = 'user lab-denied-test\ntopic write lab/test/lab-denied-test/events\n\nuser healthcheck\ntopic write lab/healthcheck\n'


class Broker:
    def __init__(self):
        self.acl, self.container, self.calls, self.fail = ACL, 'broker-01', 0, False

    def read(self):
        return self.container, self.acl

    def replace(self, container, expected, candidate):
        assert self.container == container and digest(self.acl) == expected
        self.calls += 1
        if self.fail:
            raise TimeoutError()
        self.acl = candidate


def alert(actor='lab-denied-test', rule='110101', now=1000, iid='alert-1'):
    from datetime import datetime, timezone
    return {'_index': 'wazuh-alerts-4.x-test', '_id': iid, '_source': {
        'timestamp': datetime.fromtimestamp(now, timezone.utc).isoformat(),
        'id': iid, 'rule': {'id': rule}, 'manager': {'name': 'wazuh.manager'},
        'agent': {'id': '000'}, 'location': '/iot/events.ndjson', 'data': {
            'source': 'mosquitto', 'event_type': 'mqtt_publish_denied',
            'identity_basis': 'local_broker_log', 'device_id': None,
            'payload': {'actor_id': actor, 'identity_basis': 'broker_username_as_clientid'}}}}


@pytest.fixture
def setup(tmp_path):
    broker = Broker()
    now = [1000]
    engine = Engine(tmp_path, broker, clock=lambda: now[0])
    yield engine, broker, now
    engine.db.close()


def test_dry_run_and_replayed_alert_are_safe(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    assert engine.ingest(alert()) == iid
    assert engine.db.execute('SELECT count(*) FROM incidents').fetchone()[0] == 1
    assert engine.execute(iid)['dry_run']
    assert broker.calls == 0 and broker.acl == ACL


@pytest.mark.parametrize('actor', ['esp32-s3-01', 'collector', 'command-gateway', 'x; reboot', 'unknown'])
def test_nonallowlisted_actor_is_review_only(setup, actor):
    engine, broker, _ = setup
    iid = engine.ingest(alert(actor=actor))
    assert not engine.get(iid)['eligible']
    with pytest.raises(ValueError):
        engine.approve(iid, 'restrict', 'analyst', 'Reviewed lab evidence')
    assert broker.calls == 0


@pytest.mark.parametrize('mutation', ['manager', 'location', 'future', 'fixture', 'event_type', 'index'])
def test_forged_or_mismatched_alert_is_rejected(setup, mutation):
    engine, broker, _ = setup
    hit = alert()
    if mutation == 'manager': hit['_source']['manager']['name'] = 'other'
    if mutation == 'location': hit['_source']['location'] = '/untrusted'
    if mutation == 'future': hit = alert(now=2000)
    if mutation == 'fixture': hit['_source']['data']['test_fixture'] = True
    if mutation == 'event_type': hit['_source']['data']['event_type'] = 'heartbeat'
    if mutation == 'index': hit['_index'] = 'untrusted'
    with pytest.raises(ValueError): engine.ingest(hit)
    assert broker.calls == 0


def test_approval_required_expiry_and_scope_binding(setup):
    engine, broker, now = setup
    iid = engine.ingest(alert())
    with pytest.raises(ValueError): engine.execute(iid, dry_run=False)
    token = engine.approve(iid, 'restrict', 'analyst', 'Reviewed sandbox evidence', ttl=30)
    now[0] += 31
    with pytest.raises(ValueError): engine.execute(iid, token=token, dry_run=False)
    token = engine.approve(iid, 'restrict', 'analyst', 'Reviewed sandbox evidence')
    broker.acl += '# concurrent administrator edit\n'
    with pytest.raises(ValueError): engine.execute(iid, token=token, dry_run=False)
    assert broker.calls == 0


def test_approved_containment_and_approved_rollback_are_idempotent(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved isolated unit test')
    assert engine.execute(iid, token=token, dry_run=False)['status'] == 'contained_pending_verification'
    assert engine.execute(iid, token=token, dry_run=False)['idempotent']
    assert broker.calls == 1
    with pytest.raises(ValueError): engine.execute(iid, 'restore', token, dry_run=False)
    restore = engine.approve(iid, 'restore', 'analyst', 'Approved restore after investigation')
    engine.execute(iid, 'restore', restore, dry_run=False)
    assert broker.acl == ACL and broker.calls == 2
    assert engine.execute(iid, 'restore', restore, dry_run=False)['idempotent']
    engine.flush_audit()
    events = [json.loads(line) for line in (engine.directory/'audit.ndjson').read_text().splitlines()]
    assert sum(e['event_type']=='action_completed' for e in events) == 2


def test_timeout_uncertainty_and_reconciliation(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved isolated timeout test')
    broker.fail = True
    with pytest.raises(TimeoutError): engine.execute(iid, token=token, dry_run=False)
    assert engine.get(iid)['status'] == 'reconciliation_required'
    assert engine.reconcile(iid) == 'restored_pending_verification'


def test_conflicting_edit_and_recreated_broker_never_overwritten(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved isolated conflict test')
    engine.execute(iid, token=token, dry_run=False)
    broker.acl += '# changed\n'
    with pytest.raises(ValueError): engine.approve(iid, 'restore', 'analyst', 'Restore requested with conflict')
    assert engine.reconcile(iid) == 'policy_conflict_manual_review'
    assert broker.calls == 1


def test_crash_after_policy_write_can_be_reconciled(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved isolated crash test')
    def crash(container, expected, candidate):
        broker.acl = candidate
        raise TimeoutError()
    broker.replace = crash
    with pytest.raises(TimeoutError): engine.execute(iid, token=token, dry_run=False)
    assert engine.reconcile(iid) == 'contained_pending_verification'


def test_acl_preserves_other_identity_and_rejects_ambiguous_target():
    changed = restricted_acl(ACL, 'lab-denied-test')
    assert changed.split('user healthcheck')[1] == ACL.split('user healthcheck')[1]
    with pytest.raises(ValueError): restricted_acl(ACL+'user lab-denied-test\n', 'lab-denied-test')


def test_sqlite_serializes_competing_writers(setup):
    engine, _, _ = setup
    other = sqlite3.connect(engine.directory/'incidents.sqlite3', timeout=0)
    try:
        with engine.transaction():
            with pytest.raises(sqlite3.OperationalError): other.execute('BEGIN IMMEDIATE')
    finally:
        other.close()


def test_approval_cannot_be_reused_for_another_incident(setup):
    engine, broker, _ = setup
    first = engine.ingest(alert())
    second = engine.ingest(alert(iid='alert-2'))
    token = engine.approve(first, 'restrict', 'analyst', 'Approved first incident only')
    with pytest.raises(ValueError): engine.execute(second, token=token, dry_run=False)
    assert broker.calls == 0


def test_recreated_broker_invalidates_approval_and_rollback(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved original broker only')
    broker.container = 'new-broker'
    with pytest.raises(ValueError): engine.execute(iid, token=token, dry_run=False)
    assert broker.calls == 0
    broker.container = 'broker-01'
    engine.execute(iid, token=token, dry_run=False)
    broker.container = 'new-broker'
    with pytest.raises(ValueError): engine.approve(iid, 'restore', 'analyst', 'Restore original broker only')
    assert engine.reconcile(iid) == 'broker_recreated_manual_review'


def test_stale_alert_requires_new_review_not_new_token(setup):
    engine, broker, now = setup
    iid = engine.ingest(alert())
    now[0] += 601
    with pytest.raises(ValueError): engine.approve(iid, 'restrict', 'analyst', 'Attempt stale containment')
    assert broker.calls == 0


def test_closure_requires_restored_policy_and_analyst_evidence(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    with pytest.raises(ValueError): engine.close_incident(iid, 'analyst', 'Verified recovery probes')
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved containment fixture')
    engine.execute(iid, token=token, dry_run=False)
    restore = engine.approve(iid, 'restore', 'analyst', 'Approved recovery fixture')
    engine.execute(iid, 'restore', restore, dry_run=False)
    assert engine.close_incident(iid, 'analyst', 'Verified target and healthy-client probes') == 'closed'
    assert engine.close_incident(iid, 'analyst', 'Verified target and healthy-client probes') == 'closed'


def test_audit_projection_is_idempotent_without_crash(setup):
    engine, _, _ = setup
    engine.ingest(alert())
    engine.flush_audit()
    before = (engine.directory/'audit.ndjson').read_bytes()
    engine.flush_audit()
    assert (engine.directory/'audit.ndjson').read_bytes() == before


def test_repeated_execution_does_not_claim_stale_containment(setup):
    engine, broker, _ = setup
    iid = engine.ingest(alert())
    token = engine.approve(iid, 'restrict', 'analyst', 'Approved sandbox containment')
    engine.execute(iid, token=token, dry_run=False)
    broker.acl = ACL
    with pytest.raises(ValueError): engine.execute(iid, token=token, dry_run=False)
    assert broker.calls == 1


PHYS_ACL = ('user physical01-tester\ntopic write lab/physical01/esp32-s3-01/request\n'
            'topic read lab/devices/esp32-s3-01/state\n\nuser healthcheck\ntopic write lab/healthcheck\n')


def phys_alert(actor='physical01-tester', action='suppress_light', rule='110130', now=1000, iid='phys-1'):
    from datetime import datetime, timezone
    return {'_index': 'wazuh-alerts-4.x-test', '_id': iid, '_source': {
        'timestamp': datetime.fromtimestamp(now, timezone.utc).isoformat(),
        'id': iid, 'rule': {'id': rule}, 'manager': {'name': 'wazuh.manager'},
        'agent': {'id': '000'}, 'location': '/iot/events.ndjson', 'data': {
            'source': 'device', 'device_source': 'gesture_lab', 'identity_basis': 'topic_acl_namespace',
            'event_type': 'gesture_mapping_request_accepted',
            'device_id': 'esp32-s3-01', 'payload': {
                'actor_id': actor, 'identity_basis': 'broker_acl_protected_topic', 'action': action}}}}


def test_physical01_accepted_request_contains_and_restores_attacker(tmp_path):
    broker = Broker()
    broker.acl, broker.container = PHYS_ACL, 'broker-01'
    engine = Engine(tmp_path, broker, clock=lambda: 1000)
    try:
        iid = engine.ingest(phys_alert())
        row = engine.get(iid)
        assert row['eligible'] and row['actor'] == 'physical01-tester'
        token = engine.approve(iid, 'restrict', 'analyst', 'Approved physical01 containment',
                                )
        assert engine.execute(iid, token=token, dry_run=False)['status'] == 'contained_pending_verification'
        assert 'topic deny #' in broker.acl
        restore = engine.approve(iid, 'restore', 'analyst', 'Approved physical01 restore')
        engine.execute(iid, 'restore', restore, dry_run=False)
        assert broker.acl == PHYS_ACL and broker.calls == 2
    finally:
        engine.db.close()


@pytest.mark.parametrize('actor,action', [
    ('physical01-responder', 'restore_baseline'),
    ('physical01-responder', 'suppress_light'),
    ('physical01-tester', 'restore_baseline')])
def test_physical01_non_attacker_action_is_review_only(tmp_path, actor, action):
    broker = Broker()
    broker.acl = PHYS_ACL
    engine = Engine(tmp_path, broker, clock=lambda: 1000)
    try:
        iid = engine.ingest(phys_alert(actor=actor, action=action))
        assert not engine.get(iid)['eligible']
        with pytest.raises(ValueError):
            engine.approve(iid, 'restrict', 'analyst', 'Attempt review-only containment')
        assert broker.calls == 0
    finally:
        engine.db.close()
