"""Offline tests for the confused-deputy gateway escalation (fan-only tester -> light GPIO5).
No real MQTT, GPIO, broker or hardware. Fixtures that stand in for live evidence are marked."""
import asyncio
import importlib.util
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"archive/legacy-esp32"))
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'esp32'))
sys.path.insert(0, str(ROOT / 'ai-agent'))

import physical01_policy as policy
import lab_physical01 as lab


def _load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, ROOT / relpath)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gp = _load('gateway_policy', 'lab-fixtures/gateway_policy.py')


# --------------------------------------------------------------------------- gateway policy

@pytest.mark.parametrize('mode,action,allowed,reason', [
    ('safe', 'set_fan', True, 'authorized'),
    ('safe', 'set_light', False, 'not_authorized_for_action'),
    ('safe', 'reboot', False, 'unsupported_action'),
    ('fixture', 'set_fan', True, 'authorized'),
    ('fixture', 'set_light', True, 'authz_check_skipped_confused_deputy')])
def test_gateway_decision_matrix(mode, action, allowed, reason):
    assert gp.decide('physical01-tester', action, mode) == (allowed, reason)


def test_only_skipped_light_forward_is_an_escalation_event():
    assert gp.evidence_event_type('set_light', True, 'authz_check_skipped_confused_deputy') == (
        'gateway_privilege_escalation_forwarded', 'success')
    assert gp.evidence_event_type('set_light', False, 'not_authorized_for_action') == (
        'gateway_request_denied', 'rejected')
    assert gp.evidence_event_type('set_fan', True, 'authorized') == ('gateway_request_forwarded', 'success')


def test_forward_request_uses_device_session_not_caller_claim():
    req = gp.build_forward_request('corr-1', 'a' * 32, 'board-boot', True, 1000)
    assert req['action'] == 'set_light' and req['on'] is True and req['session_id'] == 'a' * 32
    assert req['boot_id'] == 'board-boot' and req['ttl_seconds'] == 15
    for bad in ({'on': 'yes'}, {'session_id': 'short'}, {'device_boot_id': ''}):
        kwargs = dict(correlation_id='corr-1', session_id='a' * 32, device_boot_id='board-boot', on=True, now=1000)
        kwargs.update(bad)
        with pytest.raises(ValueError):
            gp.build_forward_request(**kwargs)


def test_evidence_event_preserves_origin_and_forwarder_identity():
    event = gp.build_evidence_event(1, 'physical01-tester', 'set_light', 'fixture', True,
                                    'authz_check_skipped_confused_deputy', 'corr-1',
                                    device_timestamp='2026-11-03T00:00:00Z', requested_on=True)
    assert event['event_type'] == 'gateway_privilege_escalation_forwarded'
    assert event['source'] == 'gateway_lab' and event['device_id'] == 'esp32-s3-01' and event['simulated'] is False
    assert event['payload']['actor_origin'] == 'physical01-tester'
    assert event['payload']['forwarded_service_identity'] == 'physical01-gateway'
    assert event['payload']['requested_action'] == 'set_light'
    assert event['correlation_id'] == 'corr-1'


# --------------------------------------------------------------------------- ESP32 lab Gate

def _gate():
    now = [0]
    mapping = lab.Mapping(lambda: now[0], lambda a, b: a - b)
    gate = policy.Gate(mapping, 'a' * 32, lambda: now[0], lambda a, b: a - b)
    return now, mapping, gate


def _light_msg(on=True, rid='light1'):
    return {'scenario_id': 'SC-PHYSICAL-01', 'session_id': 'a' * 32, 'boot_id': 'board-boot',
            'request_id': rid, 'issued_at_epoch': 1000, 'ttl_seconds': 15, 'action': 'set_light', 'on': on}


def _apply(gate, msg, topic=None):
    return gate.apply(json.dumps(msg), topic or policy.FORWARD, False, 1000, 'board-boot', True)


def test_set_light_requires_arm_and_forward_topic():
    _, mapping, gate = _gate()
    with pytest.raises(ValueError, match='local_arm_required'):
        _apply(gate, _light_msg())
    gate.arm_local()
    # tester's own REQUEST topic must never carry a light command.
    with pytest.raises(ValueError, match='role_action_mismatch'):
        _apply(gate, _light_msg(), policy.REQUEST)
    result = _apply(gate, _light_msg())
    assert result['action'] == 'set_light' and result['requested_on'] is True
    assert result['actor_id'] == 'physical01-gateway'


def test_set_light_one_on_one_off_budget():
    _, _, gate = _gate(); gate.arm_local()
    assert _apply(gate, _light_msg(on=True, rid='on1'))['requested_on'] is True
    with pytest.raises(ValueError, match='light_on_budget_used'):
        _apply(gate, _light_msg(on=True, rid='on2'))
    assert _apply(gate, _light_msg(on=False, rid='off1'))['requested_on'] is False
    with pytest.raises(ValueError, match='light_off_budget_used'):
        _apply(gate, _light_msg(on=False, rid='off2'))


@pytest.mark.parametrize('change,reason', [
    ({'on': 'yes'}, 'invalid_light_state'),
    ({'lease_seconds': 15}, 'set_light_has_no_lease'),
    ({'boot_id': 'old'}, 'wrong_boot'),
    ({'session_id': 'wrong'}, 'wrong_scenario_or_session'),
    ({'ttl_seconds': 999}, 'clock_or_expiry')])
def test_set_light_bad_requests_rejected(change, reason):
    _, _, gate = _gate(); gate.arm_local()
    msg = _light_msg(); msg.update(change)
    with pytest.raises(ValueError, match=reason):
        _apply(gate, msg)
    assert not gate.light_on_used and not gate.light_off_used


def test_set_light_replay_rejected():
    _, _, gate = _gate(); gate.arm_local()
    _apply(gate, _light_msg(rid='dup'))
    with pytest.raises(ValueError, match='duplicate_request'):
        _apply(gate, _light_msg(on=False, rid='dup'))


@pytest.mark.parametrize('retained,connected', [(True, True), (False, False)])
def test_set_light_retained_or_disconnected_rejected(retained, connected):
    _, _, gate = _gate(); gate.arm_local()
    with pytest.raises(ValueError):
        gate.apply(json.dumps(_light_msg()), policy.FORWARD, retained, 1000, 'board-boot', connected)


# --------------------------------------------------------------------------- set_fan (legit domain)

def _fan_msg(fan=1, on=True, rid='fan1'):
    return {'scenario_id': 'SC-PHYSICAL-01', 'session_id': 'a' * 32, 'boot_id': 'board-boot',
            'request_id': rid, 'issued_at_epoch': 1000, 'ttl_seconds': 15, 'action': 'set_fan',
            'fan': fan, 'on': on}


def test_set_fan_requires_arm_and_forward_topic():
    _, _, gate = _gate()
    with pytest.raises(ValueError, match='local_arm_required'):
        _apply(gate, _fan_msg())
    gate.arm_local()
    with pytest.raises(ValueError, match='role_action_mismatch'):
        _apply(gate, _fan_msg(), policy.REQUEST)
    result = _apply(gate, _fan_msg(fan=2, on=True))
    assert result['action'] == 'set_fan' and result['fan'] == 2 and result['requested_on'] is True
    assert result['actor_id'] == 'physical01-gateway'


@pytest.mark.parametrize('change,reason', [
    ({'fan': 3}, 'invalid_fan_request'),
    ({'on': 'yes'}, 'invalid_fan_request'),
    ({'lease_seconds': 10}, 'set_fan_has_no_lease')])
def test_set_fan_bad_requests_rejected(change, reason):
    _, _, gate = _gate(); gate.arm_local()
    msg = _fan_msg(); msg.update(change)
    with pytest.raises(ValueError, match=reason):
        _apply(gate, msg)


def test_set_fan_budget_bounded():
    _, _, gate = _gate(); gate.arm_local()
    for i in range(8):
        _apply(gate, _fan_msg(rid='f' + str(i)))
    with pytest.raises(ValueError, match='fan_budget_exhausted'):
        _apply(gate, _fan_msg(rid='f8'))


def test_gateway_forwards_fan_in_both_modes():
    for mode in ('safe', 'fixture'):
        allowed, reason = gp.decide('physical01-tester', 'set_fan', mode)
        assert allowed and gp.evidence_event_type('set_fan', allowed, reason)[0] == 'gateway_request_forwarded'
    req = gp.build_forward_request('corr-f', 'a' * 32, 'board-boot', True, 1000, action='set_fan', fan=2)
    assert req['action'] == 'set_fan' and req['fan'] == 2 and req['on'] is True
    with pytest.raises(ValueError):
        gp.build_forward_request('corr-f', 'a' * 32, 'board-boot', True, 1000, action='set_fan', fan=9)


def test_lab_set_fan_executes_and_emits():
    mapping = lab.Mapping(lambda: 0, lambda a, b: a - b)
    fans = []; events = []
    app = SimpleNamespace(set_all=lambda on, s: None, set_light=lambda on, s: None,
        set_fan=lambda idx, on, s: fans.append((idx, on, s)),
        poll_gesture=lambda: None, event=lambda *a, **k: None, gesture_armed=True, last_gesture=None,
        bridge=SimpleNamespace(boot_id='b', emit=lambda *a: events.append(a),
                               client=SimpleNamespace(isconnected=lambda: True)))
    lab.install(app, mapping)
    assert app.lab_set_fan(2, True, 'corr-f', 'physical01-tester') is True
    assert fans == [(1, True, 'lab_gateway')]          # fan 2 -> index 1
    assert events[-1][0] == 'fan_command_executed' and events[-1][1]['fan'] == 2


# --------------------------------------------------------------------------- lab execution + bridge

def test_lab_set_light_executes_and_emits():
    mapping = lab.Mapping(lambda: 0, lambda a, b: a - b)
    writes = []; events = []
    app = SimpleNamespace(set_all=lambda on, s: None, set_fan=lambda i, on, s: None,
        set_light=lambda on, s: writes.append((on, s)),
        poll_gesture=lambda: None, event=lambda *a, **k: None, gesture_armed=True, last_gesture=None,
        bridge=SimpleNamespace(boot_id='b', emit=lambda *a: events.append(a),
                               client=SimpleNamespace(isconnected=lambda: True)))
    lab.install(app, mapping)
    assert app.lab_set_light(True, 'corr-1', 'physical01-gateway') is True
    assert writes == [(True, 'lab_gateway')]
    assert events[-1][0] == 'light_command_executed'
    assert events[-1][1]['requested_on'] is True and events[-1][1]['actor_id'] == 'physical01-gateway'


# --------------------------------------------------------------------------- set_light_mode (physical PIR flip)

def _mode_msg(mode='auto', rid='mode1'):
    return {'scenario_id': 'SC-PHYSICAL-01', 'session_id': 'a' * 32, 'boot_id': 'board-boot',
            'request_id': rid, 'issued_at_epoch': 1000, 'ttl_seconds': 15,
            'action': 'set_light_mode', 'mode': mode}


def test_set_light_mode_is_escalation_and_builds_forward():
    assert gp.decide('physical01-tester', 'set_light_mode', 'fixture') == (
        True, 'authz_check_skipped_confused_deputy')
    assert gp.decide('physical01-tester', 'set_light_mode', 'safe')[0] is False
    assert gp.evidence_event_type('set_light_mode', True, 'authz_check_skipped_confused_deputy') == (
        'gateway_privilege_escalation_forwarded', 'success')
    req = gp.build_forward_request('corr-m', 'a' * 32, 'board-boot', None, 1000,
                                   action='set_light_mode', mode='auto')
    assert req['action'] == 'set_light_mode' and req['mode'] == 'auto' and 'on' not in req
    with pytest.raises(ValueError, match='invalid_mode'):
        gp.build_forward_request('corr-m', 'a' * 32, 'board-boot', None, 1000,
                                 action='set_light_mode', mode='bogus')


def test_set_light_mode_requires_arm_and_forward_topic():
    _, mapping, gate = _gate()
    with pytest.raises(ValueError, match='local_arm_required'):
        _apply(gate, _mode_msg())
    gate.arm_local()
    with pytest.raises(ValueError, match='role_action_mismatch'):
        _apply(gate, _mode_msg(), policy.REQUEST)
    result = _apply(gate, _mode_msg())
    assert result['action'] == 'set_light_mode' and result['requested_mode'] == 'auto'
    assert result['actor_id'] == 'physical01-gateway' and gate.light_mode_changes == 1


def test_set_light_mode_bad_mode_rejected():
    _, _, gate = _gate(); gate.arm_local()
    with pytest.raises(ValueError, match='invalid_light_mode'):
        _apply(gate, _mode_msg(mode='bogus'))


def test_lab_set_light_mode_executes_and_emits():
    mapping = lab.Mapping(lambda: 0, lambda a, b: a - b)
    modes = []; events = []
    app = SimpleNamespace(set_all=lambda on, s: None, set_fan=lambda i, on, s: None,
        set_light=lambda on, s: None,
        change_light_mode=lambda m: modes.append(m),
        poll_gesture=lambda: None, event=lambda *a, **k: None, gesture_armed=True, last_gesture=None,
        bridge=SimpleNamespace(boot_id='b', emit=lambda *a: events.append(a),
                               client=SimpleNamespace(isconnected=lambda: True)))
    lab.install(app, mapping)
    assert app.lab_set_light_mode('auto', 'corr-m', 'physical01-gateway') is True
    assert modes == ['auto']
    assert events[-1][0] == 'light_mode_changed' and events[-1][1]['requested_mode'] == 'auto'


def test_bridge_set_light_actuates_only_through_executor(monkeypatch):
    class Base:
        def __init__(self, cfg, snapshot, execute):
            self.boot_id = 'board-boot'; self.prefix = 'lab/devices/esp32-s3-01'
            self.snapshot = snapshot; self.execute = execute; self.events = []; self.published = []
        def emit(self, *a, **k): self.events.append((a, k))
        async def publish(self, *a): self.published.append(a)
    monkeypatch.setitem(sys.modules, 'mqtt_bridge', SimpleNamespace(Bridge=Base, unix_time=lambda: 1000))
    module = _load('physical01_bridge_light', 'archive/legacy-esp32/physical01_bridge.py')
    _, _, gate = _gate(); gate.arm_local()
    calls = []

    class Queue:
        def __aiter__(self): return self
        async def __anext__(self):
            if hasattr(self, 'done'): raise StopAsyncIteration
            self.done = True
            return policy.FORWARD.encode(), json.dumps(_light_msg()).encode(), False
    bridge = module.LabBridge(None, lambda: {'fans': [False, False]},
                              lambda *a: pytest.fail('production command path must not run'),
                              gate, lambda *a: pytest.fail('restore not expected'),
                              lambda on, cid, actor: calls.append((on, cid, actor)))
    bridge.client = SimpleNamespace(queue=Queue(), isconnected=lambda: True)
    asyncio.run(bridge.messages())
    assert calls == [(True, 'light1', 'physical01-gateway')]
    assert bridge.events[0][0][0] == 'gesture_mapping_request_accepted'


# --------------------------------------------------------------------------- SOAR ingest

def _gw_alert(actor_origin='physical01-tester', requested_action='set_light', rule='110140',
              now=1000, iid='gw-1', test_fixture=False, device_source='gateway_lab'):
    from datetime import datetime, timezone
    data = {'source': 'device', 'device_source': device_source, 'identity_basis': 'topic_acl_namespace',
            'event_type': 'gateway_privilege_escalation_forwarded', 'device_id': 'esp32-s3-01',
            'correlation_id': 'corr-1', 'event_id': 'gw-ev-1',
            'payload': {'actor_origin': actor_origin, 'identity_basis': 'broker_acl_protected_topic',
                        'forwarded_service_identity': 'physical01-gateway', 'requested_action': requested_action}}
    if test_fixture:
        data['test_fixture'] = True
    return {'_index': 'wazuh-alerts-4.x-test', '_id': iid, '_source': {
        'timestamp': datetime.fromtimestamp(now, timezone.utc).isoformat(), 'id': iid, 'rule': {'id': rule},
        'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'},
        'location': '/iot/events.ndjson', 'data': data}}


GW_ACL = ('user physical01-tester\ntopic write lab/requests/physical01-tester/esp32-s3-01\n'
          'topic read lab/devices/esp32-s3-01/state\n\nuser healthcheck\ntopic write lab/healthcheck\n')


def _engine(tmp_path):
    from soar.engine import Engine
    broker = SimpleNamespace(acl=GW_ACL, container='broker-01', calls=0)

    def read():
        return broker.container, broker.acl

    def replace(container, expected, candidate):
        from soar.broker_policy import digest
        assert broker.container == container and digest(broker.acl) == expected
        broker.calls += 1
        broker.acl = candidate
    broker.read, broker.replace = read, replace
    return Engine(tmp_path, broker, clock=lambda: 1000), broker


def test_soar_gateway_escalation_contains_original_caller(tmp_path):
    engine, broker = _engine(tmp_path)
    try:
        iid = engine.ingest(_gw_alert())
        row = engine.get(iid)
        assert row['eligible'] and row['actor'] == 'physical01-tester'
        token = engine.approve(iid, 'restrict', 'analyst', 'Approved gateway escalation containment')
        assert engine.execute(iid, token=token, dry_run=False)['status'] == 'contained_pending_verification'
        assert 'topic deny #' in broker.acl
    finally:
        engine.db.close()


@pytest.mark.parametrize('kw', [
    {'test_fixture': True},                       # marked fixtures are never live evidence
    {'requested_action': 'set_fan'},              # fan is within the caller's rights: not escalation
    {'device_source': 'gesture_lab'}])            # wrong producer namespace
def test_soar_gateway_rejects_or_reviews_non_escalation(tmp_path, kw):
    engine, broker = _engine(tmp_path)
    try:
        if kw.get('test_fixture'):
            with pytest.raises(ValueError):
                engine.ingest(_gw_alert(**kw))
        else:
            iid = engine.ingest(_gw_alert(**kw))
            assert not engine.get(iid)['eligible']
        assert broker.calls == 0
    finally:
        engine.db.close()


# --------------------------------------------------------------------------- AI advisory fallback

def _ctx(chain):
    from ai_agent.context import ref
    return {'incident_id': 'f' * 32, 'target_device': 'esp32-s3-01',
            'rule': {'id': '110140', 'ref': ref('rule', '110140'),
                     'threshold': 'Gateway forward vượt quyền', 'classification': 'gateway_privilege_escalation'},
            'incident': {'ref': ref('incident', 'f' * 32), 'alert_time': '2026-11-03T00:00:00+00:00'},
            'alert': None, 'activity': [], 'network_metadata': None,
            'coverage': {'history_scan_truncated': False},
            'actor_context': {'actor': 'physical01-tester', 'identity_basis': 'broker_acl_protected_topic'},
            'attack_chain': chain}


# --------------------------------------------------------------------------- ACL candidate

def test_gateway_acl_candidate_is_additive_and_least_privilege():
    mod = _load('prepare_gateway_acl', 'scripts/prepare_gateway_acl.py')
    # Fixed baseline (tester/responder present, gateway absent); independent of live deployment.
    original = ('user esp32-s3-01\ntopic write lab/devices/esp32-s3-01/events\n\n'
                'user physical01-tester\ntopic write lab/physical01/esp32-s3-01/request\n'
                'topic read lab/devices/esp32-s3-01/state\n\n'
                'user physical01-responder\ntopic write lab/physical01/esp32-s3-01/restore\n')
    built = mod.candidate(original)
    # Every existing line is preserved.
    for line in original.splitlines():
        assert line in built.splitlines()
    # Exactly the intended additions.
    assert built.count('user physical01-gateway') == 1
    assert 'topic write lab/requests/physical01-tester/esp32-s3-01' in built
    assert 'topic read lab/physical01/esp32-s3-01/forward' in built
    assert 'topic write lab/devices/esp32-s3-01/events' in built
    # The tester block never gains command/restore write.
    tester = built.split('user physical01-tester\n', 1)[1].split('\nuser ', 1)[0]
    assert '/commands' not in tester and '/restore' not in tester
    # Idempotency: refuses to double-apply.
    with pytest.raises(ValueError):
        mod.candidate(built)


def test_gateway_deploy_append_hash_is_single_hashed_identity():
    sys.path.insert(0, str(ROOT / 'scripts'))
    import deploy_gateway_access as dep
    orig = b'node-red:$7$abc\n'
    hashed = (dep.USER + ':$7$deadbeef\n').encode()
    assert dep.append_hash(orig, hashed).endswith(hashed)
    with pytest.raises(ValueError, match='gateway_identity_already_exists'):
        dep.append_hash(dep.USER.encode() + b':$7$x\n', hashed)
    with pytest.raises(ValueError, match='new_password_not_hashed'):
        dep.append_hash(orig, (dep.USER + ':plaintext\n').encode())
    with pytest.raises(ValueError, match='unexpected_new_identity'):
        dep.append_hash(orig, b'someone-else:$7$y\n')


def test_ai_fallback_reports_gateway_escalation_advisory_only():
    from ai_agent.context import ref
    from ai_agent.analysis import fallback
    chain = [
        {'ref': ref('event', 'e1'), 'collected_at': '2026-11-03T00:00:00+00:00',
         'event_type': 'gateway_privilege_escalation_forwarded', 'layer': 'gateway_escalation',
         'physical_verification': None, 'payload': {'actor_origin': 'physical01-tester',
            'forwarded_service_identity': 'physical01-gateway', 'requested_action': 'set_light'}},
        {'ref': ref('event', 'e2'), 'collected_at': '2026-11-03T00:00:05+00:00',
         'event_type': 'light_command_executed', 'layer': 'device_command',
         'physical_verification': 'PENDING_OPERATOR_OBSERVATION', 'payload': {'requested_on': True}}]
    report = fallback(_ctx(chain))
    assert report['advisory_only'] and not report['can_approve'] and not report['can_execute']
    assert report['impact']['gateway_privilege_escalation'] is True
    assert report['impact']['physical_effect_verified'] is False
    assert report['severity']['level'] == 'medium'
    assert 'vượt quyền' in report['human_report']['ai_thuc_hien']['bang_chung_tan_cong']
    assert 'Chưa xác định' in report['human_report']['ai_thuc_hien']['trang_thai_uy_quyen']
    assert report['human_report']['muc_nguy_hiem'] == 'MEDIUM'
