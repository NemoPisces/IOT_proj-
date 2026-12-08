"""Offline tests for SC-REPLAY-01: replay of a captured caller request.
No real MQTT, GPIO or broker. The DEVICE is never weakened - the flaw is a gateway that
re-mints the caller nonce ('off') so the device cannot dedup a replay; the hardened gateway
('on') preserves the nonce so the device's own dedup rejects the duplicate."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab-fixtures'))

import gateway_policy as gp
import vuln_gateway as vg


# --------------------------------------------------------------------------- pure policy: nonce
def test_forward_request_id_preserve_when_guard_on():
    assert gp.forward_request_id('abc-123', 'on', 5) == 'abc-123'


def test_forward_request_id_remint_when_guard_off_is_unique_and_valid():
    a = gp.forward_request_id('abc-123', 'off', 1)
    b = gp.forward_request_id('abc-123', 'off', 2)
    assert a != b and a != 'abc-123' and b != 'abc-123'
    assert gp._valid_id(a) and gp._valid_id(b)


@pytest.mark.parametrize('guard,seq,err', [
    ('bogus', 0, 'invalid_replay_guard'), ('off', -1, 'invalid_mint_seq')])
def test_forward_request_id_bad_args(guard, seq, err):
    with pytest.raises(ValueError, match=err):
        gp.forward_request_id('abc', guard, seq)


def test_build_replay_event_vuln_is_accepted():
    ev = gp.build_replay_event(5, 'physical01-tester', 'R1', 'off', True, '2026-01-01T00:00:00Z')
    assert ev['event_type'] == 'replay_attempt_detected' and ev['result'] == 'success'
    assert ev['source'] == 'gateway_lab'
    p = ev['payload']
    assert p['original_request_id'] == 'R1' and p['gateway_replay_guard'] == 'off'
    assert p['forwarded_as_fresh_nonce'] is True and p['scenario_id'] == gp.SCENARIO_REPLAY
    assert p['actor_origin'] == 'physical01-tester'


def test_build_replay_event_safe_is_rejected():
    ev = gp.build_replay_event(6, 'physical01-tester', 'R1', 'on', False, '2026-01-01T00:00:00Z')
    assert ev['result'] == 'rejected' and ev['payload']['forwarded_as_fresh_nonce'] is False


# --------------------------------------------------------------------------- runner integration
def _gateway(tmp_path, mode='fixture', replay_guard='on'):
    pw = tmp_path / 'gw.pw'
    pw.write_text('secret')
    g = vg.Gateway(mode, str(pw), replay_guard)
    g.session_id = 'a' * 32
    g.boot_id = 'board-boot'
    pubs = []
    g.client = SimpleNamespace(
        publish=lambda topic, payload, qos=1, retain=False: pubs.append((topic, json.loads(payload))))
    return g, pubs


def _fan_req(rid='R1'):
    return json.dumps({'action': 'set_fan', 'fan': 1, 'on': True, 'request_id': rid})


def _msg(payload):
    return SimpleNamespace(topic=vg.REQUEST_TOPIC, payload=payload.encode(), retain=False)


def _on(pubs, topic):
    return [p for t, p in pubs if t == topic]


def test_runner_first_send_is_not_a_replay(tmp_path):
    g, pubs = _gateway(tmp_path, replay_guard='off')
    g.on_message(g.client, None, _msg(_fan_req('R1')))
    assert not any(e['event_type'] == 'replay_attempt_detected' for e in _on(pubs, gp.EVIDENCE_TOPIC))
    fwd = _on(pubs, gp.FORWARD_TOPIC)
    assert fwd and fwd[-1]['request_id'] == 'R1'   # first send preserves caller nonce


def test_runner_replay_vulnerable_reminted_and_flagged(tmp_path):
    g, pubs = _gateway(tmp_path, replay_guard='off')
    g.on_message(g.client, None, _msg(_fan_req('R1')))   # legit
    pubs.clear()
    g.on_message(g.client, None, _msg(_fan_req('R1')))   # replay
    replay = [e for e in _on(pubs, gp.EVIDENCE_TOPIC) if e['event_type'] == 'replay_attempt_detected']
    assert replay and replay[0]['result'] == 'success'
    assert replay[0]['payload']['forwarded_as_fresh_nonce'] is True
    fwd = _on(pubs, gp.FORWARD_TOPIC)
    assert fwd and fwd[-1]['request_id'] != 'R1'   # re-minted -> device re-executes (replay accepted)


def test_runner_replay_hardened_preserves_nonce(tmp_path):
    g, pubs = _gateway(tmp_path, replay_guard='on')
    g.on_message(g.client, None, _msg(_fan_req('R1')))   # legit
    pubs.clear()
    g.on_message(g.client, None, _msg(_fan_req('R1')))   # replay
    replay = [e for e in _on(pubs, gp.EVIDENCE_TOPIC) if e['event_type'] == 'replay_attempt_detected']
    assert replay and replay[0]['result'] == 'rejected'
    fwd = _on(pubs, gp.FORWARD_TOPIC)
    assert fwd and fwd[-1]['request_id'] == 'R1'   # preserved -> device dedup rejects the duplicate
