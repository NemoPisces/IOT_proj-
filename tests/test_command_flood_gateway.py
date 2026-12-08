"""Offline contract for the bounded virtual smart-plug command flood."""
from collections import deque
from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from collector.gateway import Gateway, RATE_REQUEST, validate_rate_request
from collector.storage import JsonlWriter


def test_rate_request_allows_small_clock_skew_on_virtual_route():
    now = datetime(2026, 11, 11, tzinfo=timezone.utc).timestamp()
    body = {"command_id": "clock-skew", "issued_at": "2026-11-11T00:00:10Z",
            "ttl_seconds": 30, "action": "set_state", "on": False}

    command = validate_rate_request(json.dumps(body).encode(), retained=False, now=now)

    assert command["command_id"] == "clock-skew"


def test_virtual_command_flood_is_rate_limited_without_physical_boot(tmp_path, monkeypatch):
    now = datetime(2026, 11, 11, tzinfo=timezone.utc).timestamp()
    monkeypatch.setattr("collector.gateway.time.time", lambda: now)
    gateway = Gateway.__new__(Gateway)
    gateway.audit_writer = JsonlWriter(tmp_path / "gateway.ndjson")
    gateway.seen = deque(maxlen=128)
    gateway.rate = deque()
    gateway.rates = {"plug-01": deque()}
    client = Mock()
    client.publish.return_value = SimpleNamespace(rc=0)

    for index in range(21):
        body = {"command_id": f"flood-{index}",
                "issued_at": "2026-11-11T00:00:00+00:00",
                "ttl_seconds": 30, "action": "set_state", "on": False}
        # Keep timestamps fresh for the fixed test clock.
        body["issued_at"] = "2026-11-11T00:00:00+00:00"
        # NOW is 2026-11-11T00:00:00Z in this test.
        message = SimpleNamespace(topic=RATE_REQUEST,
                                  payload=json.dumps(body).encode(), retain=False, dup=False)
        gateway.message(client, None, message)

    assert client.publish.call_count == 20
    assert all(call.args[0] == "lab/devices/plug-01/commands"
               for call in client.publish.call_args_list)
    events = [json.loads(line) for line in (tmp_path / "gateway.ndjson").read_text().splitlines()]
    assert events[-1]["event_type"] == "gateway_request_rejected"
    assert events[-1]["payload"]["reason"] == "rate_limited"
    assert events[-1]["payload"]["actor_id"] == "lab-rate-test"
