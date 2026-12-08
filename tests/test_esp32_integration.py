"""Host-only tests with fake GPIO/I2C; never import or connect to the real board."""
import ast
import asyncio
import importlib.util
import json
from pathlib import Path
import sys
import time
from types import SimpleNamespace, ModuleType
from unittest.mock import Mock
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "esp32"))
sys.path.insert(0, str(ROOT))
from command_policy import validate, ReplayGuard
from collector.gateway import validate_request, Gateway, REQUEST
from collections import deque


def command(**updates):
    return {"command_id": "test-1", "boot_id": "boot1", "actor_id": "node-red",
            "issued_at_epoch": 1800000000, "ttl_seconds": 15, "action": "set_fan",
            "fan": 1, "on": True, **updates}


@pytest.mark.parametrize("changes", [{"boot_id": "old"}, {"actor_id": "fake"}, {"fan": True},
    {"fan": 3}, {"on": "true"}, {"command_id": ""}, {"ttl_seconds": 100},
    {"issued_at_epoch": 1}, {"issued_at_epoch": 1800000100}, {"action": "shell"}])
def test_board_rejects_invalid_command(changes):
    with pytest.raises(ValueError):
        validate(json.dumps(command(**changes)), False, "boot1", 1800000001)


@pytest.mark.parametrize("raw,retained", [(b"{", False), (b"[]", False), (b"x"*2049, False), (b"{}", True)])
def test_board_rejects_bad_transport(raw, retained):
    with pytest.raises(ValueError):
        validate(raw, retained, "boot1", 1800000001)


def test_replay_guard_and_gateway_strips_forged_actor():
    request = validate_request(json.dumps(command(actor_id="forged")), False, 1800000001)
    assert "actor_id" not in request and "boot_id" not in request
    guard = ReplayGuard()
    assert guard.accept("one") and not guard.accept("one")
    assert validate(json.dumps(command()), False, "boot1", 1800000001)["on"]
    with pytest.raises(ValueError):
        validate(json.dumps(command()), False, "boot1", None)


@pytest.mark.parametrize("changes", [{"issued_at_epoch": 1}, {"on": "false"}, {"action": "exec"}, {"fan": 3}])
def test_gateway_rejects_invalid_requests(changes):
    with pytest.raises(ValueError):
        validate_request(json.dumps(command(**changes)), False, 1800000001)


@pytest.fixture
def board(monkeypatch):
    class Pin:
        OUT, IN = 1, 0
        def __init__(self, number, mode=None, value=0):
            self.number, self.state = number, value
        def value(self, value=None):
            if value is not None:
                self.state = value
            return self.state
    cfg = ModuleType("config")
    for node in ast.parse((ROOT / "esp32/config.example.py").read_text()).body:
        if isinstance(node, ast.Assign):
            setattr(cfg, node.targets[0].id, ast.literal_eval(node.value))
    cfg.FAN1_ACTIVE, cfg.FAN2_ACTIVE = 0, 1
    cfg.WEB_CONTROL_TOKEN = "test-control-token"
    cfg.WEB_ALLOWED_CLIENTS = ("10.33.162.2",)
    monkeypatch.setitem(sys.modules, "config", cfg)
    monkeypatch.setitem(sys.modules, "machine", SimpleNamespace(Pin=Pin, I2C=Mock()))
    monkeypatch.setitem(sys.modules, "network", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "mqtt_bridge", SimpleNamespace(Bridge=Mock()))
    clock = {"now": 10000}
    monkeypatch.setattr(time, "ticks_ms", lambda: clock["now"], raising=False)
    monkeypatch.setattr(time, "ticks_diff", lambda a, b: a-b, raising=False)
    spec = importlib.util.spec_from_file_location("integration_board", ROOT / "esp32/main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.bridge = SimpleNamespace(emit=Mock())
    return module, clock


def test_independent_relay_polarity_and_mqtt_source(board):
    b, _ = board
    assert [p.value() for p in b.fan_pins] == [1, 0]
    b.execute(command())
    assert [p.value() for p in b.fan_pins] == [0, 0]
    assert b.fan_states == [True, False]
    kind, fields, source, cid = b.bridge.emit.call_args.args
    assert kind == "fan_control" and source == "mqtt" and cid == "test-1"
    assert fields["actor_id"] == "node-red"
    b.execute(command())
    assert b.fan_states == [True, False]


@pytest.mark.parametrize("gesture,selected,expected", [(8, 0, [False, False]), (4, 1, [False, False]),
    (1, 0, [True, False]), (2, 0, [False, False]), (16, 0, [True, True]), (32, 0, [False, False])])
def test_six_gestures(board, gesture, selected, expected):
    b, _ = board
    b.sensor_ok = True
    b.i2c = SimpleNamespace(readfrom_mem=lambda addr, register, count: bytes([gesture if register == 0x43 else 0]))
    b.poll_gesture()
    assert b.selected_fan == selected and b.fan_states == expected


def test_pir_existing_timing_and_manual_mode(board):
    b, clock = board
    b.pir_pin.value(1)
    b.poll_pir()
    assert not b.light_state
    clock["now"] += 800
    b.poll_pir()
    assert b.light_state
    b.pir_pin.value(0)
    b.poll_pir()
    clock["now"] += 2999
    b.poll_pir()
    assert b.light_state
    clock["now"] += 1
    b.poll_pir()
    assert not b.light_state
    b.change_light_mode("manual")
    b.set_light(True, "web")
    clock["now"] += 5000
    b.poll_pir()
    assert b.light_state


@pytest.mark.parametrize("method,token,peer,status,on", [
    ("POST", "test-control-token", "10.33.162.2", b"200 OK", True),
    ("GET", "test-control-token", "10.33.162.2", b"405", False),
    ("POST", "wrong", "10.33.162.2", b"200 OK", True),
    ("POST", "test-control-token", "10.33.162.99", b"403", False)])
def test_web_control_authorization(board, method, token, peer, status, on):
    b, _ = board
    class Reader:
        async def read(self, size):
            return (method+" /fan/1/on HTTP/1.1\r\nX-Control-Token: "+token+"\r\n\r\n").encode()
    class Writer:
        data = b""
        def get_extra_info(self, name): return (peer, 1234)
        def write(self, data): self.data += data
        async def drain(self): pass
        def close(self): pass
        async def wait_closed(self): pass
    writer = Writer()
    asyncio.run(b.http_client(Reader(), writer))
    assert status in writer.data and b.fan_states[0] is on


def test_gateway_boot_freshness_actor_binding_and_duplicate(monkeypatch):
    gateway = Gateway.__new__(Gateway)
    gateway.boot = None
    gateway.seen, gateway.rate = deque(maxlen=128), deque()
    client = Mock()
    client.publish.return_value = SimpleNamespace(rc=0)
    now = int(time.time())
    raw = json.dumps(command(issued_at_epoch=now, actor_id="spoofed"))
    message = SimpleNamespace(topic=REQUEST, payload=raw, retain=False)
    gateway.message(client, None, message)
    client.publish.assert_not_called()
    gateway.boot = ("fresh-boot", now)
    gateway.message(client, None, message)
    published = json.loads(client.publish.call_args.args[1])
    assert published["actor_id"] == "node-red" and published["boot_id"] == "fresh-boot"
    assert published["ttl_seconds"] == 15 and client.publish.call_args.kwargs["retain"] is False
    gateway.message(client, None, message)
    assert client.publish.call_count == 1
    gateway.message(client, None, SimpleNamespace(topic="lab/devices/esp32-s3-01/status", payload=b'{}'))
    assert gateway.boot is None


def test_gateway_rate_limit():
    gateway = Gateway.__new__(Gateway)
    now = int(time.time())
    gateway.boot = ("fresh", now)
    gateway.seen, gateway.rate = deque(maxlen=128), deque([now]*20)
    client = Mock()
    gateway.message(client, None, SimpleNamespace(topic=REQUEST, payload=json.dumps(command(issued_at_epoch=now)), retain=False))
    client.publish.assert_not_called()


def test_physical_event_schema_matches_collector(monkeypatch):
    from collector.schema import normalize
    monkeypatch.setitem(sys.modules, "network", SimpleNamespace())
    monkeypatch.setitem(sys.modules, "mqtt_as", SimpleNamespace(MQTTClient=object, config={}))
    spec = importlib.util.spec_from_file_location("bridge_under_test", ROOT / "esp32/mqtt_bridge.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    bridge = module.Bridge(SimpleNamespace(DEVICE_ID="esp32-s3-01"), lambda: {}, lambda c: None)
    event = bridge.envelope("fan_control", {"fan": 1, "on": False}, "gesture", "correlation-test")
    normalized = normalize("lab/devices/esp32-s3-01/events", json.dumps(event).encode())
    assert normalized["validation_status"] == "valid" and normalized["simulated"] is False
    assert normalized["device_source"] == "gesture" and normalized["correlation_id"] == "correlation-test"


@pytest.mark.parametrize("payload", [
    {"payload": {"status": "OFFLINE"}, "device_timestamp": None},
    {"payload": {"status": "ONLINE"}, "device_timestamp": None},
    {"payload": None}, [],
    {"payload": {"status": "ONLINE"}, "device_timestamp": "2026-10-30T06:00:00"},
])
def test_gateway_invalid_status_clears_boot_without_crashing(payload):
    gateway = Gateway.__new__(Gateway)
    gateway.boot = ("previous", time.time())
    gateway.message(None, None, SimpleNamespace(
        topic="lab/devices/esp32-s3-01/status", payload=json.dumps(payload)))
    assert gateway.boot is None


@pytest.mark.parametrize("cid", ["abc-XYZ_019", "a" * 80])
def test_board_accepts_ascii_command_ids(cid):
    assert validate(json.dumps(command(command_id=cid)), False, "boot1", 1800000001)["command_id"] == cid


@pytest.mark.parametrize("cid", ["a" * 81, "bad id", "bad/id", "bad\n", "caf\u00e9", "\uff11"])
def test_board_rejects_non_ascii_or_invalid_command_ids(cid):
    with pytest.raises(ValueError, match="invalid_command_id"):
        validate(json.dumps(command(command_id=cid)), False, "boot1", 1800000001)
