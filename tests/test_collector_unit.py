"""Normalization, log rotation, broker cursor and monitor failure cases."""
import json
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from collector.schema import normalize, utc_now
from collector.storage import JsonlWriter, BrokerTail
from collector.broker import normalize_broker
from collector.monitor import Monitor
from collector.main import Collector
from collections import OrderedDict
from unittest.mock import Mock
import threading

TOPIC = "lab/devices/temperature-01/telemetry"


def packet(**updates):
    return {"schema_version": 1, "device_id": "temperature-01", "simulated": True,
            "source": "simulator", "event_type": "telemetry", "result": "success",
            "event_id": "sample-1", "correlation_id": "correlation-1", "device_timestamp": utc_now(),
            "payload": {"temperature_c": 25, "humidity_percent": 50}, **updates}


def norm(**updates):
    return normalize(TOPIC, json.dumps(packet(**updates)).encode())


def test_normal_fields_and_timestamps():
    event = norm(device_timestamp="2026-10-27T15:00:00+07:00")
    assert event["validation_status"] == "valid"
    assert event["device_timestamp"] == "2026-10-27T15:00:00+07:00"
    assert event["device_timestamp_utc"] == "2026-10-27T08:00:00Z"
    assert event["device_timestamp_trusted"] is False
    assert event["correlation_id"] == "correlation-1" and event["device_event_id"] == "sample-1"
    assert event["event_id"] != "sample-1"


@pytest.mark.parametrize("raw", [b"{", b"[]", b"null", b"\xff", b'{"x":NaN}', b"x" * 16385,
                                     b"[" * 1200 + b"]" * 1200])
def test_malformed_input(raw):
    event = normalize(TOPIC, raw)
    assert event["result"] == "rejected" and event["validation_errors"]
    assert event["payload"] == {} and "raw" not in event


@pytest.mark.parametrize("key", ["schema_version", "device_id", "simulated", "source", "event_type", "result", "payload"])
def test_required_fields(key):
    obj = packet()
    del obj[key]
    assert normalize(TOPIC, json.dumps(obj).encode())["validation_status"] == "rejected"


@pytest.mark.parametrize("topic", ["lab/devices/unknown/telemetry", "lab/devices/temperature-01/commands", "other/topic"])
def test_unapproved_topic(topic):
    assert normalize(topic, json.dumps(packet()).encode())["validation_errors"] == ["unapproved_topic"]


def test_identity_and_source_cannot_be_forged():
    event = norm(device_id="esp32-s3-01", source="mosquitto", simulated=False)
    assert event["device_id"] == "temperature-01" and event["simulated"] is True
    assert event["source"] == "simulator" and event["result"] == "rejected"


@pytest.mark.parametrize("timestamp", [None, "bad", "2026-10-27T08:00:00", 3])
def test_missing_invalid_timestamp_does_not_invent_device_time(timestamp):
    event = norm(device_timestamp=timestamp, correlation_id=None, event_id=None)
    assert event["device_timestamp_utc"] is None
    assert event["correlation_id_origin"] == "generated"
    assert event["validation_status"] == "warning"


def test_redaction_and_escaped_newline():
    event = norm(payload={"password": "DO_NOT_LOG", "nested": {"api_key": "DO_NOT_LOG"}, "note": "line\nnext"})
    assert "DO_NOT_LOG" not in json.dumps(event)
    assert "\\n" in json.dumps(event)


def test_depth_and_list_limits():
    obj = {}
    for _ in range(10):
        obj = {"nested": obj}
    assert norm(payload=obj)["validation_status"] == "rejected"
    assert norm(payload={"values": list(range(129))})["validation_status"] == "rejected"


def test_rotation_and_trailing_record_repair(tmp_path):
    path = tmp_path / "events.ndjson"
    writer = JsonlWriter(path, max_bytes=100, backups=2)
    for i in range(30):
        writer.write({"index": i, "note": "line\nnext"})
    files = list(tmp_path.glob("events.ndjson*"))
    assert len(files) == 3
    for file in files:
        for line in file.read_text().splitlines():
            assert isinstance(json.loads(line), dict)
    with path.open("ab") as stream:
        stream.write(b'{"partial":')
    writer = JsonlWriter(path)
    assert writer.repaired_bytes == 11
    writer.write({"recovered": True})
    assert json.loads(path.read_text().splitlines()[-1])["recovered"]


def test_storage_failure_is_not_swallowed(tmp_path, monkeypatch):
    writer = JsonlWriter(tmp_path / "events.ndjson")
    monkeypatch.setattr("collector.storage.os.fsync", lambda fd: (_ for _ in ()).throw(OSError("disk failure")))
    with pytest.raises(OSError):
        writer.write({"test": True})


def test_broker_cursor_rotation_restart_and_partial_line(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    log = logs / "broker.log"
    log.write_text("first\npartial")
    cursor = tmp_path / "cursor.json"
    seen = []
    def consume(line, key, offset):
        seen.append(line.strip())
    tail = BrokerTail(logs, cursor)
    tail.poll(consume)
    assert seen == ["first"]
    with log.open("a") as stream:
        stream.write("-complete\n")
    log.rename(logs / "broker.log.1")
    log.write_text("new\n")
    BrokerTail(logs, cursor).poll(consume)
    assert seen == ["first", "partial-complete", "new"]
    BrokerTail(logs, cursor).poll(consume)
    assert len(seen) == 3


def test_broker_security_parser():
    line = "2026-10-27T08:00:00Z: Denied PUBLISH from lab-denied-test (d0, q1, r0, m1, 'lab/devices/esp32-s3-01/commands', ... (5 bytes))"
    event = normalize_broker(line, "1:2", 4)
    assert event["payload"]["actor_id"] == "lab-denied-test" and event["result"] == "denied"
    assert normalize_broker("Client <unknown> disconnected, not authorised", "1:2", 5)["event_type"] == "mqtt_authentication_rejected"
    assert normalize_broker("Sending PUBACK to device", "1:2", 6) is None


def test_anomaly_history_and_no_attack_verdict():
    monitor = Monitor()
    monitor.observe(norm(), 0)
    alerts = monitor.observe(norm(payload={"temperature_c": 180}), 5)
    assert alerts[0]["payload"]["classification"] == "anomaly_not_confirmed_attack"
    assert len(alerts[0]["payload"]["recent_event_ids"]) == 1


def test_timeout_retained_duplicate_disconnect_and_recovery():
    monitor = Monitor(timeout=35)
    event = norm()
    monitor.observe({**event, "mqtt_retained": True}, 0)
    assert not monitor.check(40, True, 0)
    monitor.observe(event, 1)
    assert not monitor.check(40, False, 0)
    assert not monitor.check(40, True, 35)
    assert monitor.check(80, True, 35)[0]["event_type"] == "device_timeout"
    assert not monitor.check(81, True, 35)
    assert monitor.observe(norm(), 82)[0]["event_type"] == "device_recovered"


def test_plug_requires_three_samples_and_duplicates_do_not_count():
    monitor = Monitor()
    event = normalize("lab/devices/plug-01/telemetry", json.dumps(packet(device_id="plug-01", payload={"state": "OFF", "power_w": 50})).encode())
    assert not monitor.observe(event, 0)
    assert not monitor.observe({**event, "duplicate_observed": True}, 1)
    assert not monitor.observe(event, 2)
    assert monitor.observe(event, 3)[0]["event_type"] == "telemetry_integrity_anomaly"


def test_manual_ack_follows_durable_write_and_failure_is_unacked():
    collector = Collector.__new__(Collector)
    collector.duplicates = OrderedDict()
    collector.writer = Mock()
    collector.monitor = Monitor()
    collector.client = Mock()
    collector.connected = threading.Event()
    collector.connected.set()
    collector.generation = 1
    calls = []
    collector.writer.write.side_effect = lambda event: calls.append("write")
    collector.client.ack.side_effect = lambda mid, qos: calls.append("ack")
    data = (TOPIC, json.dumps(packet()).encode(), False, 1, 10, utc_now(), 1)
    collector.consume_mqtt(data)
    assert calls == ["write", "ack"]
    collector.writer.write.side_effect = OSError("disk unavailable")
    with pytest.raises(OSError):
        collector.consume_mqtt(data)
    assert calls == ["write", "ack"]


def test_old_connection_packet_is_not_acked_on_new_connection():
    collector = Collector.__new__(Collector)
    collector.duplicates = OrderedDict()
    collector.writer = Mock()
    collector.monitor = Monitor()
    collector.client = Mock()
    collector.connected = threading.Event()
    collector.connected.set()
    collector.generation = 2
    collector.consume_mqtt((TOPIC, json.dumps(packet()).encode(), False, 1, 10, utc_now(), 1))
    collector.writer.write.assert_called_once()
    collector.client.ack.assert_not_called()
