"""Live collection tests scoped to the project, with cleanup of device modes."""
import json
from pathlib import Path
import subprocess
import time
import uuid
import pytest
from test_mqtt_integration import session
from collector.schema import utc_now

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose"]
for name in ("docker-compose.yml", "compose.simulators.yml", "compose.collector.yml"):
    COMPOSE += ["-f", str(ROOT / "infrastructure" / name)]


def compose(*args):
    return subprocess.check_output(COMPOSE + list(args), text=True, timeout=90)


def records(kind=None):
    args = ["exec", "-T", "collector", "python", "-m", "collector.inspect_events", "--last", "1000"]
    if kind:
        args += ["--event-type", kind]
    return [json.loads(line) for line in compose(*args).splitlines()]


def wait_for(predicate, kind=None, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for record in reversed(records(kind)):
            if predicate(record):
                return record
        time.sleep(.5)
    raise AssertionError("Expected collector event not found")


def payload(marker, **updates):
    return {"schema_version": 1, "device_id": "temperature-01", "simulated": True,
            "source": "simulator", "event_id": marker, "correlation_id": marker,
            "event_type": "telemetry", "result": "success", "device_timestamp": utc_now(),
            "payload": {"temperature_c": 25, "humidity_percent": 50}, **updates}


def test_all_simulators_collected():
    after = utc_now()
    for device in ("temperature-01", "door-01", "motion-01", "plug-01", "smoke-01"):
        event = wait_for(lambda r: r["device_id"] == device and r["collected_at"] > after, "telemetry")
        assert event["simulated"] and event["identity_basis"] == "topic_acl_namespace"
        assert event["device_timestamp"] and event["correlation_id_origin"] == "preserved"


def test_bad_input_redaction_identity_and_recovery():
    compose("stop", "temperature")
    try:
        with session("temperature-01") as publisher:
            marker = uuid.uuid4().hex
            publisher.publish("lab/devices/temperature-01/telemetry", json.dumps(payload(marker, device_id="esp32-s3-01")))
            event = wait_for(lambda r: r["correlation_id"] == marker, "validation_error")
            assert event["device_id"] == "temperature-01" and event["result"] == "rejected"
            publisher.publish("lab/devices/temperature-01/telemetry", "{malformed")
            wait_for(lambda r: "invalid_json_object" in r["validation_errors"], "validation_error")
            marker = uuid.uuid4().hex
            obj = payload(marker, device_timestamp=None, payload={"temperature_c": 24, "secret": "SENSITIVE_TEST_VALUE"})
            publisher.publish("lab/devices/temperature-01/telemetry", json.dumps(obj))
            event = wait_for(lambda r: r["correlation_id"] == marker, "telemetry")
            assert event["device_timestamp"] is None and event["payload"]["secret"] == "[REDACTED]"
            assert "SENSITIVE_TEST_VALUE" not in json.dumps(event)
    finally:
        compose("up", "-d", "temperature")


def test_broker_rejection_ingested():
    after = utc_now()
    with session("lab-denied-test") as denied:
        assert denied.publish("lab/devices/esp32-s3-01/commands", "collector-test") == 135
    event = wait_for(lambda r: r["collected_at"] > after and r["payload"]["actor_id"] == "lab-denied-test", "mqtt_publish_denied")
    assert event["source"] == "mosquitto" and event["result"] == "denied"


def test_anomaly_with_history():
    def control(mode):
        result = subprocess.run([str(ROOT / ".venv/Scripts/python.exe"), str(ROOT / "scripts/simulator_control.py"),
                                 "temperature-01", "set_mode", mode], check=True, capture_output=True, text=True)
        cid = json.loads(result.stdout)["command_id"]
        wait_for(lambda r: r["correlation_id"] == cid, "command_executed")
    after = utc_now()
    # A running container is not yet proof that its command subscription is ready.
    wait_for(lambda r: r["device_id"] == "temperature-01" and r["collected_at"] > after, "telemetry")
    try:
        control("unrealistic")
        event = wait_for(lambda r: r["device_id"] == "temperature-01" and r["collected_at"] > after,
                         "telemetry_integrity_anomaly")
        assert event["payload"]["recent_event_ids"]
        assert event["payload"]["classification"] == "anomaly_not_confirmed_attack"
    finally:
        control("normal")


def test_broker_authentication_rejection_ingested():
    after = utc_now()
    with session("lab-denied-test", "invalid-test-password") as denied:
        assert denied.reason in (134, 135)
    event = wait_for(lambda r: r["collected_at"] > after, "mqtt_authentication_rejected")
    assert event["payload"]["actor_id"] is None


def test_collector_recreate_preserves_logs_and_resumes():
    baseline = records("telemetry")[-1]["event_id"]
    compose("up", "-d", "--force-recreate", "--wait", "collector")
    assert any(r["event_id"] == baseline for r in records("telemetry"))
    after = utc_now()
    wait_for(lambda r: r["collected_at"] > after, "telemetry")


def test_broker_restart_and_collector_reconnect():
    compose("restart", "mosquitto")
    after = utc_now()
    for device in ("temperature-01", "door-01", "motion-01", "plug-01", "smoke-01"):
        wait_for(lambda r: r["device_id"] == device and r["collected_at"] > after, "telemetry", timeout=30)


def test_timeout_and_recovery_without_declaring_attack():
    compose("stop", "temperature")
    after = utc_now()
    try:
        with session("temperature-01") as publisher:
            marker = uuid.uuid4().hex
            publisher.publish("lab/devices/temperature-01/telemetry", json.dumps(payload(marker)))
            wait_for(lambda r: r["correlation_id"] == marker, "telemetry")
        event = wait_for(lambda r: r["device_id"] == "temperature-01" and r["collected_at"] > after,
                         "device_timeout", timeout=45)
        assert event["payload"]["classification"] == "availability"
    finally:
        compose("up", "-d", "temperature")
    wait_for(lambda r: r["device_id"] == "temperature-01" and r["collected_at"] > after, "device_recovered")
