"""Serial Docker lab tests; temporarily stop/restart only this project services."""
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import subprocess
import threading
import time
import uuid
import pytest
import paho.mqtt.client as mqtt

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infrastructure/docker-compose.yml"),
           "-f", str(ROOT / "infrastructure/compose.simulators.yml")]
DEVICES = {"temperature": "temperature-01", "smart-door": "door-01", "motion": "motion-01",
           "smart-plug": "plug-01", "smoke": "smoke-01"}


def compose(*args):
    return subprocess.run(COMPOSE + list(args), check=True, capture_output=True, text=True, timeout=90).stdout


class Probe:
    def __init__(self, username):
        credentials = json.loads((ROOT / "infrastructure/secrets/credentials.json").read_text())
        self.messages = queue.Queue()
        self.ready = threading.Event()
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=username, protocol=mqtt.MQTTv5)
        self.client.username_pw_set(username, credentials[username])

        def connect(c, u, flags, reason, props):
            if not reason.is_failure:
                if username == "collector":
                    c.subscribe("lab/devices/#", qos=1)
                self.ready.set()

        self.client.on_connect = connect
        self.client.on_message = lambda c, u, m: self.messages.put((m.topic, json.loads(m.payload), m.retain))
        self.client.connect("127.0.0.1", 1884, keepalive=10)
        self.client.loop_start()
        assert self.ready.wait(5)

    def wait(self, device, event_type, predicate=lambda e: True, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                topic, event, retained = self.messages.get(timeout=max(.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            if event["device_id"] == device and event["event_type"] == event_type and predicate(event):
                assert event["simulated"] is True and event["source"] == "simulator"
                assert topic.startswith(f"lab/devices/{device}/")
                return event
        raise AssertionError(f"Missing {device} {event_type}")

    def clear(self):
        while True:
            try:
                self.messages.get_nowait()
            except queue.Empty:
                break

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()


@pytest.fixture(scope="module")
def lab():
    compose("up", "-d", "--wait", "mosquitto")
    compose("stop", *DEVICES)
    reader, gateway = Probe("collector"), Probe("command-gateway")
    yield reader, gateway
    compose("up", "-d", *DEVICES)
    reader.close()
    gateway.close()


def send(lab, device, action="set_mode", **values):
    reader, gateway = lab
    cid = uuid.uuid4().hex
    payload = {"command_id": cid, "issued_at": datetime.now(timezone.utc).isoformat(),
               "ttl_seconds": 30, "action": action, **values}
    gateway.client.publish(f"lab/devices/{device}/commands", json.dumps(payload), qos=1).wait_for_publish(5)
    reader.wait(device, "command_executed", lambda e: e["correlation_id"] == cid)
    return payload


@pytest.mark.parametrize("service,device", DEVICES.items())
def test_independent_device(lab, service, device):
    reader, _ = lab
    reader.clear()
    compose("up", "-d", service)
    event = reader.wait(device, "telemetry")
    assert event["mode"] == "normal" and event["payload"]["health"] == "OK"
    reader.wait(device, "heartbeat")
    compose("stop", service)
    reader.wait(device, "availability", lambda e: e["payload"].get("reason") == "graceful_shutdown")


def test_all_devices_together(lab):
    reader, _ = lab
    compose("up", "-d", *DEVICES)
    for device in DEVICES.values():
        reader.wait(device, "telemetry", timeout=15)


@pytest.mark.parametrize("device,mode,field,expected", [
    ("temperature-01", "high_temperature", "health", "OK"),
    ("temperature-01", "unrealistic", "humidity_percent", 145.0),
    ("temperature-01", "spoofed", "injection_demo", True),
    ("door-01", "unauthorized_open", "door", "CLOSED"),
    ("door-01", "rapid_changes", "locked", True),
    ("motion-01", "nighttime", "simulated_local_hour", 2),
    ("motion-01", "frequent", "motion", True),
    ("plug-01", "abnormal_energy", "current_a", 18.0),
    ("plug-01", "inconsistent", "state", "OFF"),
    ("smoke-01", "alarm", "smoke", "ALARM"),
])
def test_fault_modes_over_mqtt(lab, device, mode, field, expected):
    reader, _ = lab
    try:
        send(lab, device, mode=mode)
        event = reader.wait(device, "telemetry", lambda e: e["mode"] == mode)
        assert event["payload"][field] == expected
    finally:
        send(lab, device, mode="normal")


def test_control_and_duplicate_validation(lab):
    reader, gateway = lab
    payload = send(lab, "plug-01", "set_state", on=False)
    event = reader.wait("plug-01", "telemetry", lambda e: e["payload"]["state"] == "OFF")
    assert event["payload"]["power_w"] == 0
    gateway.client.publish("lab/devices/plug-01/commands", json.dumps(payload), qos=1)
    reader.wait("plug-01", "command_duplicate", lambda e: e["correlation_id"] == payload["command_id"])
    gateway.client.publish("lab/devices/plug-01/commands", "not-json", qos=1)
    reader.wait("plug-01", "command_rejected")
    send(lab, "plug-01", "set_state", on=True)
    send(lab, "door-01", "set_lock", locked=False)
    reader.wait("door-01", "telemetry", lambda e: e["payload"]["locked"] is False)
    send(lab, "door-01", "set_lock", locked=True)


def test_offline_mode_and_recovery(lab):
    reader, _ = lab
    try:
        send(lab, "smoke-01", mode="offline")
        reader.wait("smoke-01", "availability", lambda e: e["payload"].get("reason") == "simulated_offline")
        reader.clear()
        with pytest.raises(AssertionError, match="Missing"):
            reader.wait("smoke-01", "telemetry", timeout=6)
    finally:
        compose("restart", "smoke")
    reader.wait("smoke-01", "telemetry", lambda e: e["mode"] == "normal")


def test_last_will_on_process_kill(lab):
    reader, _ = lab
    reader.clear()
    try:
        compose("kill", "-s", "SIGKILL", "smoke")
        event = reader.wait("smoke-01", "availability", lambda e: e["payload"].get("reason") == "connection_lost")
        assert event["device_timestamp"] is None
    finally:
        compose("up", "-d", "smoke")
    reader.wait("smoke-01", "telemetry")


def test_reconnect_after_broker_restart(lab):
    reader, _ = lab
    reader.clear()
    compose("restart", "mosquitto")
    reader.clear()
    for device in DEVICES.values():
        reader.wait(device, "telemetry", timeout=30)
