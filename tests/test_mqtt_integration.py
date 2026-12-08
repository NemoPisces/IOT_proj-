"""Live lab-only MQTT tests. No physical device or external broker is contacted."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import time
import uuid

import paho.mqtt.client as mqtt
import pytest

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infrastructure/docker-compose.yml")]
PORT = int(os.environ.get("MQTT_HOST_PORT", "1884"))
CREDENTIALS = json.loads((ROOT / "infrastructure/secrets/credentials.json").read_text())
DEVICES = ["temperature-01", "door-01", "motion-01", "plug-01", "smoke-01", "esp32-s3-01"]


@pytest.fixture(scope="module", autouse=True)
def isolate_from_running_simulators():
    # These tests authenticate as devices; avoid stealing their live sessions.
    override = ROOT / "infrastructure/compose.simulators.yml"
    if not override.exists():
        yield
        return
    command = COMPOSE + ["-f", str(override)]
    running = subprocess.check_output(command + ["ps", "--services", "--status", "running"], text=True).split()
    simulators = [s for s in running if s in ("temperature", "smart-door", "motion", "smart-plug", "smoke")]
    if simulators:
        subprocess.run(command + ["stop", *simulators], check=True, capture_output=True)
    try:
        yield
    finally:
        if simulators:
            subprocess.run(command + ["up", "-d", *simulators], check=True, capture_output=True)


class Session:
    def __init__(self, username=None, password=None):
        self.connected = threading.Event()
        self.subscribed = threading.Event()
        self.messages = queue.Queue()
        self.acks = queue.Queue()
        self.reason = None
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                                  client_id="test-" + uuid.uuid4().hex, protocol=mqtt.MQTTv5)
        if username:
            self.client.username_pw_set(username, password or CREDENTIALS[username])
        self.client.on_connect = self.on_connect
        self.client.on_subscribe = lambda *args: self.subscribed.set()
        self.client.on_message = lambda c, u, msg: self.messages.put((msg.topic, msg.payload, msg.retain))
        self.client.on_publish = lambda c, u, mid, reason, props: self.acks.put(reason.value)

    def on_connect(self, client, userdata, flags, reason, properties):
        self.reason = reason.value
        self.connected.set()

    def start(self):
        self.client.connect("127.0.0.1", PORT, keepalive=10)
        self.client.loop_start()
        assert self.connected.wait(5), "CONNACK timeout"
        return self

    def subscribe(self, topic):
        self.subscribed.clear()
        self.client.subscribe(topic, qos=1)
        assert self.subscribed.wait(5), "SUBACK timeout"

    def publish(self, topic, payload, retain=False):
        self.client.publish(topic, payload, qos=1, retain=retain)
        return self.acks.get(timeout=5)

    def close(self):
        self.client.disconnect()
        self.client.loop_stop()


@contextmanager
def session(username=None, password=None):
    s = Session(username, password)
    try:
        yield s.start()
    finally:
        s.close()


def run_compose(*args):
    return subprocess.run(COMPOSE + list(args), check=True, capture_output=True, text=True).stdout


@pytest.mark.parametrize("device", DEVICES)
def test_device_telemetry_and_command_delivery(device):
    with session("collector") as reader, session(device) as dev, session("command-gateway") as gateway:
        assert reader.reason == dev.reason == gateway.reason == 0
        topic = f"lab/devices/{device}/telemetry"
        reader.subscribe(topic)
        payload = json.dumps({"test_id": uuid.uuid4().hex, "simulated": True})
        assert dev.publish(topic, payload) < 128
        assert reader.messages.get(timeout=5)[:2] == (topic, payload.encode())
        command_topic = f"lab/devices/{device}/commands"
        dev.subscribe(command_topic)
        assert gateway.publish(command_topic, '{"test_only":true}') < 128
        assert dev.messages.get(timeout=5)[1] == b'{"test_only":true}'


@pytest.mark.parametrize("username,password", [(None, None), ("temperature-01", "invalid-test-password")])
def test_connection_rejected(username, password):
    with session(username, password) as client:
        assert client.reason in (134, 135)


def test_denied_publish_not_delivered_and_broker_evidence():
    topic = "lab/devices/esp32-s3-01/commands"
    marker = uuid.uuid4().hex
    with session("esp32-s3-01") as device, session("lab-denied-test") as attacker:
        device.subscribe(topic)
        assert attacker.publish(topic, marker) == 135
        with pytest.raises(queue.Empty):
            device.messages.get(timeout=1)
    logs = run_compose("exec", "-T", "mosquitto", "tail", "-n", "150", "/mosquitto/log/broker.log")
    assert "Denied PUBLISH from lab-denied-test" in logs
    assert topic in logs


@pytest.mark.parametrize("actor,topic", [
    ("temperature-01", "lab/devices/door-01/telemetry"),
    ("collector", "lab/devices/esp32-s3-01/commands"),
    ("node-red", "lab/devices/esp32-s3-01/commands"),
    ("lab-rate-test", "lab/requests/node-red/plug-01"),
    ("healthcheck", "lab/devices/plug-01/telemetry"),
])
def test_cross_identity_publish_denied(actor, topic):
    with session(actor) as client:
        assert client.publish(topic, "test") == 135


def test_unauthorized_read_is_not_delivered():
    topic = "lab/devices/temperature-01/telemetry"
    with session("lab-denied-test") as denied, session("temperature-01") as writer, session("collector") as allowed:
        denied.subscribe(topic)
        allowed.subscribe(topic)
        assert writer.publish(topic, "read-isolation") < 128
        assert allowed.messages.get(timeout=5)[1] == b"read-isolation"
        with pytest.raises(queue.Empty):
            denied.messages.get(timeout=1)


@pytest.mark.parametrize("actor", ["node-red", "lab-rate-test"])
def test_authorized_request_delivery(actor):
    topic = f"lab/requests/{actor}/plug-01"
    with session("command-gateway") as gateway, session(actor) as requester:
        gateway.subscribe(topic)
        assert requester.publish(topic, "request-test") < 128
        assert gateway.messages.get(timeout=5)[1] == b"request-test"


def test_restart_and_recreate_preserve_retained_state_and_credentials():
    topic = "lab/devices/temperature-01/state"
    marker = "persistence-" + uuid.uuid4().hex
    secret_path = ROOT / "infrastructure/secrets/password_file"
    original_hashes = secret_path.read_bytes()
    with session("temperature-01") as writer:
        assert writer.publish(topic, marker, retain=True) < 128
    try:
        for operation in [("restart", "mosquitto"), ("up", "-d", "--force-recreate", "--wait", "mosquitto")]:
            run_compose(*operation)
            deadline = time.monotonic() + 45
            while True:
                status = json.loads(run_compose("ps", "--format", "json"))
                if isinstance(status, list):
                    status = status[0]
                if status.get("Health") == "healthy":
                    break
                assert time.monotonic() < deadline, "Broker health timeout"
                time.sleep(1)
            with session("collector") as reader:
                assert reader.reason == 0
                reader.subscribe(topic)
                assert reader.messages.get(timeout=5) == (topic, marker.encode(), True)
            assert secret_path.read_bytes() == original_hashes
            test_denied_publish_not_delivered_and_broker_evidence()
    finally:
        with session("temperature-01") as writer:
            writer.publish(topic, b"", retain=True)
