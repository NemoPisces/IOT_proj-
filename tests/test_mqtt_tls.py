"""Live TLS tests (MQTT_TLS_TEST_HOST defaults to localhost); do not authenticate as ESP32 or send device commands."""
import json
import os
from pathlib import Path
import queue
import socket
import ssl
import pytest
import paho.mqtt.client as mqtt

ROOT = Path(__file__).resolve().parents[1]
HOST = os.environ.get("MQTT_TLS_TEST_HOST", "127.0.0.1")


def context():
    return ssl.create_default_context(cafile=str(ROOT / "infrastructure/secrets/tls/ca.crt"))


def test_tls_certificate_hostname_and_protocol():
    with socket.create_connection((HOST, 8883), timeout=5) as sock:
        with context().wrap_socket(sock, server_hostname="iot-broker.lab") as stream:
            assert stream.version() in ("TLSv1.2", "TLSv1.3")


def test_wrong_hostname_rejected():
    with socket.create_connection((HOST, 8883), timeout=5) as sock:
        with pytest.raises(ssl.SSLCertVerificationError):
            context().wrap_socket(sock, server_hostname="wrong-broker.lab")


def test_untrusted_ca_rejected():
    with socket.create_connection((HOST, 8883), timeout=5) as sock:
        with pytest.raises(ssl.SSLCertVerificationError):
            ssl.create_default_context().wrap_socket(sock, server_hostname="iot-broker.lab")


def test_tls_authenticated_publish_and_acl_deny():
    credential = json.loads((ROOT / "infrastructure/secrets/credentials.json").read_text())["lab-denied-test"]
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="lab-denied-test", protocol=mqtt.MQTTv5)
    client.username_pw_set("lab-denied-test", credential)
    client.tls_set_context(context())
    replies = queue.Queue()
    client.on_connect = lambda c, u, f, reason, p: replies.put(reason.value)
    client.on_publish = lambda c, u, mid, reason, p: replies.put(reason.value)
    try:
        client.connect(HOST, 8883)
        client.loop_start()
        assert replies.get(timeout=5) == 0
        client.publish("lab/test/lab-denied-test/events", "tls-test", qos=1)
        assert replies.get(timeout=5) < 128
        # Deliberately unauthorized; broker must reject this before delivery.
        client.publish("lab/devices/esp32-s3-01/commands", "tls-denied-test", qos=1)
        assert replies.get(timeout=5) == 135
    finally:
        client.disconnect()
        client.loop_stop()
