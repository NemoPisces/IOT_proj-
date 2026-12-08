"""Read-only MQTT and broker-log collector; never publishes device commands."""
from collections import OrderedDict
import json
import os
from pathlib import Path
import queue
import signal
import threading
import time
import paho.mqtt.client as mqtt
from collector.schema import normalize, base_event, utc_now
from collector.storage import JsonlWriter, BrokerTail
from collector.broker import normalize_broker
from collector.brokerlog import SessionTracker
from collector.monitor import Monitor
from collector.integrity import IntegrityTail


def diagnostic(event_type, **fields):
    print(json.dumps({"logged_at": utc_now(), "event_type": event_type, **fields}), flush=True)


class Collector:
    def __init__(self):
        self.stop = threading.Event()
        self.connected = threading.Event()
        self.queue = queue.Queue(maxsize=256)
        self.overload = threading.Event()
        self.generation = 0
        self.connected_since = time.monotonic()
        self.duplicates = OrderedDict()
        self.directory = Path(os.environ.get("LOG_DIRECTORY", "/data"))
        self.writer = JsonlWriter(self.directory / "events.ndjson")
        self.tail = BrokerTail(os.environ.get("BROKER_LOG_DIRECTORY", "/broker-logs"), self.directory / "broker-cursor.json")
        self.sessions = SessionTracker(self.directory / "broker-sessions.json")
        self.monitor = Monitor()
        self.integrity = IntegrityTail("/host-integrity", "/run/secrets/integrity_hmac", self.directory/"integrity-seen.json")
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="collector",
                                  protocol=mqtt.MQTTv5, manual_ack=True)
        self.client.username_pw_set("collector", Path("/run/secrets/mqtt_password").read_text().strip())
        self.client.reconnect_delay_set(1, 15)
        self.client.on_connect = self.on_connect
        self.client.on_disconnect = self.on_disconnect
        self.client.on_message = self.on_message
        self.client.on_connect_fail = lambda c, u: diagnostic("mqtt_retry")
        self.client.on_subscribe = self.on_subscribe

    def on_connect(self, client, userdata, flags, reason, properties):
        if reason.is_failure:
            diagnostic("mqtt_auth_rejected", reason_code=reason.value)
            return
        self.generation += 1
        self.connected_since = time.monotonic()
        self.connected.set()
        # Skip replay of retained snapshots when this persistent subscription already exists.
        for suffix in ("telemetry", "events", "state", "status"):
            client.subscribe(f"lab/devices/+/{suffix}", options=mqtt.SubscribeOptions(qos=1, retainHandling=1))
        diagnostic("mqtt_connected", session_present=flags.session_present)

    def on_subscribe(self, client, userdata, mid, reasons, properties):
        if any(reason.is_failure for reason in reasons):
            diagnostic("subscription_rejected")
            self.overload.set()

    def on_disconnect(self, client, userdata, flags, reason, properties):
        self.connected.clear()
        diagnostic("mqtt_disconnected", reason_code=reason.value)

    def on_message(self, client, userdata, message):
        # Only immutable bounded packets enter the worker queue.
        try:
            self.queue.put_nowait((message.topic, bytes(message.payload), message.retain, message.qos,
                                   message.mid, utc_now(), self.generation))
        except queue.Full:
            diagnostic("queue_overflow", capacity=256, action="restart_without_ack")
            self.overload.set()

    def consume_mqtt(self, packet):
        topic, raw, retained, qos, mid, received, generation = packet
        event = normalize(topic, raw, retained, qos, received)
        key = (event["device_id"], event["device_event_id"], event["raw_sha256"])
        event["duplicate_observed"] = bool(event["device_event_id"] and key in self.duplicates)
        self.writer.write(event)
        for derived in self.monitor.observe(event, time.monotonic()):
            self.writer.write(derived)
        self.duplicates[key] = True
        if len(self.duplicates) > 4096:
            self.duplicates.popitem(last=False)
        # Never ACK a packet identifier from a previous connection generation.
        if generation == self.generation and self.connected.is_set():
            self.client.ack(mid, qos)

    def consume_broker(self, line, file_id, offset):
        observed = self.sessions.observe(line, offset)  # every line, in order, so denials can be tied to their connection
        event = normalize_broker(line, file_id, offset, self.sessions, observed)
        if event is not None:
            self.writer.write(event)

    def run(self):
        properties = mqtt.Properties(mqtt.PacketTypes.CONNECT)
        properties.SessionExpiryInterval = 3600
        properties.ReceiveMaximum = 32
        self.client.connect_async(os.environ.get("MQTT_HOST", "mosquitto"), 1883, keepalive=15,
                                  clean_start=False, properties=properties)
        self.writer.write(base_event("collector", "collector_started",
                                    {"repaired_trailing_bytes": self.writer.repaired_bytes}))
        self.client.loop_start()
        next_tail = 0.0
        try:
            while not self.stop.is_set():
                if self.overload.is_set():
                    raise RuntimeError("queue_or_subscription_failure")
                for _ in range(64):
                    try:
                        self.consume_mqtt(self.queue.get_nowait())
                    except queue.Empty:
                        break
                now = time.monotonic()
                if now >= next_tail:
                    self.tail.poll(self.consume_broker)
                    self.integrity.poll(self.writer.write)
                    for event in self.monitor.check(now, self.connected.is_set(), self.connected_since):
                        self.writer.write(event)
                    next_tail = now + 1
                    Path("/tmp/collector-health.json").write_text(json.dumps(
                        {"updated": time.time(), "mqtt_connected": self.connected.is_set()}))
                self.stop.wait(.05)
        finally:
            self.client.disconnect()
            self.client.loop_stop()
            # Pending QoS1 messages remain unacknowledged for broker redelivery.
            diagnostic("collector_stopped", pending_packets=self.queue.qsize())


def main():
    try:
        collector = Collector()
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, lambda s, f: collector.stop.set())
        collector.run()
    except Exception as exc:
        # No raw payload, credentials, or exception text is logged.
        diagnostic("collector_fatal", error_type=type(exc).__name__, action="container_restart")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
