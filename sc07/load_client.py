"""Bounded QoS 1 retained-message pressure test for the isolated SC07 broker."""
from __future__ import annotations

import json
import os
import signal
import threading
import time
import uuid

import paho.mqtt.client as mqtt

HOST = os.environ.get("SC07_MQTT_HOST", "sc07-broker")
PORT = int(os.environ.get("SC07_MQTT_PORT", "1883"))
DURATION = min(45, max(1, int(os.environ.get("SC07_DURATION_SECONDS", "45"))))
CLIENT_LIMIT = min(12, max(1, int(os.environ.get("SC07_CLIENT_LIMIT", "12"))))
RETAINED_TOPICS = min(1800, max(1, int(os.environ.get("SC07_RETAINED_TOPICS", "1500"))))
PAYLOAD_BYTES = min(8000, max(256, int(os.environ.get("SC07_PAYLOAD_BYTES", "8000"))))
ACTIVE_TOPICS = min(512, max(1, int(os.environ.get("SC07_ACTIVE_TOPICS", "256"))))
ACTIVE_PUBLISH_LIMIT = min(120000, max(1000, int(os.environ.get("SC07_ACTIVE_PUBLISH_LIMIT", "120000"))))
PASSWORD_FILE = os.environ.get("SC07_PASSWORD_FILE", "/run/secrets/mqtt_password")
ACTOR = "sc07-load"
RUN_ID = uuid.uuid4().hex
TOPIC_ROOT = f"lab/sc07/pressure/{RUN_ID}"
stop = threading.Event()
lock = threading.Lock()
counts = {"queued": 0, "acked": 0, "failed": 0, "connected": 0, "refused": 0,
          "active_published": 0}


def emit(event_type: str, **fields: object) -> None:
    with lock:
        snapshot = dict(counts)
    print(json.dumps({"source": "sc07_load", "event_type": event_type,
                      "timestamp": time.time(), "run_id": RUN_ID,
                      **snapshot, **fields}, separators=(",", ":")), flush=True)


def on_signal(_signum, _frame):
    stop.set()


def main() -> int:
    if HOST != "sc07-broker" or PORT != 1883:
        raise SystemExit("SC07 target is fixed to the isolated broker service")
    password = open(PASSWORD_FILE, encoding="utf-8").read().strip()
    if not password:
        raise SystemExit("SC07 load credential is empty")
    if PAYLOAD_BYTES + 128 > 8192:
        raise SystemExit("SC07 payload exceeds the broker's fixed message limit")

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    deadline = time.monotonic() + DURATION
    outcomes: dict[int, str] = {}
    clients: list[mqtt.Client] = []
    connection_lock = threading.Lock()
    seed_lock = threading.Lock()
    seed_complete = threading.Event()
    seed_workers_done = 0
    emit("sc07_load_started", max_clients=CLIENT_LIMIT,
         duration_seconds=DURATION, retained_topics=RETAINED_TOPICS,
         payload_bytes=PAYLOAD_BYTES, active_topics=ACTIVE_TOPICS,
         active_publish_limit=ACTIVE_PUBLISH_LIMIT, qos=1, retain=True,
         target=HOST, port=PORT)

    for index in range(CLIENT_LIMIT):
        if stop.is_set() or time.monotonic() >= deadline:
            break
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                             client_id=f"sc07-load-{RUN_ID[:8]}-{index:02d}",
                             protocol=mqtt.MQTTv5)
        client.username_pw_set(ACTOR, password)
        client.max_inflight_messages_set(20)
        client.max_queued_messages_set(20)

        def on_connect(_client, _userdata, _flags, reason, _properties, client_index=index):
            result = "refused" if reason.is_failure else "connected"
            with connection_lock:
                outcomes[client_index] = result
            with lock:
                counts[result] += 1

        def on_publish(_client, _userdata, _mid, reason_code, _properties):
            with lock:
                if reason_code.is_failure:
                    counts["failed"] += 1
                else:
                    counts["acked"] += 1

        client.on_connect = on_connect
        client.on_publish = on_publish
        try:
            client.connect_async(HOST, PORT, keepalive=20)
            client.loop_start()
            clients.append(client)
        except (OSError, ValueError) as exc:
            emit("sc07_client_connect_error", client_index=index,
                 error_type=type(exc).__name__)
        if stop.wait(0.10):
            break

    connect_deadline = min(deadline, time.monotonic() + 8)
    while not stop.is_set() and time.monotonic() < connect_deadline:
        with connection_lock:
            if len(outcomes) >= len(clients):
                break
        stop.wait(0.1)

    with connection_lock:
        publishers = [clients[i] for i, status in outcomes.items()
                      if status == "connected" and i < len(clients)]
    # Map successful connections to their actual client handles. A denied
    # identity is never retried beyond the bounded CLIENT_LIMIT above.
    connected_pairs = []
    for client in clients:
        if client.is_connected():
            connected_pairs.append(client)
    publishers = connected_pairs
    emit("sc07_retained_seed_started", publisher_count=len(publishers),
         retained_topics=RETAINED_TOPICS, payload_bytes=PAYLOAD_BYTES)

    def send(client: mqtt.Client, topic_index: int, pending: list) -> bool:
        with lock:
            if counts["queued"] >= RETAINED_TOPICS:
                return False
            counts["queued"] += 1
        info = client.publish(f"{TOPIC_ROOT}/{topic_index:05d}",
                              payload=PAYLOAD, qos=1, retain=True)
        if info.rc != mqtt.MQTT_ERR_SUCCESS:
            with lock:
                counts["failed"] += 1
                counts["queued"] -= 1
            return False
        pending.append(info)
        if len(pending) >= 20:
            oldest = pending.pop(0)
            try:
                oldest.wait_for_publish(timeout=1)
            except RuntimeError:
                pass
        return True

    PAYLOAD = (b"SC07 bounded retained MQTT load; isolated broker only. "
               + b"X" * PAYLOAD_BYTES)[:PAYLOAD_BYTES]

    def publisher_worker(worker_index: int, client: mqtt.Client) -> None:
        nonlocal seed_workers_done
        pending = []
        # Seed a finite set of retained topics to consume broker memory.
        for topic_index in range(worker_index, RETAINED_TOPICS, len(publishers)):
            if stop.is_set() or time.monotonic() >= deadline:
                break
            if not send(client, topic_index, pending):
                time.sleep(0.001)
        for info in pending:
            if stop.is_set():
                break
            try:
                info.wait_for_publish(timeout=2)
            except RuntimeError:
                pass
        pending.clear()
        with seed_lock:
            seed_workers_done += 1
            if seed_workers_done >= len(publishers):
                seed_complete.set()
        while not stop.is_set() and time.monotonic() < deadline and not seed_complete.is_set():
            stop.wait(0.05)

        # Replace values on a fixed set of retained topics. QoS 1 makes the
        # broker process and acknowledge updates without subscriber queues or
        # unbounded retained-topic growth.
        cursor = worker_index
        pending = []
        while not stop.is_set() and time.monotonic() < deadline:
            with lock:
                if counts["active_published"] >= ACTIVE_PUBLISH_LIMIT:
                    break
                counts["active_published"] += 1
            hot_index = cursor % ACTIVE_TOPICS
            cursor += len(publishers)
            info = client.publish(f"{TOPIC_ROOT}/{hot_index:05d}",
                                  payload=PAYLOAD, qos=1, retain=True)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                with lock:
                    counts["active_published"] -= 1
                    counts["failed"] += 1
                time.sleep(0.005)
            else:
                pending.append(info)
                if len(pending) >= 20:
                    oldest = pending.pop(0)
                    try:
                        oldest.wait_for_publish(timeout=1)
                    except RuntimeError:
                        pass
                time.sleep(0.001)
        for info in pending:
            if stop.is_set():
                break
            try:
                info.wait_for_publish(timeout=1)
            except RuntimeError:
                pass

    workers = []
    if publishers:
        for index, client in enumerate(publishers):
            worker = threading.Thread(target=publisher_worker, args=(index, client),
                                      name=f"sc07-publisher-{index}", daemon=True)
            workers.append(worker)
            worker.start()
    else:
        emit("sc07_no_publishers", reason="broker_did_not_accept_test_clients")

    last_emit = 0.0
    try:
        while not stop.is_set() and time.monotonic() < deadline:
            if time.monotonic() - last_emit >= 1:
                emit("sc07_load_status", publisher_count=len(publishers),
                     retained_topics=RETAINED_TOPICS, active_topics=ACTIVE_TOPICS,
                     active_publish_limit=ACTIVE_PUBLISH_LIMIT)
                last_emit = time.monotonic()
            if not any(worker.is_alive() for worker in workers):
                break
            stop.wait(0.2)
    finally:
        stop.set()
        for worker in workers:
            worker.join(timeout=2)
        for client in clients:
            try:
                client.disconnect()
                client.loop_stop()
            except (OSError, RuntimeError):
                pass
        emit("sc07_load_finished", publisher_count=len(publishers),
             retained_topics=RETAINED_TOPICS, active_topics=ACTIVE_TOPICS,
             active_publish_limit=ACTIVE_PUBLISH_LIMIT, stopped_early=stop.is_set())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
