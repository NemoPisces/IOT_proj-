"""Bounded retained-message pressure test against the SC07 lab broker only."""
from __future__ import annotations

import argparse
import json
import signal
import threading
import time
import uuid
from pathlib import Path

import paho.mqtt.client as mqtt

# This is the VMware NAT host address for the isolated SC07 broker. Keep the
# target fixed so the transferred Kali bundle cannot be aimed at other hosts.
HOST = "192.168.42.1"
PORT = 1883
ACTOR = "sc07-load"
CLIENT_LIMIT = 12
DURATION_SECONDS = 45
RETAINED_TOPICS = 1300
PAYLOAD_BYTES = 8000
ACTIVE_TOPICS = 256
ACTIVE_PUBLISH_LIMIT = 120000
RUN_ID = uuid.uuid4().hex
TOPIC_ROOT = f"lab/sc07/pressure/{RUN_ID}"
PAYLOAD = (b"SC07 bounded Kali-origin MQTT pressure test; isolated broker only. "
           + b"X" * PAYLOAD_BYTES)[:PAYLOAD_BYTES]

stop = threading.Event()
unexpected_disconnect = threading.Event()
state_lock = threading.Lock()
counts = {"connected": 0, "refused": 0, "queued": 0, "acked": 0,
          "failed": 0, "active_published": 0}
clients: list[mqtt.Client] = []


def emit(event_type: str, **fields: object) -> None:
    with state_lock:
        snapshot = dict(counts)
    print(json.dumps({"source": "sc07_kali_load", "event_type": event_type,
                      "run_id": RUN_ID, "timestamp": time.time(),
                      **snapshot, **fields}, separators=(",", ":")), flush=True)


def request_stop(_signum: int, _frame: object) -> None:
    stop.set()


def worker(index: int, password: str, deadline: float, seed_barrier: threading.Barrier) -> None:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                         client_id=f"sc07-kali-{RUN_ID[:8]}-{index:02d}",
                         protocol=mqtt.MQTTv5)
    client.username_pw_set(ACTOR, password)
    client.max_inflight_messages_set(10)
    client.max_queued_messages_set(20)
    # If the broker restarts, fail closed rather than reconnecting and keeping
    # pressure on the recovered broker.
    client.reconnect_delay_set(min_delay=60, max_delay=60)
    connected = threading.Event()
    refused = threading.Event()

    def on_connect(_client, _userdata, _flags, reason_code, _properties) -> None:
        if reason_code.is_failure:
            refused.set()
            with state_lock:
                counts["refused"] += 1
        else:
            connected.set()
            with state_lock:
                counts["connected"] += 1

    def on_disconnect(_client, _userdata, _disconnect_flags, reason_code, _properties) -> None:
        if not stop.is_set():
            emit("sc07_kali_connection_lost", client_index=index,
                 reason=str(reason_code))
            unexpected_disconnect.set()
            stop.set()

    def on_publish(_client, _userdata, _mid, reason_code, _properties) -> None:
        with state_lock:
            if reason_code.is_failure:
                counts["failed"] += 1
            else:
                counts["acked"] += 1

    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_publish = on_publish
    clients.append(client)

    try:
        client.connect(HOST, PORT, keepalive=20)
        client.loop_start()
        wait_until = min(deadline, time.monotonic() + 8)
        while not stop.is_set() and not connected.is_set() and not refused.is_set() \
                and time.monotonic() < wait_until:
            stop.wait(0.05)
        if not connected.is_set():
            if refused.is_set():
                emit("sc07_kali_connection_refused", client_index=index)
            else:
                emit("sc07_kali_connection_timeout", client_index=index)
                stop.set()
            return

        emit("sc07_kali_client_connected", client_index=index)
        seed_barrier.wait(timeout=10)

        # Retain a finite number of 8 KB messages. The unique run topic prefix
        # prevents collision with the virtual plug or the main MQTT broker.
        for topic_index in range(index, RETAINED_TOPICS, CLIENT_LIMIT):
            if stop.is_set() or time.monotonic() >= deadline:
                break
            with state_lock:
                counts["queued"] += 1
            info = client.publish(f"{TOPIC_ROOT}/{topic_index:05d}",
                                  PAYLOAD, qos=1, retain=True)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                with state_lock:
                    counts["queued"] -= 1
                    counts["failed"] += 1
                stop.set()
                break
            if topic_index % 20 == index:
                try:
                    info.wait_for_publish(timeout=2)
                except RuntimeError:
                    stop.set()
                    break

        try:
            seed_barrier.wait(timeout=10)
        except threading.BrokenBarrierError:
            stop.set()
            return
        emit("sc07_kali_retained_seed_finished", client_index=index,
             retained_topics=RETAINED_TOPICS)

        cursor = index
        while not stop.is_set() and time.monotonic() < deadline:
            with state_lock:
                if counts["active_published"] >= ACTIVE_PUBLISH_LIMIT:
                    break
                counts["active_published"] += 1
            info = client.publish(f"{TOPIC_ROOT}/{cursor % ACTIVE_TOPICS:05d}",
                                  PAYLOAD, qos=1, retain=True)
            cursor += CLIENT_LIMIT
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                with state_lock:
                    counts["active_published"] -= 1
                    counts["failed"] += 1
                stop.set()
                break
            if cursor % 40 == index:
                try:
                    info.wait_for_publish(timeout=1)
                except RuntimeError:
                    stop.set()
                    break
            time.sleep(0.002)
    except (OSError, ValueError, RuntimeError) as exc:
        emit("sc07_kali_client_error", client_index=index,
             error_type=type(exc).__name__)
        stop.set()
    finally:
        try:
            if client.is_connected():
                client.disconnect()
        except (OSError, RuntimeError):
            pass
        try:
            client.loop_stop()
        except RuntimeError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password-file", default="./load_password",
                        help="copied SC07 test credential file (never printed)")
    args = parser.parse_args()
    password_path = Path(args.password_file)
    if not password_path.is_file():
        raise SystemExit(f"Missing test credential file: {password_path}")
    password = password_path.read_text(encoding="utf-8").strip()
    if not password:
        raise SystemExit("SC07 test credential file is empty")

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    deadline = time.monotonic() + DURATION_SECONDS
    seed_barrier = threading.Barrier(CLIENT_LIMIT)
    emit("sc07_kali_load_started", target_host=HOST, target_port=PORT,
         max_clients=CLIENT_LIMIT, max_duration_seconds=DURATION_SECONDS,
         retained_topics=RETAINED_TOPICS, payload_bytes=PAYLOAD_BYTES,
         active_topics=ACTIVE_TOPICS, active_publish_limit=ACTIVE_PUBLISH_LIMIT,
         qos=1, retain=True)
    workers = [threading.Thread(target=worker, args=(index, password, deadline, seed_barrier),
                                name=f"sc07-kali-{index:02d}", daemon=True)
               for index in range(CLIENT_LIMIT)]
    for thread in workers:
        thread.start()

    last_status = 0.0
    while not stop.is_set() and time.monotonic() < deadline:
        if time.monotonic() - last_status >= 1:
            emit("sc07_kali_load_status", max_clients=CLIENT_LIMIT,
                 max_duration_seconds=DURATION_SECONDS)
            last_status = time.monotonic()
        if not any(thread.is_alive() for thread in workers):
            break
        stop.wait(0.2)

    stop.set()
    for thread in workers:
        thread.join(timeout=3)
    emit("sc07_kali_load_finished", stopped_by_shuffle=unexpected_disconnect.is_set(),
         max_duration_seconds=DURATION_SECONDS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
