"""Bounded localhost CLI for MQTT lab verification; secrets never enter argv."""
import argparse
import json
from pathlib import Path
import queue
import threading
import uuid

import paho.mqtt.client as mqtt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["pub", "sub"])
    parser.add_argument("--user", required=True)
    parser.add_argument("--topic", required=True)
    parser.add_argument("--message", default="phase1-smoke-test")
    parser.add_argument("--port", type=int, default=1884)
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 120:
        parser.error("timeout must be between 1 and 120 seconds")
    path = Path(__file__).resolve().parents[1] / "infrastructure/secrets/credentials.json"
    credentials = json.loads(path.read_text())
    if args.user not in credentials:
        parser.error("unknown local identity")
    ready = threading.Event()
    codes = queue.Queue()
    messages = queue.Queue()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="cli-" + uuid.uuid4().hex,
                         protocol=mqtt.MQTTv5)
    client.username_pw_set(args.user, credentials[args.user])

    def on_connect(client, userdata, flags, reason, props):
        codes.put(reason.value)
        ready.set()

    client.on_connect = on_connect
    client.on_publish = lambda c, u, mid, reason, props: codes.put(reason.value)
    client.on_message = lambda c, u, msg: messages.put((msg.topic, msg.payload.decode("utf-8", "replace")))
    try:
        client.connect("127.0.0.1", args.port)
        client.loop_start()
        if not ready.wait(5) or codes.get(timeout=1) >= 128:
            raise SystemExit("Connection rejected or timed out")
        if args.action == "pub":
            client.publish(args.topic, args.message, qos=1)
            code = codes.get(timeout=5)
            print(f"PUBACK reason_code={code}")
            if code >= 128:
                raise SystemExit(1)
        else:
            client.subscribe(args.topic, qos=1)
            print("Waiting for one message...", flush=True)
            topic, payload = messages.get(timeout=args.timeout)
            print(json.dumps({"topic": topic, "payload": payload}, ensure_ascii=True))
    except queue.Empty:
        raise SystemExit("No message or acknowledgement before timeout")
    finally:
        client.disconnect()
        client.loop_stop()


if __name__ == "__main__":
    main()
