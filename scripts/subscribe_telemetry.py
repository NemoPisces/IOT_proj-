"""Observe all lab telemetry for a bounded interval without writing to MQTT."""
import argparse
import json
from pathlib import Path
import threading
import paho.mqtt.client as mqtt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--port", type=int, default=1884)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600:
        parser.error("seconds must be within 1..3600")
    credentials = json.loads((Path(__file__).resolve().parents[1] / "infrastructure/secrets/credentials.json").read_text())
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="collector", protocol=mqtt.MQTTv5)
    client.username_pw_set("collector", credentials["collector"])
    connected = threading.Event()

    def on_connect(c, u, flags, reason, props):
        if not reason.is_failure:
            c.subscribe("lab/devices/+/telemetry", qos=1)
            connected.set()

    def on_message(c, u, message):
        print(json.dumps({"topic": message.topic, "event": json.loads(message.payload)}, ensure_ascii=True), flush=True)

    client.on_connect = on_connect
    client.on_message = on_message
    try:
        client.connect("127.0.0.1", args.port)
        client.loop_start()
        if not connected.wait(5):
            raise SystemExit("Could not authenticate to the lab broker")
        threading.Event().wait(args.seconds)
    except KeyboardInterrupt:
        pass
    finally:
        client.disconnect()
        client.loop_stop()


if __name__ == "__main__":
    main()
