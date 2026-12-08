"""Prepare or publish a lab request; never authenticate as the physical device."""
import argparse
import json
from pathlib import Path
import queue
import time
import uuid
import paho.mqtt.client as mqtt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("set_fan", "set_all", "set_light", "set_light_mode"))
    parser.add_argument("value", choices=("on", "off", "auto", "manual"))
    parser.add_argument("--fan", type=int, choices=(1, 2))
    parser.add_argument("--execute", action="store_true", help="Actually send the request; default is dry-run")
    args = parser.parse_args()
    request = {"command_id": uuid.uuid4().hex, "issued_at_epoch": int(time.time()), "action": args.action}
    if args.action == "set_light_mode":
        if args.value not in ("auto", "manual"):
            parser.error("mode requires auto or manual")
        request["mode"] = args.value
    else:
        if args.value not in ("on", "off"):
            parser.error("state requires on or off")
        request["on"] = args.value == "on"
        if args.action == "set_fan":
            if args.fan is None:
                parser.error("set_fan requires --fan")
            request["fan"] = args.fan
    if not args.execute:
        print(json.dumps({"dry_run": True, "request": request}))
        return
    root = Path(__file__).resolve().parents[1]
    credentials = json.loads((root / "infrastructure/secrets/credentials.json").read_text())
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="node-red", protocol=mqtt.MQTTv5)
    client.username_pw_set("node-red", credentials["node-red"])
    ack = queue.Queue()
    client.on_connect = lambda c, u, f, reason, p: ack.put(reason.value)
    client.on_publish = lambda c, u, mid, reason, p: ack.put(reason.value)
    try:
        client.connect("127.0.0.1", 1884)
        client.loop_start()
        if ack.get(timeout=5) >= 128:
            raise SystemExit("Authentication rejected")
        client.publish("lab/requests/node-red/esp32-s3-01", json.dumps(request), qos=1)
        code = ack.get(timeout=5)
        print(json.dumps({"command_id": request["command_id"], "puback": code,
                          "note": "Check device command_executed; broker ACK alone is not execution proof"}))
        if code >= 128:
            raise SystemExit(1)
    finally:
        client.disconnect()
        client.loop_stop()


if __name__ == "__main__":
    main()
