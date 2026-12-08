"""Send bounded lab-only commands through the provisioned gateway identity."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import uuid
import paho.mqtt.client as mqtt

DEVICES = ("temperature-01", "door-01", "motion-01", "plug-01", "smoke-01")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("device", choices=DEVICES)
    parser.add_argument("action", choices=("set_mode", "set_state", "set_lock"))
    parser.add_argument("value")
    parser.add_argument("--port", type=int, default=1884)
    args = parser.parse_args()
    if args.action != "set_mode" and args.value not in ("true", "false"):
        parser.error("boolean actions require true or false")
    command = {"command_id": uuid.uuid4().hex, "issued_at": datetime.now(timezone.utc).isoformat(),
               "ttl_seconds": 30, "action": args.action}
    key = {"set_mode": "mode", "set_state": "on", "set_lock": "locked"}[args.action]
    command[key] = args.value if args.action == "set_mode" else args.value == "true"
    credentials = json.loads((Path(__file__).resolve().parents[1] / "infrastructure/secrets/credentials.json").read_text())
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="command-gateway", protocol=mqtt.MQTTv5)
    client.username_pw_set("command-gateway", credentials["command-gateway"])
    ack = queue.Queue()
    client.on_connect = lambda c, u, f, reason, p: ack.put(reason.value)
    client.on_publish = lambda c, u, mid, reason, p: ack.put(reason.value)
    try:
        client.connect("127.0.0.1", args.port)
        client.loop_start()
        if ack.get(timeout=5) >= 128:
            raise SystemExit("Connection rejected")
        client.publish(f"lab/devices/{args.device}/commands", json.dumps(command), qos=1)
        reason = ack.get(timeout=5)
        print(json.dumps({"command_id": command["command_id"], "puback": reason,
                          "note": "Broker acknowledgement; check device events for execution result"}))
        if reason >= 128:
            raise SystemExit(1)
    finally:
        client.disconnect()
        client.loop_stop()


if __name__ == "__main__":
    main()
