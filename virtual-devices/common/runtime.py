"""Bounded MQTT simulator with explicit synthetic data and safe commands."""
import argparse
from collections import OrderedDict
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import queue
import signal
import threading
import time
import uuid

import paho.mqtt.client as mqtt
from common.models import Model, MODES


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_config(path):
    cfg = json.loads(Path(path).read_text())
    for key, env in (("mode", "SIM_MODE"), ("interval_seconds", "TELEMETRY_INTERVAL"),
                     ("heartbeat_seconds", "HEARTBEAT_INTERVAL"), ("seed", "SIM_SEED")):
        if env in os.environ:
            cfg[key] = os.environ[env]
    if cfg["mode"] not in MODES[cfg["device_type"]]:
        raise ValueError("Unsupported simulation mode")
    for key in ("interval_seconds", "heartbeat_seconds"):
        cfg[key] = float(cfg[key])
        if not math.isfinite(cfg[key]) or not 1 <= cfg[key] <= 300:
            raise ValueError("Intervals must be within 1..300 seconds")
    cfg["seed"] = int(cfg["seed"])
    if cfg["device_id"] != cfg["username"] or cfg["client_id"] != cfg["username"]:
        raise ValueError("Identity must match the provisioned ACL namespace")
    return cfg


def validate_command(raw, retained, kind, now=None):
    if retained or len(raw) > 2048:
        raise ValueError("retained_or_oversized")
    try:
        command = json.loads(raw)
    except (ValueError, UnicodeError):
        raise ValueError("invalid_json") from None
    if not isinstance(command, dict):
        raise ValueError("invalid_object")
    cid = command.get("command_id")
    if not isinstance(cid, str) or not 1 <= len(cid) <= 80:
        raise ValueError("invalid_command_id")
    issued = command.get("issued_at")
    if not isinstance(issued, str):
        raise ValueError("missing_timestamp")
    try:
        timestamp = datetime.fromisoformat(issued.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError()
        age = (time.time() if now is None else now) - timestamp.timestamp()
    except (ValueError, OverflowError):
        raise ValueError("invalid_timestamp") from None
    ttl = command.get("ttl_seconds", 30)
    if type(ttl) not in (int, float) or not math.isfinite(ttl) or not 1 <= ttl <= 60:
        raise ValueError("invalid_ttl")
    # The isolated plug simulator is exercised from a VM and can see small
    # Docker-host clock skew. Keep the wider future allowance off other devices.
    future_skew = 15 if kind == "smart-plug" else 5
    if not -future_skew <= age <= ttl:
        raise ValueError("expired_or_future")
    action = command.get("action")
    if action == "set_mode" and command.get("mode") in MODES[kind]:
        return command
    if kind == "smart-plug" and action == "set_state" and type(command.get("on")) is bool:
        return command
    if kind == "smart-door" and action == "set_lock" and type(command.get("locked")) is bool:
        return command
    raise ValueError("unsupported_action_or_value")


class Simulator:
    def __init__(self, cfg):
        self.cfg = cfg
        self.mode = cfg["mode"]
        self.model = Model(cfg["device_type"], cfg["seed"])
        self.stop = threading.Event()
        self.connected = threading.Event()
        self.commands = queue.Queue(maxsize=32)
        self.seen = OrderedDict()
        self.sequence = 0
        self.prefix = f"lab/devices/{cfg['device_id']}"
        self.boot_id = uuid.uuid4().hex
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=cfg["client_id"],
                                  protocol=mqtt.MQTTv5)
        password = Path(os.environ.get("MQTT_PASSWORD_FILE", "/run/secrets/mqtt_password")).read_text().strip()
        self.client.username_pw_set(cfg["username"], password)
        self.client.reconnect_delay_set(1, 15)
        self.client.max_queued_messages_set(64)
        self.client.max_inflight_messages_set(10)
        will = self.envelope("availability", {"status": "OFFLINE", "reason": "connection_lost"})
        # A will is prepared at startup, so its delivery time is unknown.
        will["device_timestamp"] = None
        self.client.will_set(self.prefix + "/status", json.dumps(will), qos=1, retain=True)
        self.client.on_connect = self.on_connect
        self.client.on_disconnect = self.on_disconnect
        self.client.on_message = self.on_message
        self.client.on_connect_fail = lambda c, u: self.log("connection_retry", result="retry")

    def envelope(self, event_type, payload, correlation_id=None, result="success"):
        self.sequence += 1
        return {"schema_version": 1, "event_id": uuid.uuid4().hex, "boot_id": self.boot_id,
                "sequence": self.sequence, "device_timestamp": utc_now(),
                "device_id": self.cfg["device_id"], "source": "simulator", "simulated": True,
                "device_type": self.cfg["device_type"], "mode": self.mode,
                "event_type": event_type, "result": result,
                "correlation_id": correlation_id or uuid.uuid4().hex, "payload": payload}

    def log(self, event_type, **payload):
        print(json.dumps({"logged_at": utc_now(), "device_id": self.cfg["device_id"],
                          "simulated": True, "event_type": event_type, **payload}), flush=True)

    def publish(self, suffix, event_type, payload, retain=False, correlation_id=None, result="success"):
        if not self.connected.is_set():
            self.log("publish_skipped", reason="disconnected", topic_suffix=suffix)
            return None
        event = self.envelope(event_type, payload, correlation_id, result)
        info = self.client.publish(self.prefix + "/" + suffix, json.dumps(event), qos=1, retain=retain)
        self.log("published" if info.rc == mqtt.MQTT_ERR_SUCCESS else "publish_failed",
                 topic_suffix=suffix, event=event, mqtt_rc=int(info.rc))
        return info

    def on_connect(self, client, userdata, flags, reason, properties):
        if reason.is_failure:
            self.log("connection_rejected", reason_code=reason.value)
            return
        self.connected.set()
        client.subscribe(self.prefix + "/commands",
                         options=mqtt.SubscribeOptions(qos=1, retainAsPublished=True, retainHandling=2))
        self.publish("status", "availability", {"status": "ONLINE"}, retain=True)
        self.log("connected")

    def on_disconnect(self, client, userdata, flags, reason, properties):
        self.connected.clear()
        self.log("disconnected", reason_code=reason.value)

    def on_message(self, client, userdata, message):
        if message.topic != self.prefix + "/commands":
            return
        try:
            command = validate_command(message.payload, message.retain, self.cfg["device_type"])
            self.commands.put_nowait(command)
        except (ValueError, queue.Full) as exc:
            # Never echo untrusted command bodies into logs.
            self.publish("events", "command_rejected", {"reason": str(exc) or "queue_full"}, result="rejected")

    def handle_command(self, command):
        cid = command["command_id"]
        if cid in self.seen:
            self.publish("events", "command_duplicate", {}, correlation_id=cid, result="ignored")
            return
        # Revalidate TTL after waiting in the bounded queue.
        try:
            validate_command(json.dumps(command), False, self.cfg["device_type"])
        except ValueError as exc:
            self.publish("events", "command_rejected", {"reason": str(exc)}, correlation_id=cid, result="rejected")
            return
        self.seen[cid] = True
        if len(self.seen) > 256:
            self.seen.popitem(last=False)
        action = command["action"]
        if action == "set_mode":
            self.mode = command["mode"]
        elif action == "set_state":
            self.model.plug_on = command["on"]
        elif action == "set_lock":
            self.model.locked = command["locked"]
        info = self.publish("events", "command_executed", {"action": action}, correlation_id=cid)
        if info is not None:
            try:
                info.wait_for_publish(timeout=2)
            except RuntimeError:
                self.log("command_ack_delivery_failed", correlation_id=cid)

    def offline(self, reason):
        info = self.publish("status", "availability", {"status": "OFFLINE", "reason": reason}, retain=True)
        if info is not None:
            try:
                info.wait_for_publish(timeout=2)
            except RuntimeError:
                self.log("offline_notice_failed")
        self.client.disconnect()

    def run(self):
        self.client.connect_async(os.environ.get("MQTT_HOST", "mosquitto"),
                                  int(os.environ.get("MQTT_PORT", "1883")), keepalive=10)
        self.client.loop_start()
        next_sample = next_heartbeat = 0.0
        intentionally_offline = False
        try:
            while not self.stop.wait(0.1):
                if not intentionally_offline:
                    for _ in range(4):
                        try:
                            self.handle_command(self.commands.get_nowait())
                        except queue.Empty:
                            break
                if self.mode == "offline" and self.connected.is_set():
                    self.offline("simulated_offline")
                    intentionally_offline = True
                if intentionally_offline:
                    continue
                now = time.monotonic()
                if now >= next_sample:
                    # Fault frequency is bounded at one sample per second.
                    interval = 1 if self.mode in ("rapid_changes", "frequent") else self.cfg["interval_seconds"]
                    next_sample = now + interval
                    data, events = self.model.sample(self.mode)
                    cid = uuid.uuid4().hex
                    self.publish("telemetry", "telemetry", data, correlation_id=cid)
                    self.publish("state", "state", data, retain=True, correlation_id=cid)
                    for kind, result in events:
                        self.publish("events", kind, data, correlation_id=cid, result=result)
                if now >= next_heartbeat:
                    next_heartbeat = now + self.cfg["heartbeat_seconds"]
                    self.publish("status", "heartbeat", {"status": "ONLINE", "health": "OK"}, retain=True)
        finally:
            if self.connected.is_set():
                self.offline("graceful_shutdown")
            self.client.loop_stop()
            self.log("stopped")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    simulator = Simulator(load_config(args.config))
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda signum, frame: simulator.stop.set())
    simulator.run()


if __name__ == "__main__":
    main()
