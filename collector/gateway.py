"""Allowlisted ESP32 command gateway; actor identity comes from the ACL topic."""
from collections import deque
from datetime import datetime
import json
import hashlib
import os
import re
from pathlib import Path
import threading
import time
import paho.mqtt.client as mqtt
from collector.schema import base_event
from collector.storage import JsonlWriter

TARGET = "esp32-s3-01"
REQUEST = "lab/requests/node-red/" + TARGET
RATE_TARGET = "plug-01"
RATE_REQUEST = "lab/requests/lab-rate-test/" + RATE_TARGET
# VM and Docker host clocks can differ slightly. This wider allowance is only
# for the isolated virtual rate-test route; physical control remains at 5 s.
RATE_TEST_FUTURE_SKEW_SECONDS = 15


def light_hold_active(path, now):
    if not path.exists():return False
    try:
        data=json.loads(path.read_text())
        return data.get('active') is True and float(data['expires'])>now
    except (OSError,ValueError,KeyError,TypeError):
        return True


def validate_request(raw, retained, now):
    if retained or len(raw) > 2048:
        raise ValueError("retained_or_oversized")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("object_required")
    cid = obj.get("command_id")
    if not isinstance(cid, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',cid):
        raise ValueError("invalid_id")
    issued = obj.get("issued_at_epoch")
    if type(issued) is not int or not -5 <= now - issued <= 15:
        raise ValueError("expired_request")
    action = obj.get("action")
    clean = {"command_id": cid, "action": action}
    if action == "set_fan" and type(obj.get("fan")) is int and obj["fan"] in (1, 2) and type(obj.get("on")) is bool:
        clean.update(fan=obj["fan"], on=obj["on"])
    elif action in ("set_all", "set_light") and type(obj.get("on")) is bool:
        clean["on"] = obj["on"]
    elif action == "set_light_mode" and obj.get("mode") in ("auto", "manual"):
        clean["mode"] = obj["mode"]
    else:
        raise ValueError("unsupported_action")
    return clean


def validate_rate_request(raw, retained, now):
    """Validate the bounded command-flood test for the virtual smart plug."""
    if retained or len(raw) > 2048:
        raise ValueError("retained_or_oversized")
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeError):
        raise ValueError("invalid_json") from None
    if not isinstance(obj, dict):
        raise ValueError("object_required")
    cid = obj.get("command_id")
    if not isinstance(cid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", cid):
        raise ValueError("invalid_id")
    issued = obj.get("issued_at")
    if not isinstance(issued, str):
        raise ValueError("invalid_timestamp")
    try:
        parsed = datetime.fromisoformat(issued.replace("Z", "+00:00"))
        if parsed.tzinfo is None or not -RATE_TEST_FUTURE_SKEW_SECONDS <= now - parsed.timestamp() <= float(obj.get("ttl_seconds", 30)):
            raise ValueError("expired_request")
    except (ValueError, OverflowError, TypeError):
        raise ValueError("expired_request") from None
    ttl = obj.get("ttl_seconds", 30)
    if type(ttl) not in (int, float) or not 1 <= ttl <= 60:
        raise ValueError("invalid_ttl")
    if obj.get("action") != "set_state" or type(obj.get("on")) is not bool:
        raise ValueError("unsupported_action")
    return {"command_id": cid, "issued_at": issued, "ttl_seconds": ttl,
            "action": "set_state", "on": obj["on"]}


class Gateway:
    def __init__(self):
        self.audit_writer = JsonlWriter(os.environ.get('GATEWAY_AUDIT_FILE', '/audit/events.ndjson'))
        self.boot = None
        self.seen = deque(maxlen=128)
        self.rate = deque()
        self.rates = {TARGET: self.rate, RATE_TARGET: deque()}
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="command-gateway", protocol=mqtt.MQTTv5)
        self.client.username_pw_set("command-gateway", Path("/run/secrets/mqtt_password").read_text().strip())
        self.client.max_queued_messages_set(8)
        self.client.reconnect_delay_set(1, 15)
        self.client.on_connect = self.connect
        self.client.on_message = self.message

    def audit(self, kind, message, cid=None, reason=None, action=None, rc=None,
              actor_id='node-red', device_id=TARGET):
        payload = {'actor_id':actor_id, 'identity_basis':'mqtt_acl_request_topic',
            'request_sha256':hashlib.sha256(message.payload.encode() if isinstance(message.payload,str) else message.payload).hexdigest(),
            'mqtt_dup':bool(getattr(message,'dup',False))}
        if reason: payload['reason'] = reason
        if action: payload['action'] = action
        if rc is not None: payload['mqtt_rc'] = int(rc)
        event = base_event('command_gateway', kind, payload, device_id=device_id,
            result='denied' if kind.endswith('rejected') else 'failed' if kind.endswith('failed') else 'enqueued', correlation_id=cid)
        event['identity_basis'] = 'mqtt_acl_request_topic'
        writer = getattr(self, 'audit_writer', None)
        if writer is not None: writer.write(event)
        print(json.dumps(event), flush=True)

    def connect(self, client, userdata, flags, reason, properties):
        self.boot = None
        if not reason.is_failure:
            client.subscribe([(REQUEST, 1), (RATE_REQUEST, 1), ("lab/devices/" + TARGET + "/status", 1)])
            event=base_event('command_gateway','gateway_connected',{
                'replay_guard':'enabled','replay_cache_size':128,'replay_cache_scope':'process_lifetime',
                'request_max_age_seconds':15,'request_rate_limit':'20 per 10 seconds',
                'note':'Operational service connection, not an attack or device execution.'},device_id=TARGET)
            writer=getattr(self,'audit_writer',None)
            if writer is not None:writer.write(event)
            print(json.dumps(event),flush=True)

    def message(self, client, userdata, message):
        cid = None
        try:
            if message.topic.endswith("/status"):
                self.boot = None
                obj = json.loads(message.payload)
                if not isinstance(obj, dict) or not isinstance(obj.get("payload"), dict):
                    raise ValueError("invalid_status")
                if obj["payload"].get("status") != "ONLINE":
                    return
                stamp = obj.get("device_timestamp")
                if not isinstance(stamp, str):
                    raise ValueError("invalid_status_timestamp")
                parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError("timezone_required")
                ts = parsed.timestamp()
                boot = obj.get("boot_id")
                if obj.get("device_id") == TARGET and obj.get("simulated") is False and obj["payload"].get("status") == "ONLINE" and isinstance(boot, str) and len(boot) <= 80 and -5 <= time.time()-ts <= 30:
                    self.boot = (boot, ts)
                else:
                    self.boot = None
                return
            if message.topic not in (REQUEST, RATE_REQUEST):
                return
            now = time.time()
            virtual = message.topic == RATE_REQUEST
            command = validate_rate_request(message.payload, message.retain, now) if virtual else validate_request(message.payload, message.retain, now)
            cid = command["command_id"]
            if cid in self.seen:
                raise ValueError("duplicate")
            if not virtual:
                hold=Path(os.environ.get('LIGHT_HOLD_FILE','/audit/light-hold.json'))
                if (command['action'] in ('set_light','set_light_mode') and light_hold_active(hold,now)
                    and not (command['action']=='set_light_mode' and command.get('mode')=='auto')):
                    raise ValueError('light_protection_hold')
                if not self.boot or not -5 <= now - self.boot[1] <= 30:
                    raise ValueError("no_fresh_board_heartbeat")
            rates = getattr(self, 'rates', {TARGET: self.rate, RATE_TARGET: deque()})
            rate = rates.get(RATE_TARGET if virtual else TARGET, self.rate)
            while rate and now-rate[0] > 10:
                rate.popleft()
            if len(rate) >= 20:
                raise ValueError("rate_limited")
            rate.append(now)
            self.seen.append(cid)
            if virtual:
                command.update(actor_id="lab-rate-test")
                destination = "lab/devices/" + RATE_TARGET + "/commands"
                actor_id, device_id = "lab-rate-test", RATE_TARGET
            else:
                command.update(actor_id="node-red", boot_id=self.boot[0], issued_at_epoch=int(now), ttl_seconds=15)
                destination = "lab/devices/" + TARGET + "/commands"
                actor_id, device_id = "node-red", TARGET
            info = client.publish(destination, json.dumps(command), qos=1, retain=False)
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                self.audit('gateway_forward_failed',message,cid,reason='mqtt_enqueue_failed',rc=info.rc,
                           actor_id=actor_id, device_id=device_id)
                return
            self.audit('command_forward_enqueued', message, cid, action=command['action'], rc=info.rc,
                       actor_id=actor_id, device_id=device_id)
        except (ValueError, TypeError, KeyError, UnicodeError) as exc:
            if message.topic not in (REQUEST, RATE_REQUEST): return
            reason = str(exc)
            allowed = {'duplicate','retained_or_oversized','object_required','invalid_id',
                'expired_request','unsupported_action','no_fresh_board_heartbeat','rate_limited','light_protection_hold'}
            if reason not in allowed: reason = 'malformed_request'
            virtual = message.topic == RATE_REQUEST
            self.audit('gateway_replay_rejected' if reason == 'duplicate' else 'gateway_request_rejected',
                message, cid, reason=reason,
                actor_id='lab-rate-test' if virtual else 'node-red',
                device_id=RATE_TARGET if virtual else TARGET)


def main():
    gateway = Gateway()
    gateway.client.connect_async("mosquitto", 1883, 20)
    gateway.client.loop_forever()


if __name__ == "__main__":
    main()
