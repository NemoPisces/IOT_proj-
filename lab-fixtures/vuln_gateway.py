"""Lab confused-deputy gateway RUNNER (isolated fixture). Thin MQTT wiring around
gateway_policy; all authorization logic lives in the pure module for offline testing.

NOT started automatically and NOT exercised by the offline test suite. Running it against the
real broker/ESP32 requires the separately-approved ACL diff, a locally-ARMed board, operator
presence with high-power loads disconnected, and GATEWAY_MODE set explicitly.

  GATEWAY_MODE=safe     enforce per-caller allowlist (set_light denied)   [default]
  GATEWAY_MODE=fixture  deliberately skip the per-caller check (escalation demo)

  GATEWAY_REPLAY_GUARD=on   preserve the caller nonce so the device dedups a replay  [default]
  GATEWAY_REPLAY_GUARD=off  re-mint a fresh nonce per forward (SC-REPLAY-01 vulnerable demo)
"""
import json
import http.server
import os
from pathlib import Path
import threading
import time
import paho.mqtt.client as mqtt

import gateway_policy as gp

REQUEST_TOPIC = 'lab/requests/physical01-tester/' + gp.DEVICE
STATE_TOPIC = 'lab/devices/' + gp.DEVICE + '/state'
STATUS_TOPIC = 'lab/devices/' + gp.DEVICE + '/status'
EVENTS_TOPIC = gp.EVIDENCE_TOPIC


class Gateway:
    def __init__(self, mode, password_file='/run/secrets/mqtt_password', replay_guard='on'):
        if mode not in ('safe', 'fixture'):
            raise ValueError('invalid_mode')
        if replay_guard not in gp.REPLAY_GUARD_MODES:
            raise ValueError('invalid_replay_guard')
        self.mode = mode
        self.replay_guard = replay_guard
        self.seen_caller_ids = []
        self.mint_seq = 0
        self.seq = 0
        self.session_id = None
        self.boot_id = None
        self.selected_fan = 1
        self.capture_path = os.environ.get('REPLAY_CAPTURE_FILE', '')
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=gp.SERVICE_IDENTITY,
                                  protocol=mqtt.MQTTv5)
        self.client.username_pw_set(gp.SERVICE_IDENTITY, Path(password_file).read_text().strip())
        self.client.on_connect = self.on_connect
        self.client.on_message = self.on_message

    def on_connect(self, client, userdata, flags, reason, properties):
        if not reason.is_failure:
            client.subscribe([(REQUEST_TOPIC, 1), (STATE_TOPIC, 1), (STATUS_TOPIC, 1),
                              (EVENTS_TOPIC, 1)])

    def _learn(self, topic, payload):
        # Track the device's own session_id/boot_id for a valid forward; never from the caller.
        try:
            obj = json.loads(payload)
        except (ValueError, UnicodeError):
            return
        body = obj.get('payload', {}) if isinstance(obj, dict) else {}
        if topic == STATUS_TOPIC and isinstance(obj.get('boot_id'), str):
            self.boot_id = obj['boot_id']
        phys = body.get('physical01') if isinstance(body, dict) else None
        if isinstance(phys, dict) and isinstance(phys.get('session_id'), str):
            self.session_id = phys['session_id']
        if isinstance(body, dict) and isinstance(body.get('selected'), int) and body['selected'] in (1, 2):
            self.selected_fan = body['selected']

    def _capture(self, request, origin_event=None):
        """Store the exact pre-TLS lab request for the operator's replay handoff."""
        if not self.capture_path:
            return
        path = Path(self.capture_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # The file contains the exact caller payload so the operator can copy it to
        # Kali as the replay artifact. Metadata stays in the gateway evidence event.
        path.write_text(json.dumps(request, indent=2), encoding='utf-8')

    def _process_request(self, client, req, origin_event=None):
        self.seq += 1
        now = int(time.time())
        try:
            action = req.get('action')
            on = req.get('on') if 'on' in req else None
            mode = req.get('mode') if 'mode' in req else None
            correlation_id = req.get('request_id')
        except AttributeError:
            return
        allowed, reason = gp.decide('physical01-tester', action, self.mode)
        if action == 'set_fan' and on is True and req.get('fan') != 1:
            allowed, reason = False, 'lab_fan_on_restricted_to_fan_1'
        evidence = gp.build_evidence_event(self.seq, 'physical01-tester', action, self.mode,
                                           allowed, reason, correlation_id,
                                           device_timestamp=_utc(), requested_on=on,
                                           requested_mode=mode)
        client.publish(gp.EVIDENCE_TOPIC, json.dumps(evidence), qos=1, retain=False)
        if reason == 'lab_fan_on_restricted_to_fan_1':
            return
        if origin_event is not None and not isinstance(correlation_id, str):
            return
        is_replay = isinstance(correlation_id, str) and correlation_id in self.seen_caller_ids
        if isinstance(correlation_id, str) and correlation_id not in self.seen_caller_ids:
            self.seen_caller_ids.append(correlation_id)
            self.seen_caller_ids = self.seen_caller_ids[-64:]
        if is_replay:
            replay_ev = gp.build_replay_event(self.seq, 'physical01-tester', correlation_id,
                                              self.replay_guard, self.replay_guard == 'off',
                                              device_timestamp=_utc())
            client.publish(gp.EVIDENCE_TOPIC, json.dumps(replay_ev), qos=1, retain=False)
        if is_replay and self.replay_guard == 'off':
            self.mint_seq += 1
            fwd_rid = gp.forward_request_id(correlation_id, 'off', self.mint_seq)
        else:
            fwd_rid = correlation_id
        if allowed and action in gp.LAB_PATH_ACTIONS and self.session_id and self.boot_id:
            try:
                if action == 'set_light_mode':
                    forward = gp.build_forward_request(fwd_rid, self.session_id, self.boot_id,
                                                       None, now, action='set_light_mode', mode=mode)
                elif action == 'set_fan':
                    if type(on) is not bool:
                        return
                    forward = gp.build_forward_request(fwd_rid, self.session_id, self.boot_id,
                                                       on, now, action='set_fan', fan=req.get('fan'))
                else:
                    if type(on) is not bool:
                        return
                    forward = gp.build_forward_request(fwd_rid, self.session_id, self.boot_id,
                                                       on, now, action='set_light')
            except ValueError:
                return
            # Keep the ON artifact so the operator can turn the fan OFF physically
            # and replay the original ON request afterward.
            if action == 'set_fan' and on is True:
                self._capture(req, origin_event)
            client.publish(gp.FORWARD_TOPIC, json.dumps(forward), qos=1, retain=False)

    def on_message(self, client, userdata, message):
        topic = message.topic
        if topic in (STATE_TOPIC, STATUS_TOPIC):
            self._learn(topic, message.payload)
            return
        if topic == EVENTS_TOPIC and not message.retain:
            try:
                event = json.loads(message.payload)
                payload = event.get('payload', {})
                gesture = payload.get('gesture')
                if event.get('event_type') == 'gesture' and gesture in ('NEAR', 'FAR'):
                    req = {'action': 'set_fan', 'fan': payload.get('fan', self.selected_fan),
                           'on': gesture == 'NEAR', 'request_id': event.get('event_id')}
                    self._process_request(client, req, origin_event=event.get('event_id'))
            except (ValueError, UnicodeError, AttributeError, TypeError):
                pass
            return
        if topic != REQUEST_TOPIC or message.retain:
            return
        try:
            req = json.loads(message.payload)
        except (ValueError, UnicodeError, AttributeError):
            return
        self._process_request(client, req)


class _ReplayExfilHandler(http.server.BaseHTTPRequestHandler):
    """Intentional lab-only disclosure: expose only the current replay artifact."""
    def do_GET(self):  # noqa: N802
        gateway = self.server.gateway
        if self.path != '/diag/replay-capture':
            self.send_error(404)
            return
        path = Path(gateway.capture_path) if gateway.capture_path else None
        if path is None or not path.is_file():
            self.send_error(404, 'capture_not_ready')
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print('REPLAY_EXFIL ' + (fmt % args), flush=True)


def start_replay_exfil(gateway):
    """Start the deliberate unauthenticated capture disclosure only when opted in."""
    if os.environ.get('REPLAY_EXFIL_HTTP') != '1':
        return None
    host = os.environ.get('REPLAY_EXFIL_HOST', '127.0.0.1')
    # 8787 is reserved for the Shuffle IoT adapter.  Keep the deliberately
    # exposed replay-capture endpoint on its own port so starting the gateway
    # cannot replace the adapter and make Shuffle receive HTTP 501 responses.
    port = int(os.environ.get('REPLAY_EXFIL_PORT', '8788'))
    if port == 8787:
        raise SystemExit(
            'REPLAY_EXFIL_PORT=8787 is reserved for the Shuffle adapter; '
            'use 8788 for /diag/replay-capture.'
        )
    server = http.server.ThreadingHTTPServer((host, port), _ReplayExfilHandler)
    server.gateway = gateway
    threading.Thread(target=server.serve_forever, name='replay-exfil', daemon=True).start()
    print('REPLAY_EXFIL_HTTP READY http://{}:{}/diag/replay-capture'.format(host, port), flush=True)
    return server


def _utc():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


def main():
    gateway = Gateway(os.environ.get('GATEWAY_MODE', 'safe'),
                      os.environ.get('GATEWAY_PASSWORD_FILE', '/run/secrets/mqtt_password'),
                      os.environ.get('GATEWAY_REPLAY_GUARD', 'on'))
    exfil_server = start_replay_exfil(gateway)
    host = os.environ.get('MQTT_HOST', 'mosquitto')
    port = int(os.environ.get('MQTT_PORT', '1883'))
    gateway.client.connect_async(host, port, 20)
    gateway.client.loop_forever()


if __name__ == '__main__':
    main()
