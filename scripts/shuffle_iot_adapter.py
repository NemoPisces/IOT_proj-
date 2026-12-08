"""Small allowlisted HTTP adapter used by Shuffle for virtual and physical IoT.

The adapter deliberately exposes a narrow action API instead of shell execution.
Shuffle sends a structured action, the adapter performs the matching lab/device
action, and both the action and verification result are written to the SOAR audit log.
"""
from __future__ import annotations

from datetime import datetime, timezone
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import uuid

ROOT = Path(__file__).resolve().parents[1]
# The adapter is launched as ``scripts/shuffle_iot_adapter.py``.  Add the
# project root explicitly so the existing ``soar`` package is importable in
# every launch mode (Windows service, Shuffle worker, or manual test).
import sys
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from sc07.firewall import block_kali_source
CREDS = ROOT / "infrastructure" / "secrets" / "credentials.json"
AUDIT = ROOT / "evidence" / "local" / "soar" / "audit.ndjson"
BROKER = "hybrid-iot-security-mosquitto-1"
COLLECTOR = "hybrid-iot-security-collector-1"
MQTT_IMAGE = "eclipse-mosquitto:2.0.22"
PHYSICAL_DEVICE = "esp32-s3-01"
PHYSICAL_EVENTS = f"lab/devices/{PHYSICAL_DEVICE}/events"
PHYSICAL_STATE = f"lab/devices/{PHYSICAL_DEVICE}/state"
PHYSICAL_FORWARD = f"lab/physical01/{PHYSICAL_DEVICE}/forward"
PHYSICAL_RESTORE = f"lab/physical01/{PHYSICAL_DEVICE}/restore"
PHYSICAL_GATEWAY_USER = "physical01-gateway"
PHYSICAL_GATEWAY_PASSWORD_FILE = ROOT / "infrastructure" / "secrets" / "physical01" / "gateway.pw"
PHYSICAL_CREDENTIALS = ROOT / "infrastructure" / "secrets" / "physical01" / "credentials.json"
# Keep the door incident visible long enough for an operator to capture the
# detection evidence before the automatic response changes the device state.
# The value is intentionally configurable so a short window can be used for
# automated tests, while the demo default remains one minute.
DOOR_CAPTURE_WINDOW_SECONDS = max(
    0, int(os.environ.get("SHUFFLE_DOOR_CAPTURE_WINDOW_SECONDS", "60"))
)
ALLOWED_ACTIONS = {
    "door_lock",
    "sensor_quarantine",
    "mqtt_rate_limit",
    "physical_set_fan",
    "physical_set_light",
    "physical_set_light_mode",
    "physical_restore",
    "sc07_contain",
}
ALLOWED_TARGETS = {
    "mqtt-broker",
    "door-01",
    "temperature-01",
    "motion-01",
    "plug-01",
    "smoke-01",
    PHYSICAL_DEVICE,
    "sc07-broker",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_audit(event_type: str, correlation_id: str, payload: dict) -> None:
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    event = {
        "schema_version": 1,
        "source": "soar",
        "event_id": uuid.uuid4().hex,
        "collected_at": now_iso(),
        "event_type": event_type,
        "correlation_id": correlation_id,
        "payload": payload,
    }
    with AUDIT.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def docker(*args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False,
    )


def network_name() -> str:
    result = docker("inspect", BROKER, "--format", "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}")
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("broker_network_unavailable")
    return result.stdout.strip()


def publish_door_lock(locked: bool, correlation_id: str) -> dict:
    if locked and DOOR_CAPTURE_WINDOW_SECONDS:
        append_audit("shuffle_response_pending", correlation_id, {
            "adapter_action": "door_lock",
            "device_id": "door-01",
            "capture_window_seconds": DOOR_CAPTURE_WINDOW_SECONDS,
            "message": "Door response is intentionally delayed for evidence capture.",
        })
        time.sleep(DOOR_CAPTURE_WINDOW_SECONDS)
    credentials = json.loads(CREDS.read_text(encoding="utf-8"))
    user = "command-gateway"
    password = credentials[user]
    command_id = "shuffle-door-" + uuid.uuid4().hex
    message = json.dumps({
        "command_id": command_id,
        "issued_at": now_iso(),
        "ttl_seconds": 45,
        "action": "set_lock",
        "locked": locked,
    }, separators=(",", ":"))
    result = docker(
        "run", "--rm", "--network", network_name(), MQTT_IMAGE,
        "mosquitto_pub", "-h", "mosquitto", "-p", "1883",
        "-i", user, "-u", user, "-P", password,
        "-t", "lab/devices/door-01/commands", "-m", message, "-q", "1",
        timeout=45,
    )
    if result.returncode:
        raise RuntimeError("door_command_publish_failed")
    time.sleep(4)
    state = docker(
        "exec", COLLECTOR, "sh", "-c",
        "tail -n 160 /data/events.ndjson | grep -a '\"event_type\":\"state\"' "
        "| grep -a '\"device_id\":\"door-01\"' | tail -n 1",
    )
    locked_now = None
    try:
        locked_now = json.loads(state.stdout.strip()).get("payload", {}).get("locked")
    except (ValueError, AttributeError):
        pass
    verified = locked_now is locked
    append_audit("shuffle_response_executed", correlation_id, {
        "adapter_action": "door_lock",
        "device_id": "door-01",
        "command_id": command_id,
        "requested_locked": locked,
        "observed_locked": locked_now,
        "verified": verified,
    })
    return {"command_id": command_id, "observed_locked": locked_now, "verified": verified}


def quarantine_sensor(target: str, correlation_id: str) -> dict:
    from soar.broker_policy import DockerBroker, digest, restricted_acl

    broker = DockerBroker()
    container, current = broker.read()
    candidate = restricted_acl(current, target)
    broker.replace(container, digest(current), candidate)
    append_audit("shuffle_response_executed", correlation_id, {
        "adapter_action": "sensor_quarantine",
        "target": target,
        "verified": True,
        "response": "broker_identity_restricted",
    })
    return {"target": target, "response": "broker_identity_restricted", "verified": True}


def rate_limit(target: str, correlation_id: str) -> dict:
    # The lab broker has no native per-client rate limiter. Keep a transparent
    # response record so the Shuffle playbook can branch to a real limiter later.
    append_audit("shuffle_response_executed", correlation_id, {
        "adapter_action": "mqtt_rate_limit",
        "target": target,
        "response": "cooldown_recorded",
        "verified": True,
        "implementation": "lab_cooldown_marker",
    })
    return {"target": target, "response": "cooldown_recorded", "verified": True}


def physical_gateway_password() -> str:
    """Read the dedicated gateway credential without putting it in workflow data."""
    try:
        password = PHYSICAL_GATEWAY_PASSWORD_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        password = ""
    if not password:
        raise RuntimeError("physical_gateway_credential_unavailable")
    return password


def physical_responder_password() -> str:
    try:
        password = json.loads(PHYSICAL_CREDENTIALS.read_text(encoding="utf-8"))["physical01-responder"]
    except (OSError, ValueError, KeyError):
        password = ""
    if not password:
        raise RuntimeError("physical_responder_credential_unavailable")
    return password


def physical_mqtt(*args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    """Run an MQTT utility inside the broker network as physical01-gateway."""
    return docker(
        "run", "--rm", "--network", network_name(), MQTT_IMAGE,
        *args, timeout=timeout,
    )


def read_physical_state() -> dict:
    """Read the retained ESP32 state and obtain the currently armed lab session."""
    password = physical_gateway_password()
    result = physical_mqtt(
        "mosquitto_sub", "-h", "mosquitto", "-p", "1883",
        "-i", "shuffle-physical-state-" + uuid.uuid4().hex[:10],
        "-u", PHYSICAL_GATEWAY_USER, "-P", password,
        "-t", PHYSICAL_STATE, "-C", "1", "-W", "5", timeout=12,
    )
    if result.returncode:
        raise RuntimeError("physical_state_unavailable")
    for line in reversed(result.stdout.splitlines()):
        try:
            envelope = json.loads(line)
        except ValueError:
            continue
        payload = envelope.get("payload") or {}
        physical = payload.get("physical01") or {}
        session_id = physical.get("session_id")
        boot_id = envelope.get("boot_id")
        if physical.get("lab_armed") and isinstance(session_id, str) and session_id and boot_id:
            return {"session_id": session_id, "boot_id": boot_id, "state": payload,
                    "device_timestamp": envelope.get("device_timestamp")}
    raise RuntimeError("physical_session_not_armed")


def _physical_event_matches(lines: list[str], request_id: str, action: str, fields: dict) -> dict | None:
    expected_type = {
        "set_fan": {"fan_control", "fan_command_executed"},
        "set_light": {"light_control", "light_command_executed"},
        "set_light_mode": {"light_mode", "light_mode_changed"},
        "restore_baseline": {"gesture_mapping_restored"},
    }[action]
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("correlation_id") != request_id:
            continue
        if event.get("event_type") not in expected_type or event.get("result") != "success":
            continue
        payload = event.get("payload") or {}
        if action == "set_fan" and (payload.get("fan") != fields["fan"] or
                                     payload.get("on") != fields["on"] and event.get("event_type") == "fan_control"):
            continue
        if action == "set_light" and event.get("event_type") == "light_control" and payload.get("action") != ("ON" if fields["on"] else "OFF"):
            continue
        if action == "set_light_mode" and event.get("event_type") == "light_mode" and payload.get("mode") != fields["mode"]:
            continue
        return {"event_type": event.get("event_type"), "event_id": event.get("event_id"),
                "device_id": event.get("device_id"), "payload": payload}
    return None


def _read_correlated_physical_events(request_id: str) -> list[str]:
    """Read only this request's already-collected events from the local journal."""
    if not re.fullmatch(r"shuffle-physical01-[0-9a-f]{32}", request_id):
        raise ValueError("invalid_physical_request_id")
    result = docker(
        "exec", COLLECTOR, "sh", "-c",
        "tail -n 5000 /data/events.ndjson | grep -F -- " + request_id + " | tail -n 20",
        timeout=3,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError("physical_event_journal_unavailable")
    return result.stdout.splitlines()


def physical_request(action: str, target: str, correlation_id: str, fields: dict) -> dict:
    """Send one bounded physical01 request and verify the ESP32 event."""
    if target != PHYSICAL_DEVICE:
        raise ValueError("physical_action_target_mismatch")
    state = read_physical_state()
    password = physical_gateway_password()
    request_id = "shuffle-physical01-" + uuid.uuid4().hex
    device_action = {
        "physical_set_fan": "set_fan",
        "physical_set_light": "set_light",
        "physical_set_light_mode": "set_light_mode",
        "physical_restore": "restore_baseline",
    }[action]
    message = {
        "scenario_id": "SC-PHYSICAL-01",
        "session_id": state["session_id"],
        "boot_id": state["boot_id"],
        "request_id": request_id,
        "issued_at_epoch": int(time.time()),
        "ttl_seconds": 20,
        "action": device_action,
    }
    message.update(fields)
    publish_user = PHYSICAL_GATEWAY_USER
    publish_password = password
    publish_topic = PHYSICAL_FORWARD
    if device_action == "restore_baseline":
        # Restore is deliberately restricted to the responder identity and
        # its separate ACL topic; never publish a restore via the gateway role.
        publish_user = "physical01-responder"
        publish_password = physical_responder_password()
        publish_topic = PHYSICAL_RESTORE
    published = physical_mqtt(
        "mosquitto_pub", "-h", "mosquitto", "-p", "1883",
        "-i", "shuffle-physical-pub-" + uuid.uuid4().hex[:10],
        "-u", publish_user, "-P", publish_password,
        "-t", publish_topic, "-m", json.dumps(message, separators=(",", ":")), "-q", "1",
        timeout=15,
    )
    if published.returncode:
        raise RuntimeError("physical_command_publish_failed")
    # Correlate against the Collector journal instead of holding an MQTT
    # subscription open. ESP32 events arrive there within a fraction of a
    # second, and the journal avoids the race where Docker starts the
    # mosquitto_sub process after the non-retained acknowledgment was published.
    deadline = time.monotonic() + 5
    observed = None
    while time.monotonic() < deadline:
        observed = _physical_event_matches(
            _read_correlated_physical_events(request_id), request_id, device_action, fields
        )
        if observed is not None:
            break
        time.sleep(0.2)
    verified = observed is not None
    append_audit("shuffle_response_executed", correlation_id, {
        "adapter_action": action,
        "device_id": target,
        "request_id": request_id,
        "requested": fields,
        "observed_event": observed,
        "verified": verified,
        "verification_basis": "esp32_iot_event",
    })
    if not verified:
        raise RuntimeError("physical_device_event_not_verified")
    return {"device_id": target, "request_id": request_id, "observed_event": observed,
            "verified": True, "verification_basis": "esp32_iot_event"}


def contain_sc07(correlation_id: str) -> dict:
    """Contain the bounded SC07 source and verify only the isolated lab recovers."""
    def plug_reconnected(log_text: str) -> bool:
        for line in log_text.splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if entry.get("event_type") == "connected" and entry.get("device_id") == "plug-01":
                return True
        return False

    expected = {
        "sc07-broker": "sc07-broker",
        "sc07-plug": "sc07-plug",
    }
    for name, expected_service in expected.items():
        result = docker("inspect", name, "--format",
                        '{{index .Config.Labels "com.docker.compose.project"}}|'
                        '{{index .Config.Labels "com.docker.compose.service"}}')
        if result.returncode or result.stdout.strip() != f"hybrid-iot-sc07|{expected_service}":
            raise RuntimeError("sc07_container_identity_check_failed")

    load_state = docker("inspect", "sc07-load", "--format", "{{.State.Running}}")
    load_stopped = False
    source_block: dict[str, str] = {}
    if load_state.returncode == 0 and load_state.stdout.strip().lower() == "true":
        load_identity = docker(
            "inspect", "sc07-load", "--format",
            '{{index .Config.Labels "com.docker.compose.project"}}|'
            '{{index .Config.Labels "com.docker.compose.service"}}',
        )
        if load_identity.returncode or load_identity.stdout.strip() != "hybrid-iot-sc07|sc07-load":
            raise RuntimeError("sc07_load_container_identity_check_failed")
        stopped = docker("stop", "--time", "2", "sc07-load", timeout=10)
        if stopped.returncode:
            raise RuntimeError("sc07_load_container_stop_failed")
        load_stopped = True
    else:
        # In the Kali-originating version, deny just that VM's connection to
        # the dedicated test port before restarting the test broker.
        source_block = block_kali_source()
    restarted = docker("restart", "--time", "3", "sc07-broker", timeout=15)
    if restarted.returncode:
        raise RuntimeError("sc07_test_broker_restart_failed")

    deadline = time.monotonic() + 25
    broker_healthy = False
    while time.monotonic() < deadline:
        health = docker("inspect", "sc07-broker", "--format", "{{.State.Health.Status}}")
        plug = docker("logs", "--since", "25s", "sc07-plug")
        if health.returncode == 0 and health.stdout.strip() == "healthy" and \
                plug.returncode == 0 and plug_reconnected(plug.stdout):
            broker_healthy = True
            break
        time.sleep(1)
    if not broker_healthy:
        append_audit("sc07_recovery_failed", correlation_id, {
            "adapter_action": "sc07_contain", "target": "sc07-broker",
            "load_stopped": load_stopped,
            "source_blocked": bool(source_block),
            "source_stopped": load_stopped or bool(source_block),
            "source_ip": source_block.get("source_ip"),
            "broker_healthy": False,
            "plug_reconnected": False,
        })
        raise RuntimeError("sc07_recovery_verification_failed")

    append_audit("sc07_containment_verified", correlation_id, {
        "adapter_action": "sc07_contain", "target": "sc07-broker",
        "load_stopped": load_stopped,
        "source_blocked": bool(source_block),
        "source_stopped": load_stopped or bool(source_block),
        "source_ip": source_block.get("source_ip"),
        "broker_healthy": True,
        "plug_reconnected": True,
        "verification_basis": "compose_identity_health_and_simulator_log",
    })
    return {"target": "sc07-broker", "load_stopped": load_stopped,
            "source_blocked": bool(source_block),
            "source_stopped": load_stopped or bool(source_block),
            "source_ip": source_block.get("source_ip"),
            "broker_healthy": True, "plug_reconnected": True, "verified": True}


class Handler(BaseHTTPRequestHandler):
    server_version = "HybridIoTShuffleAdapter/1.0"

    def _send(self, status: int, body: dict) -> None:
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, {
                "ok": True,
                "service": "shuffle-iot-adapter",
                "door_capture_window_seconds": DOOR_CAPTURE_WINDOW_SECONDS,
            })
            return
        self._send(404, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/v1/execute":
            self._send(404, {"ok": False, "error": "not_found"})
            return
        expected = os.environ.get("SHUFFLE_ADAPTER_TOKEN", "")
        supplied = self.headers.get("X-Adapter-Token", "")
        if not expected or not secrets.compare_digest(expected, supplied):
            self._send(401, {"ok": False, "error": "invalid_adapter_token"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 2 or length > 65536:
                raise ValueError("invalid_body_size")
            body = json.loads(self.rfile.read(length))
            action = body.get("action")
            target = body.get("target")
            correlation_id = body.get("correlation_id") or uuid.uuid4().hex
            if action not in ALLOWED_ACTIONS:
                raise ValueError("action_not_allowlisted")
            if target not in ALLOWED_TARGETS:
                raise ValueError("target_not_allowlisted")
            if action == "door_lock":
                if target != "door-01":
                    raise ValueError("door_action_target_mismatch")
                result = publish_door_lock(True, correlation_id)
            elif action == "sensor_quarantine":
                result = quarantine_sensor(target, correlation_id)
            elif action == "physical_set_fan":
                fan = body.get("fan")
                on = body.get("on")
                if fan not in (1, 2) or type(on) is not bool:
                    raise ValueError("invalid_physical_fan_request")
                result = physical_request(action, target, correlation_id, {"fan": fan, "on": on})
            elif action == "physical_set_light":
                on = body.get("on")
                if type(on) is not bool:
                    raise ValueError("invalid_physical_light_request")
                result = physical_request(action, target, correlation_id, {"on": on})
            elif action == "physical_set_light_mode":
                mode = body.get("mode")
                if mode not in ("auto", "manual"):
                    raise ValueError("invalid_physical_light_mode")
                result = physical_request(action, target, correlation_id, {"mode": mode})
            elif action == "physical_restore":
                result = physical_request(action, target, correlation_id, {})
            elif action == "sc07_contain":
                if target != "sc07-broker":
                    raise ValueError("sc07_action_target_mismatch")
                result = contain_sc07(correlation_id)
            else:
                result = rate_limit(target, correlation_id)
            self._send(200, {"ok": True, "action": action, "correlation_id": correlation_id, **result})
        except (ValueError, KeyError, RuntimeError, OSError, subprocess.TimeoutExpired,
                json.JSONDecodeError) as exc:
            self._send(400, {"ok": False, "error": str(exc)[:80]})

    def log_message(self, *_args) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    if not os.environ.get("SHUFFLE_ADAPTER_TOKEN"):
        raise SystemExit("SHUFFLE_ADAPTER_TOKEN is required")
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(json.dumps({"service": "shuffle-iot-adapter", "listen": f"{args.host}:{args.port}"}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
