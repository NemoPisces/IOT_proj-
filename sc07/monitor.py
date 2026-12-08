"""Host-side SC07 evidence collector. It only reads the fixed SC07 containers."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from sc07.firewall import block_kali_source, network_config
EVENTS = ROOT / "evidence" / "local" / "sc07" / "events.ndjson"
SOAR_AUDIT = ROOT / "evidence" / "local" / "soar" / "audit.ndjson"
RUN_ID = uuid.uuid4().hex


def docker(*args: str, timeout: int = 5) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          timeout=timeout, check=False,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def emit(event_type: str, **fields: object) -> None:
    EVENTS.parent.mkdir(parents=True, exist_ok=True)
    event = {"schema_version": 1, "source": "sc07_monitor", "event_id": uuid.uuid4().hex,
             "run_id": RUN_ID, "event_type": event_type,
             "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **fields}
    line = json.dumps(event, separators=(",", ":")) + "\n"
    # Keep detection events in the dedicated SC07 stream only. The Wazuh
    # manager also tails the shared SOAR audit file; duplicating every event
    # there produced two alerts and two workflow executions per pressure event.
    EVENTS.parent.mkdir(parents=True, exist_ok=True)
    with EVENTS.open("a", encoding="utf-8") as stream:
        stream.write(line)


def stats() -> dict | None:
    result = docker("stats", "sc07-broker", "--no-stream", "--format", "{{json .}}")
    if result.returncode:
        return None
    try:
        row = json.loads(result.stdout.strip())
        cpu_host = float(row["CPUPerc"].rstrip("%"))
        memory = float(row["MemPerc"].rstrip("%"))
        return {"cpu_percent": round(cpu_host, 2),
                "memory_percent": round(memory, 2),
                "memory_usage": row["MemUsage"]}
    except (ValueError, KeyError, json.JSONDecodeError):
        return None


def latest_load_status() -> dict | None:
    result = docker("logs", "--tail", "200", "sc07-load")
    if result.returncode:
        return None
    found = None
    for line in result.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("source") == "sc07_load" and event.get("event_type") == "sc07_load_status":
            found = event
    return found


def connection_rejections() -> tuple[int, str]:
    result = docker("logs", "--since", "15s", "sc07-broker")
    if result.returncode:
        return 0, ""
    lines = [line for line in result.stdout.splitlines() if "max_connections exceeded" in line]
    return len(lines), lines[-1] if lines else ""


def containment_audited(since_epoch: float) -> bool:
    if not SOAR_AUDIT.exists():
        return False
    try:
        tail = SOAR_AUDIT.read_text(encoding="utf-8").splitlines()[-100:]
    except OSError:
        return False
    for line in reversed(tail):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        payload = event.get("payload") or {}
        timestamp = event.get("collected_at") or event.get("timestamp")
        try:
            event_epoch = datetime.fromisoformat(
                str(timestamp).replace("Z", "+00:00")
            ).timestamp()
        except (TypeError, ValueError, OverflowError):
            continue
        if event_epoch < since_epoch:
            continue
        if event.get("event_type") == "sc07_containment_verified" and \
                payload.get("target") == "sc07-broker" and \
                (payload.get("source_stopped") is True or payload.get("load_stopped") is True) and \
                payload.get("broker_healthy") is True and \
                payload.get("plug_reconnected") is True:
            return True
    return False


def main() -> int:
    if sys.platform != "win32" and os.environ.get("SC07_ALLOW_NON_WINDOWS_HOST") != "1":
        print("SC07 host evidence collector must run on the Docker Desktop host.", file=sys.stderr)
        return 2
    external_source = os.environ.get("SC07_EXTERNAL_SOURCE", "").lower() == "kali"
    deadline = time.monotonic() + 90
    run_started_epoch = time.time()
    seen_pressure = False
    seen_rejections = False
    load_was_running = external_source
    load_stopped_at: float | None = None
    last_context_sample = 0.0
    status: dict | None = None
    rejected_count = 0
    emit("sc07_monitor_started", target="sc07-broker", max_clients=12,
         max_duration_seconds=45, memory_target_percent=80,
         memory_safety_limit_percent=90,
         detection_metric="memory_percent_only",
         source_mode="kali" if external_source else "docker",
         source_ip=str(network_config().get("kali_ip", "")) if external_source else None)
    while time.monotonic() < deadline:
        current = stats()
        if current:
            emit("sc07_resource_sample", target="sc07-broker", **current)
        if not seen_pressure and current and current["memory_percent"] >= 80:
            seen_pressure = True
            emit("sc07_resource_pressure", target="sc07-broker",
                 connected=int((status or {}).get("connected", 0)),
                 refused=rejected_count,
                 client_count=int((status or {}).get("client_count", 0)), **current,
                 source_mode="kali" if external_source else "docker",
                 source_ip=str(network_config().get("kali_ip", "")) if external_source else None,
                 threshold="memory_at_least_80_percent_of_container_limit",
                 detection_metric="memory_percent_only")
        state = docker("inspect", "sc07-load", "--format", "{{.State.Running}}")
        running = state.returncode == 0 and state.stdout.strip().lower() == "true"
        if running:
            load_was_running = True
        elif load_was_running and load_stopped_at is None and not external_source:
            load_stopped_at = time.monotonic()
        if time.monotonic() - last_context_sample >= 4:
            status = latest_load_status()
            rejected_count, _last_rejection = connection_rejections()
            if not seen_rejections and rejected_count:
                seen_rejections = True
                emit("sc07_connection_rejections", target="sc07-broker",
                     connected=int((status or {}).get("connected", 0)),
                     refused=rejected_count,
                     client_count=int((status or {}).get("client_count", 0)))
            last_context_sample = time.monotonic()
        if containment_audited(run_started_epoch):
            health = docker("inspect", "sc07-broker", "--format", "{{.State.Health.Status}}")
            plug_logs = docker("logs", "--since", "25s", "sc07-plug")
            connected = False
            if plug_logs.returncode == 0:
                for line in plug_logs.stdout.splitlines():
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if entry.get("event_type") == "connected" and entry.get("device_id") == "plug-01":
                        connected = True
                        break
            recovered = health.returncode == 0 and health.stdout.strip() == "healthy" and connected
            emit("sc07_recovery_verified" if recovered else "sc07_recovery_unverified",
                 target="sc07-broker", load_stopped=True,
                 broker_healthy=(health.stdout.strip() == "healthy" if health.returncode == 0 else False),
                 plug_reconnected=(recovered))
            break
        # If Shuffle doesn't finish its response after the bounded producer
        # exits, clear the retained stress data by restarting only SC07. This
        # is logged separately and never counted as a successful SOAR action.
        if external_source and current and current["memory_percent"] >= 90 and \
                load_was_running and load_stopped_at is None:
            kali_ip = str(network_config().get("kali_ip", ""))
            emit("sc07_memory_safety_limit", target="sc07-broker", **current,
                 action="block_kali_source_and_restart_test_broker",
                 source_ip=kali_ip)
            source_blocked = False
            try:
                block_kali_source()
                source_blocked = True
            except (OSError, RuntimeError, ValueError) as exc:
                emit("sc07_kali_source_block_failed", target="sc07-broker",
                     error_type=type(exc).__name__)
            docker("stop", "--time", "2", "sc07-load")
            restart = docker("restart", "--time", "3", "sc07-broker", timeout=15)
            health = docker("inspect", "sc07-broker", "--format", "{{.State.Health.Status}}")
            connected = False
            for _ in range(25):
                health = docker("inspect", "sc07-broker", "--format", "{{.State.Health.Status}}")
                plug_logs = docker("logs", "--since", "30s", "sc07-plug")
                if plug_logs.returncode == 0:
                    for line in plug_logs.stdout.splitlines():
                        try:
                            entry = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if entry.get("event_type") == "connected" and entry.get("device_id") == "plug-01":
                            connected = True
                            break
                if health.returncode == 0 and health.stdout.strip() == "healthy" and connected:
                    break
                time.sleep(1)
            emit("sc07_safety_recovery_finished", target="sc07-broker",
                 restart_succeeded=restart.returncode == 0,
                 source_blocked=source_blocked,
                 broker_healthy=health.returncode == 0 and health.stdout.strip() == "healthy",
                 plug_reconnected=connected)
            break
        if current and current["memory_percent"] >= 90 and \
                load_was_running and load_stopped_at is None:
            emit("sc07_memory_safety_limit", target="sc07-broker", **current,
                 action="stop_sc07_load_before_broker_oom")
            docker("stop", "--time", "2", "sc07-load")
            load_stopped_at = time.monotonic()
        if load_stopped_at is not None and time.monotonic() - load_stopped_at >= 20:
            emit("sc07_safety_recovery_started", target="sc07-broker",
                 pressure_detected=seen_pressure, soar_containment_verified=False)
            restart = docker("restart", "--time", "3", "sc07-broker", timeout=15)
            health = docker("inspect", "sc07-broker", "--format", "{{.State.Health.Status}}")
            connected = False
            for _ in range(25):
                health = docker("inspect", "sc07-broker", "--format", "{{.State.Health.Status}}")
                plug_logs = docker("logs", "--since", "30s", "sc07-plug")
                if plug_logs.returncode == 0:
                    for line in plug_logs.stdout.splitlines():
                        try:
                            entry = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if entry.get("event_type") == "connected" and entry.get("device_id") == "plug-01":
                            connected = True
                            break
                if health.returncode == 0 and health.stdout.strip() == "healthy" and connected:
                    break
                time.sleep(1)
            emit("sc07_safety_recovery_finished", target="sc07-broker",
                 restart_succeeded=restart.returncode == 0,
                 broker_healthy=health.returncode == 0 and health.stdout.strip() == "healthy",
                 plug_reconnected=connected)
            break
        time.sleep(0.2)
    emit("sc07_monitor_finished", pressure_detected=seen_pressure)
    return 0 if seen_pressure else 1


if __name__ == "__main__":
    raise SystemExit(main())
