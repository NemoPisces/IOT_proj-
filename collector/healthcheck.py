"""Check both worker liveness and MQTT connectivity without another session."""
import json
from pathlib import Path
import time

try:
    status = json.loads(Path("/tmp/collector-health.json").read_text())
    raise SystemExit(0 if time.time() - status["updated"] < 10 and status["mqtt_connected"] else 1)
except (OSError, ValueError, KeyError):
    raise SystemExit(1)
