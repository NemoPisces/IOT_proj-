"""Export a matching live simulator input and normalized collector output."""
import hashlib
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose"]
for name in ("docker-compose.yml", "compose.simulators.yml", "compose.collector.yml"):
    COMPOSE += ["-f", str(ROOT / "infrastructure" / name)]


def run(*args):
    return subprocess.check_output(COMPOSE + list(args), text=True, encoding="utf-8", timeout=30)


def main():
    for _ in range(10):
        raw_logs = run("logs", "--no-log-prefix", "--tail", "40", "temperature")
        inputs = {}
        for line in raw_logs.splitlines():
            try:
                log = json.loads(line)
            except ValueError:
                continue
            if log.get("topic_suffix") == "telemetry" and log.get("event", {}).get("mode") == "normal":
                source = log["event"]
                inputs[source["event_id"]] = source
        output = run("exec", "-T", "collector", "python", "-m", "collector.inspect_events",
                     "--last", "100", "--event-type", "telemetry", "--device", "temperature-01")
        for line in reversed(output.splitlines()):
            target = json.loads(line)
            source = inputs.get(target.get("device_event_id"))
            if source is None:
                continue
            assert source["simulated"] is target["simulated"] is True
            assert source["payload"] == target["payload"]
            assert source["correlation_id"] == target["correlation_id"]
            assert hashlib.sha256(json.dumps(source).encode()).hexdigest() == target["raw_sha256"]
            destination = ROOT / "docs/examples"
            destination.mkdir(exist_ok=True)
            for filename, data in (("phase-3-input.json", source), ("phase-3-output.json", target)):
                (destination / filename).write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
            print(json.dumps({"result": "matched_live_pair", "device_event_id": source["event_id"],
                              "collected_at": target["collected_at"], "raw_sha256": target["raw_sha256"]}))
            return
        time.sleep(1)
    raise SystemExit("No matching live input/output pair found; no example fabricated.")


if __name__ == "__main__":
    main()
