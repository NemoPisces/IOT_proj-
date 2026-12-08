"""Display collector logs using Docker exec, without an MQTT session."""
import argparse
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--last", type=int, default=10)
parser.add_argument("--event-type")
parser.add_argument("--device")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
command = ["docker", "compose"]
for name in ("docker-compose.yml", "compose.simulators.yml", "compose.collector.yml"):
    command += ["-f", str(root / "infrastructure" / name)]
command += ["exec", "-T", "collector", "python", "-m", "collector.inspect_events", "--last", str(args.last)]
if args.event_type:
    command += ["--event-type", args.event_type]
if args.device:
    command += ["--device", args.device]
raise SystemExit(subprocess.run(command).returncode)
