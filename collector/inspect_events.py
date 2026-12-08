"""Read normalized events without taking over the MQTT collector identity."""
import argparse
from collections import deque
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--last", type=int, default=10)
    parser.add_argument("--event-type")
    parser.add_argument("--device")
    args = parser.parse_args()
    if not 1 <= args.last <= 5000:
        parser.error("last must be between 1 and 5000")
    events = deque(maxlen=args.last)
    for path in sorted(Path("/data").glob("events.ndjson*"),
                       key=lambda p: int(p.suffix[1:]) if p.suffix[1:].isdigit() else 0, reverse=True):
        try:
            with path.open() as stream:
                for line in stream:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if args.event_type and event.get("event_type") != args.event_type:
                        continue
                    if args.device and event.get("device_id") != args.device:
                        continue
                    events.append(event)
        except FileNotFoundError:
            continue
    for event in events:
        print(json.dumps(event, ensure_ascii=True))


if __name__ == "__main__":
    main()
