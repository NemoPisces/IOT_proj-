"""Availability and plausibility observations, never an automatic attack verdict."""
from collections import defaultdict, deque
from collector.schema import base_event


class Monitor:
    def __init__(self, timeout=35):
        self.timeout = timeout
        self.seen = {}
        self.offline = set()
        self.history = defaultdict(lambda: deque(maxlen=20))
        self.inconsistent = defaultdict(int)

    def observe(self, event, now):
        device = event["device_id"]
        if not device or event.get("validation_status", "rejected") == "rejected" or event.get("mqtt_retained") or event.get("duplicate_observed"):
            return []
        output = []
        if device in self.offline and event["payload"].get("status") != "OFFLINE":
            output.append(base_event("collector", "device_recovered", {}, device))
            self.offline.remove(device)
        self.seen[device] = now
        if event["payload"].get("status") == "OFFLINE":
            self.offline.add(device)
        if not event["mqtt_topic"].endswith("/telemetry"):
            return output
        data = event["payload"]
        reasons = []
        for field, low, high in (("temperature_c", -40, 85), ("humidity_percent", 0, 100)):
            if field in data and (type(data[field]) not in (int, float) or not low <= data[field] <= high):
                reasons.append(field + "_implausible")
        power = data.get("power_w", 0)
        bad = data.get("state") == "OFF" and type(power) in (int, float) and power > 5
        self.inconsistent[device] = self.inconsistent[device] + 1 if bad else 0
        if self.inconsistent[device] >= 3:
            reasons.append("off_with_power_for_3_samples")
        if reasons:
            output.append(base_event("collector", "telemetry_integrity_anomaly",
                          {"reasons": reasons, "recent_event_ids": list(self.history[device]),
                           "evidence_event_id": event["event_id"], "classification": "anomaly_not_confirmed_attack"},
                          device, "observed", event["correlation_id"]))
        self.history[device].append(event["event_id"])
        return output

    def check(self, now, connected, connected_since):
        if not connected or now - connected_since <= self.timeout:
            return []
        events = []
        for device, last in self.seen.items():
            if now - last > self.timeout and device not in self.offline:
                self.offline.add(device)
                events.append(base_event("collector", "device_timeout",
                              {"timeout_seconds": self.timeout, "classification": "availability",
                               "reason": "no_live_message_received"}, device, "observed"))
        return events
