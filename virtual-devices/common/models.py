"""Synthetic device behavior. No values are obtained from real hardware."""
import random

MODES = {
    "temperature": ("normal", "high_temperature", "unrealistic", "spoofed"),
    "smart-door": ("normal", "unauthorized_open", "rapid_changes"),
    "motion": ("normal", "nighttime", "frequent"),
    "smart-plug": ("normal", "abnormal_energy", "inconsistent"),
    "smoke": ("normal", "alarm", "offline"),
}


class Model:
    def __init__(self, kind, seed=42):
        if kind not in MODES:
            raise ValueError("Unknown device type")
        self.kind = kind
        self.random = random.Random(seed)
        self.tick = 0
        self.plug_on = True
        self.locked = True

    def sample(self, mode):
        if mode not in MODES[self.kind]:
            raise ValueError("Unsupported mode")
        self.tick += 1
        r = self.random
        events = []
        health = {"health": "OK", "battery_percent": round(r.uniform(80, 100), 1)}
        if self.kind == "temperature":
            data = {"temperature_c": round(r.uniform(23, 28), 2),
                    "humidity_percent": round(r.uniform(45, 65), 2)}
            if mode == "high_temperature":
                data["temperature_c"] = round(r.uniform(60, 75), 2)
            elif mode == "unrealistic":
                data.update(temperature_c=180.0, humidity_percent=145.0)
            elif mode == "spoofed":
                data.update(temperature_c=-99.0, humidity_percent=5.0,
                            injection_demo=True, claimed_device_id="spoofed-lab-sensor")
                events.append(("telemetry_injection_demo", "simulated"))
        elif self.kind == "smart-door":
            opened = not self.locked and self.tick % 4 == 0
            if mode == "unauthorized_open":
                opened = False
                events.append(("unauthorized_open_attempt", "denied"))
            elif mode == "rapid_changes":
                opened = self.tick % 2 == 0
            data = {"door": "OPEN" if opened else "CLOSED", "locked": self.locked}
            if mode == "rapid_changes":
                events.append(("door_state_change", "simulated"))
        elif self.kind == "motion":
            detected = mode in ("nighttime", "frequent") or self.tick % 6 == 0
            data = {"motion": detected}
            if mode == "nighttime":
                data.update(simulated_local_hour=2, expected_occupied=False)
            if detected:
                events.append(("motion_detected", "observed"))
        elif self.kind == "smart-plug":
            voltage = round(r.uniform(218, 232), 2)
            current = round(r.uniform(0.2, 0.6), 3) if self.plug_on else 0.0
            on = self.plug_on
            if mode == "abnormal_energy":
                on, current = True, 18.0
            elif mode == "inconsistent":
                on, current = False, 2.5
            data = {"state": "ON" if on else "OFF", "voltage_v": voltage,
                    "current_a": current, "power_w": round(voltage * current, 2)}
        else:
            data = {"smoke": "ALARM" if mode == "alarm" else "NORMAL"}
            if mode == "alarm":
                events.append(("smoke_alarm", "observed"))
        return {**health, **data}, events
