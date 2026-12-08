"""Behavior and hostile/malformed command validation without MQTT or hardware."""
import json
from pathlib import Path
import sys
import time
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "virtual-devices"))
from common.models import Model, MODES
from common.runtime import validate_command, utc_now, load_config


@pytest.mark.parametrize("kind", MODES)
def test_seeded_normal_data(kind):
    a, b = Model(kind, 7), Model(kind, 7)
    assert [a.sample("normal") for _ in range(10)] == [b.sample("normal") for _ in range(10)]


@pytest.mark.parametrize("kind,mode", [(k, m) for k, modes in MODES.items() for m in modes if m != "offline"])
def test_modes_produce_required_measurements(kind, mode):
    model = Model(kind)
    data, events = model.sample(mode)
    assert data["health"] == "OK"
    if kind == "temperature":
        if mode == "normal":
            assert 23 <= data["temperature_c"] <= 28 and 45 <= data["humidity_percent"] <= 65
        elif mode == "high_temperature":
            assert data["temperature_c"] >= 60
        elif mode == "unrealistic":
            assert data["humidity_percent"] > 100
        else:
            assert data["injection_demo"] and data["claimed_device_id"] != "temperature-01"
    elif kind == "smart-door":
        if mode == "unauthorized_open":
            assert data["door"] == "CLOSED" and events[0][1] == "denied"
        if mode == "rapid_changes":
            assert model.sample(mode)[0]["door"] != data["door"]
    elif kind == "motion" and mode != "normal":
        assert data["motion"] and events
        if mode == "nighttime":
            assert data["simulated_local_hour"] == 2
    elif kind == "smart-plug":
        assert data["power_w"] == round(data["voltage_v"] * data["current_a"], 2)
        if mode == "abnormal_energy":
            assert data["power_w"] > 3500
        if mode == "inconsistent":
            assert data["state"] == "OFF" and data["power_w"] > 5
    elif kind == "smoke":
        assert data["smoke"] == ("ALARM" if mode == "alarm" else "NORMAL")


def command(**changes):
    return {"command_id": "test", "issued_at": utc_now(), "ttl_seconds": 30,
            "action": "set_state", "on": True, **changes}


@pytest.mark.parametrize("changes", [
    {"on": "true"}, {"action": "shell"}, {"command_id": ""},
    {"issued_at": "invalid"}, {"issued_at": "2020-01-01T00:00:00Z"},
    {"issued_at": "2026-01-01T00:00:00"}, {"ttl_seconds": float("nan")},
    {"ttl_seconds": True}, {"ttl_seconds": 300},
])
def test_reject_invalid_command(changes):
    with pytest.raises(ValueError):
        validate_command(json.dumps(command(**changes)), False, "smart-plug")


@pytest.mark.parametrize("raw,retain", [(b"{", False), (b"[]", False), (b"x" * 2049, False), (b"{}", True)])
def test_reject_malformed_or_retained(raw, retain):
    with pytest.raises(ValueError):
        validate_command(raw, retain, "smart-plug")


def test_valid_command_and_action_isolation():
    payload = json.dumps(command())
    assert validate_command(payload, False, "smart-plug")["on"] is True
    with pytest.raises(ValueError):
        validate_command(payload, False, "smoke")


def test_only_virtual_plug_allows_small_future_clock_skew():
    now = 1794355200  # 2026-11-11T00:00:00Z
    payload = json.dumps(command(issued_at="2026-11-11T00:00:10Z"))
    assert validate_command(payload, False, "smart-plug", now=now)["on"] is True

    with pytest.raises(ValueError, match="expired_or_future"):
        validate_command(payload, False, "temperature", now=now)

    too_far = json.dumps(command(issued_at="2026-11-11T00:00:16Z"))
    with pytest.raises(ValueError, match="expired_or_future"):
        validate_command(too_far, False, "smart-plug", now=now)


@pytest.mark.parametrize("value", ["0", "nan", "inf", "301"])
def test_interval_bounds(monkeypatch, value):
    monkeypatch.setenv("TELEMETRY_INTERVAL", value)
    with pytest.raises(ValueError):
        load_config(Path(__file__).resolve().parents[1] / "virtual-devices/temperature/config.json")
