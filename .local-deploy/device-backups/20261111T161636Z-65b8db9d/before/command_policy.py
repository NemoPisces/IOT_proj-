"""MicroPython-compatible command validation; no hardware imports."""
import json


def validate(raw, retained, boot_id, now_epoch):
    if retained or len(raw) > 2048:
        raise ValueError("retained_or_oversized")
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeError):
        raise ValueError("invalid_json")
    if not isinstance(obj, dict):
        raise ValueError("object_required")
    cid = obj.get("command_id")
    if not isinstance(cid, str) or not 1 <= len(cid) <= 80 or not all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in cid):
        raise ValueError("invalid_command_id")
    if obj.get("boot_id") != boot_id:
        raise ValueError("wrong_boot")
    issued, ttl = obj.get("issued_at_epoch"), obj.get("ttl_seconds")
    if type(issued) is not int or type(ttl) is not int or not 1 <= ttl <= 30:
        raise ValueError("invalid_expiry")
    if now_epoch is None or not -5 <= now_epoch - issued <= ttl:
        raise ValueError("clock_or_expiry")
    if obj.get("actor_id") != "node-red":
        raise ValueError("actor_not_allowed")
    action = obj.get("action")
    if action == "set_fan" and type(obj.get("fan")) is int and obj["fan"] in (1, 2) and type(obj.get("on")) is bool:
        return obj
    if action in ("set_all", "set_light") and type(obj.get("on")) is bool:
        return obj
    if action == "set_light_mode" and obj.get("mode") in ("auto", "manual"):
        return obj
    raise ValueError("invalid_action")


class ReplayGuard:
    def __init__(self, limit=128):
        self.ids = []
        self.limit = limit

    def accept(self, command_id):
        if command_id in self.ids:
            return False
        if len(self.ids) >= self.limit:
            self.ids.pop(0)
        self.ids.append(command_id)
        return True
