"""Normalize untrusted MQTT payloads without trusting claimed device identity."""
from datetime import datetime, timezone
import hashlib
import json
import math
import re
import uuid

DEVICES = {"temperature-01": True, "door-01": True, "motion-01": True,
           "plug-01": True, "smoke-01": True, "esp32-s3-01": False}
SUFFIXES = ("telemetry", "events", "state", "status")
IDENTIFIER = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
SECRET_KEYS = re.compile(r"password|passwd|secret|token|credential|authorization|api.?key|private.?key|ssid", re.I)


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def base_event(source, event_type, payload, device_id=None, result="success", correlation_id=None):
    return {"schema_version": 1, "event_id": uuid.uuid4().hex, "collected_at": utc_now(),
            "device_timestamp": None, "device_timestamp_utc": None, "device_timestamp_trusted": False,
            "device_id": device_id, "source": source, "event_type": event_type, "result": result,
            "correlation_id": correlation_id or uuid.uuid4().hex,
            "correlation_id_origin": "preserved" if correlation_id else "generated",
            "simulated": DEVICES.get(device_id), "payload": payload, "validation_errors": []}


def safe_payload(value, depth=0):
    if depth > 8:
        raise ValueError("payload_depth_limit")
    if isinstance(value, dict):
        if len(value) > 128:
            raise ValueError("payload_key_limit")
        return {str(k)[:128]: "[REDACTED]" if SECRET_KEYS.search(str(k)) else safe_payload(v, depth + 1)
                for k, v in value.items()}
    if isinstance(value, list):
        if len(value) > 128:
            raise ValueError("payload_list_limit")
        return [safe_payload(v, depth + 1) for v in value]
    if isinstance(value, str):
        return value[:512]
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("nonfinite_number")
    return value


def normalize(topic, raw, retained=False, qos=1, collected_at=None):
    event = base_event("mqtt", "validation_error", {}, result="rejected")
    event.update(collected_at=collected_at or utc_now(), mqtt_topic=topic[:256], mqtt_qos=qos,
                 mqtt_retained=bool(retained), identity_basis="topic_acl_namespace",
                 raw_sha256=hashlib.sha256(raw).hexdigest(), raw_bytes=len(raw), device_event_id=None,
                 validation_status="rejected")
    errors = event["validation_errors"]
    parts = topic.split("/")
    if len(parts) != 4 or parts[:2] != ["lab", "devices"] or parts[2] not in DEVICES or parts[3] not in SUFFIXES:
        errors.append("unapproved_topic")
        return event
    device_id, suffix = parts[2:]
    event.update(device_id=device_id, simulated=DEVICES[device_id])
    if len(raw) > 16384:
        errors.append("payload_too_large")
        return event
    try:
        obj = json.loads(raw, parse_constant=lambda s: (_ for _ in ()).throw(ValueError("nonfinite_number")))
        if not isinstance(obj, dict):
            raise ValueError("object_required")
    except (ValueError, UnicodeError, RecursionError):
        errors.append("invalid_json_object")
        return event
    if obj.get("device_id") != device_id:
        errors.append("device_id_missing_or_mismatch")
    if obj.get("schema_version") != 1 or type(obj.get("schema_version")) is not int:
        errors.append("schema_version_invalid")
    if type(obj.get("simulated")) is not bool or obj["simulated"] != DEVICES[device_id]:
        errors.append("simulated_flag_mismatch")
    for key in ("event_type", "result", "source"):
        val = obj.get(key)
        if not isinstance(val, str) or not IDENTIFIER.fullmatch(val):
            errors.append(key + "_invalid")
        else:
            event["device_" + key] = val
    # A device claim is preserved but never promoted to a trusted source.
    event["source"] = "simulator" if DEVICES[device_id] else "device"
    for source_key, target_key in (("event_id", "device_event_id"), ("correlation_id", "correlation_id")):
        val = obj.get(source_key)
        if isinstance(val, str) and IDENTIFIER.fullmatch(val):
            event[target_key] = val
            if source_key == "correlation_id":
                event["correlation_id_origin"] = "preserved"
        else:
            errors.append(source_key + "_missing_or_invalid")
    ts = obj.get("device_timestamp")
    event["device_timestamp"] = ts[:80] if isinstance(ts, str) else None
    if ts is not None:
        try:
            if not isinstance(ts, str) or len(ts) > 80:
                raise ValueError()
            parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError()
            event["device_timestamp_utc"] = parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except (ValueError, OverflowError):
            errors.append("device_timestamp_invalid")
    if not isinstance(obj.get("payload"), dict):
        errors.append("payload_object_required")
    else:
        try:
            event["payload"] = safe_payload(obj["payload"])
        except (ValueError, RecursionError):
            errors.append("payload_structure_invalid")
    # Missing IDs/timestamp are recoverable; identity and shape failures are not.
    soft = {"event_id_missing_or_invalid", "correlation_id_missing_or_invalid", "device_timestamp_invalid"}
    event["validation_status"] = "rejected" if any(e not in soft for e in errors) else "warning" if errors else "valid"
    if event["validation_status"] != "rejected":
        event["event_type"] = event["device_event_type"]
        event["result"] = event["device_result"]
    event["device_metadata"] = {key: safe_payload(obj[key]) for key in ("boot_id", "sequence", "mode", "device_type")
                                if key in obj and type(obj[key]) in (str, int, bool)}
    return event
