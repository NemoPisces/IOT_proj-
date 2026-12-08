#!/var/ossec/framework/python/bin/python3
"""Small dependency-free Wazuh -> Shuffle webhook integration for this lab.

The stock Wazuh image ships the Shuffle wrapper but not the optional ``requests``
module.  Using urllib keeps the integration self-contained and preserves the
same JSON contract as the upstream script.
"""
from __future__ import annotations

import json
import sys
import urllib.request

SKIP_RULE_IDS = {
    "87924", "87900", "87901", "87902", "87903", "87904", "86001",
    "86002", "86003", "87932", "80710", "87929", "87928", "5710",
}


def load_json(path: str):
    if not path:
        return {}
    with open(path, encoding="utf-8") as stream:
        value = json.load(stream)
    return value if isinstance(value, dict) else {}


def main(argv: list[str]) -> int:
    # Wazuh passes: script alert-file integration-name webhook-url [options-file].
    if len(argv) < 4:
        return 2
    with open(argv[1], encoding="utf-8") as stream:
        alert = json.load(stream)
    rule = alert.get("rule") or {}
    rule_id = str(rule.get("id", ""))
    if rule_id in SKIP_RULE_IDS:
        return 0
    level = int(rule.get("level", 0) or 0)
    severity = 1 if level <= 4 else 2 if level <= 7 else 3
    message = {
        "severity": severity,
        "pretext": "WAZUH Alert",
        "title": rule.get("description", "N/A"),
        "text": alert.get("full_log"),
        "rule_id": rule_id,
        "timestamp": alert.get("timestamp"),
        "id": alert.get("id"),
        "all_fields": alert,
    }
    if len(argv) > 4 and argv[4].endswith("options"):
        message.update(load_json(argv[4]))
    request = urllib.request.Request(
        argv[3],
        data=json.dumps(message, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept-Charset": "UTF-8"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        raise SystemExit(1)
