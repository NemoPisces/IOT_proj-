"""Narrow Windows Firewall controls for the isolated SC07 Kali test source."""
from __future__ import annotations

import ctypes
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "infrastructure" / "sc07" / "kali_config.json"
RULE_NAME = "HybridIoT-SC07-Block-Kali"


def network_config() -> dict[str, object]:
    return json.loads(CONFIG.read_text(encoding="utf-8"))


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def block_kali_source() -> dict[str, str]:
    if not is_admin():
        raise RuntimeError("sc07_kali_containment_requires_elevated_adapter")
    config = network_config()
    host_ip = str(config["host_ip"])
    kali_ip = str(config["kali_ip"])
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={RULE_NAME}"],
        capture_output=True, text=True, check=False,
    )
    result = subprocess.run(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         f"name={RULE_NAME}", "dir=in", "action=block", "protocol=TCP",
         f"localip={host_ip}", f"localport={int(config['port'])}",
         f"remoteip={kali_ip}", "profile=any"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("sc07_kali_firewall_block_failed")
    verify = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={RULE_NAME}"],
        capture_output=True, text=True, check=False,
    )
    if verify.returncode != 0 or RULE_NAME.lower() not in verify.stdout.lower():
        raise RuntimeError("sc07_kali_firewall_block_not_verified")
    return {"source_ip": kali_ip, "host_ip": host_ip,
            "port": str(config["port"]), "firewall_rule": RULE_NAME}
