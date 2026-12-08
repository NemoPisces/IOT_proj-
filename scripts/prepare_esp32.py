"""Prepare local TLS assets and board config, without accessing or flashing the board."""
import argparse
import ast
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import secrets
import os
import subprocess
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from provision_mqtt import restrict_directory

ROOT = Path(__file__).resolve().parents[1]


def key_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server-ip", required=True)
    parser.add_argument("--source", type=Path, default=ROOT.parent / "smart_home_2fans_pir_gesture_fixed.py")
    args = parser.parse_args()
    address = ipaddress.IPv4Address(args.server_ip)
    if not address.is_private or address.is_unspecified:
        parser.error("Use the laptop's private laboratory IPv4 address")
    directory = ROOT / "infrastructure/secrets/tls"
    config_path = ROOT / "esp32/config.py"
    if directory.exists() or config_path.exists():
        raise SystemExit("Existing TLS/config assets found; refusing to overwrite")
    directory.mkdir()
    restrict_directory(directory)
    now = datetime.now(timezone.utc)
    ca_key, server_key = rsa.generate_private_key(65537, 2048), rsa.generate_private_key(65537, 2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Hybrid IoT Lab CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
          .not_valid_after(now+timedelta(days=365)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .sign(ca_key, hashes.SHA256()))
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "iot-broker.lab")]))
            .issuer_name(ca_name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("iot-broker.lab"),
                x509.IPAddress(address), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .sign(ca_key, hashes.SHA256()))
    for name, data in (("ca.key", key_bytes(ca_key)), ("server.key", key_bytes(server_key)),
                       ("ca.crt", ca.public_bytes(serialization.Encoding.PEM)),
                       ("server.crt", cert.public_bytes(serialization.Encoding.PEM))):
        (directory / name).write_bytes(data)
    (ROOT / "esp32/ca.der").write_bytes(ca.public_bytes(serialization.Encoding.DER))
    values = {}
    for node in ast.parse(args.source.read_text(encoding="utf-8-sig")).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in ("SSID", "PASSWORD"):
                    values[target.id] = ast.literal_eval(node.value)
    credentials = json.loads((ROOT / "infrastructure/secrets/credentials.json").read_text())
    credential = credentials["esp32-s3-01"]
    (ROOT / "infrastructure/secrets/gateway_password").write_text(credentials["command-gateway"], encoding="utf-8")
    config_text = (ROOT / "esp32/config.example.py").read_text(encoding="utf-8")
    replacements = {"SSID": values.get("SSID", "YOUR_WIFI_SSID"), "PASSWORD": values.get("PASSWORD", "YOUR_WIFI_PASSWORD"),
                    "MQTT_HOST": str(address), "MQTT_PASSWORD": credential,
                    "WEB_CONTROL_TOKEN": secrets.token_urlsafe(24), "WEB_ALLOWED_CLIENTS": (str(address),)}
    lines = []
    for line in config_text.splitlines():
        name = line.split(" = ", 1)[0]
        lines.append(name + " = " + repr(replacements[name]) if name in replacements else line)
    config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name == "nt":
        account = subprocess.check_output(["whoami"], text=True).strip()
        subprocess.run(["icacls", str(config_path), "/inheritance:r", "/grant:r", account + ":F", "*S-1-5-18:F"],
                       check=True, capture_output=True)
    else:
        config_path.chmod(0o600)
    print("Prepared local config.py, ca.der and private TLS assets. No credentials printed; no board accessed.")


if __name__ == "__main__":
    main()
