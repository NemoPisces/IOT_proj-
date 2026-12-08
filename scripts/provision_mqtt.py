"""Generate local credentials once; never print or pass passwords in argv."""
import json
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "infrastructure" / "secrets"
USERS = ["temperature-01", "door-01", "motion-01", "plug-01", "smoke-01",
         "esp32-s3-01", "collector", "node-red", "command-gateway",
         "lab-rate-test", "lab-denied-test", "healthcheck"]


def restrict_directory(path):
    if os.name == "nt":
        account = subprocess.check_output(["whoami"], text=True).strip()
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r",
                        f"{account}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                       check=True, capture_output=True)
    else:
        path.chmod(0o700)


def main():
    if DEST.exists():
        raise SystemExit("Secrets directory already exists; refusing to overwrite credentials.")
    DEST.mkdir()
    restrict_directory(DEST)
    credentials = {name: secrets.token_urlsafe(32) for name in USERS}
    (DEST / "credentials.json").write_text(json.dumps(credentials, indent=2), encoding="utf-8")
    password_file = DEST / "password_file"
    password_file.write_text("".join(f"{u}:{p}\n" for u, p in credentials.items()), encoding="utf-8")
    try:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "0:0",
                        "--mount", f"type=bind,source={DEST},target=/secrets",
                        "eclipse-mosquitto:2.0.22@sha256:09b62ff32c2e7b64d4b431b9a89236073289b68db273de2b089edeb9b0d92b5c", "mosquitto_passwd", "-U",
                        "/secrets/password_file"], check=True, capture_output=True)
    except subprocess.CalledProcessError:
        password_file.unlink(missing_ok=True)
        raise SystemExit("Password hashing failed. Credentials preserved locally; broker must not start.")
    health = DEST / "health"
    health.mkdir()
    (health / "mosquitto_pub").write_text(
        "-u healthcheck\n-P " + credentials["healthcheck"] + "\n", encoding="utf-8")
    print(f"Provisioned {len(USERS)} unique identities. Secrets stored locally; do not commit them.")


if __name__ == "__main__":
    main()
