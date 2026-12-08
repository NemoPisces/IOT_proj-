"""Export the existing collector credential without revealing it."""
import json
from pathlib import Path
from provision_mqtt import restrict_directory

directory = Path(__file__).resolve().parents[1] / "infrastructure/secrets"
restrict_directory(directory)
credentials = json.loads((directory / "credentials.json").read_text())
target = directory / "collector_password"
if target.exists() and target.read_text() != credentials["collector"]:
    raise SystemExit("Credential differs; refusing implicit rotation")
target.write_text(credentials["collector"], encoding="utf-8")
print("Prepared isolated collector credential; no password printed.")
