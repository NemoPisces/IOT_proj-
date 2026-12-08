"""Export only each simulator's own password into an ignored local mount."""
import json
from pathlib import Path
from provision_mqtt import restrict_directory

root = Path(__file__).resolve().parents[1]
source = root / "infrastructure/secrets"
credentials = json.loads((source / "credentials.json").read_text())
dest = source / "devices"
dest.mkdir(exist_ok=True)
restrict_directory(dest)
for name in ("temperature-01", "door-01", "motion-01", "plug-01", "smoke-01"):
    path = dest / name
    if path.exists() and path.read_text() != credentials[name]:
        raise SystemExit("Existing device secret differs; refusing automatic rotation")
    path.write_text(credentials[name], encoding="utf-8")
print("Prepared five isolated device credential files; no passwords printed.")
