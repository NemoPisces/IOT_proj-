"""Prevent earlier phase tests from stealing the production collector session."""
from pathlib import Path
import subprocess
import pytest


@pytest.fixture(scope="module", autouse=True)
def isolate_collector_identity(request):
    if request.module.__name__.split(".")[-1] not in ("test_mqtt_integration", "test_simulator_live"):
        yield
        return
    root = Path(__file__).resolve().parents[1]
    command = ["docker", "compose", "-f", str(root / "infrastructure/docker-compose.yml"),
               "-f", str(root / "infrastructure/compose.simulators.yml"),
               "-f", str(root / "infrastructure/compose.collector.yml")]
    running = "collector" in subprocess.check_output(command + ["ps", "--services", "--status", "running"], text=True).split()
    if running:
        subprocess.run(command + ["stop", "collector"], check=True, capture_output=True)
    try:
        yield
    finally:
        if running:
            subprocess.run(command + ["up", "-d", "collector"], check=True, capture_output=True)
