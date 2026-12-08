# Vendored MQTT driver

Upstream: https://github.com/peterhinch/micropython-mqtt

Commit: `4dbce9ba8df169b1c1356deba14aec0bf7cde664`, file `mqtt_as/__init__.py`, VERSION0.8.5. Downloaded2026-10-29. MIT license in LICENSE. The vendored source is unchanged. `mqtt_bridge.LocalFriendlyClient` overrides reconnect behavior to preserve an existing Wi-Fi association when only the broker is unavailable. MQTT3.1.1 is used; optional v5 dependencies are not required. MicroPython firmware compatibility must be checked on the real board.
