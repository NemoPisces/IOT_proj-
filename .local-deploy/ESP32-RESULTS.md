# ESP32 upload and live verification - 11/11/2026

- Full filesystem backup: .local-deploy/backups/esp32-before-upload-20261111 (includes original config.py, boot.py, firmware and libraries).
- Uploaded FULL + DELTA firmware: 13 files verified using SHA-256 calculated on the ESP32. boot.py and existing unrelated backup files preserved.
- Wi-Fi: QuangDT, configured using the credentials supplied by the user; passwords omitted from this report.
- Laptop/broker: 172.20.10.2:8883. Device: http://172.20.10.3/ . MQTT SNI remains iot-broker.lab; TLS CA and MQTT credentials unchanged.
- Updated device config, esp32/config.py and staged config; retained GPIO/polarity/timing values. Updated .local-deploy/deployment.json so Start-Full.ps1 uses the new broker bind IP.
- Recreated broker on new Wi-Fi IP and reattached Suricata to its verified container namespace. Existing fresh deployment volumes retained.
- Thonny RTC uses UTC, not local time. Synchronized RTC for verified TLS and command TTL.
- Normal main.py booted from device storage after reset. HTTP /status returned 200; sensor=true, light_mode=auto. These are software observations, not physical feedback measurements.
- Broker accepted esp32-s3-01 status/telemetry and Collector recorded state, heartbeat and health with simulated=false, validation_status=valid and timestamps close to collection time.
- No ARM/replay/attack/manual actuator commands executed. Normal firmware may control the lamp through real PIR input.
- Thonny restored to MicroPython ESP32 COM7 and main.py run again for continued use. Device measurements: esp32-live-verification.json. Uploaded hashes: esp32-upload-verification.json.
- On another Wi-Fi, DHCP may change both addresses. Update broker bind, MQTT_HOST and WEB_ALLOWED_CLIENTS accordingly. Following power loss, verify UTC RTC before expecting MQTT TLS/TTL to work; original normal firmware does not add automatic NTP.
