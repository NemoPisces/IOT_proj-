# DELTA applied - 11/11/2026

Applied the six source files from C:\Users\ASUS\Downloads\hybrid-iot-security-DELTA exactly to the FULL project on D. Previous versions are preserved under .local-deploy/backups/before-delta-*. Exact file hashes and backup path: delta-applied.json.

- Offline regression suite requested by DELTA: 138 passed.
- wazuh-analysisd -t passed, wazuh-control restart completed.
- Isolated wazuh-logtest: 110150/110151 matched replay events without test_fixture; 110152/110153 suppressed the corresponding test fixtures. No records were injected into the production Collector or alert files.
- Original dashboard restarted. /physical01 and /api/phys/state return HTTP 200; /physical01.js exactly matches DELTA.
- esp32/config.py preserved byte-for-byte; no credentials, GPIO, ACL or certificates changed.
- Updated arm_now.py in .local-deploy/thonny-upload and opened in Thonny. Not executed or uploaded to ESP32. USB COM7 remains unavailable.
- This does not claim a live physical attack/defense test or successful Wi-Fi reconnection on the board.
