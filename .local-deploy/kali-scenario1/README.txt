SCENARIO 1 - OWNER LAB ONLY

Windows: the helper runs only on Kali. Gateway must be in fixture mode and connected.
Thonny: run exec(open("arm_now.py").read()) at the root REPL. Wait for PHYSICAL01 SESSION. ARM is limited to 180 seconds; perform the Kali steps promptly. Use low-power LED/relay indicator only. Ctrl+C stops the lab session.

Kali: map 10.217.38.2 iot-broker.lab in /etc/hosts.
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scenario1.py direct --execute
Expected: PUBACK 135, direct publish blocked.
python scenario1.py gateway --execute
Expected: PUBACK 0 only means the request reached the broker. Check board light_mode_changed, then walk past PIR and observe the light.

Use the printed request_id to correlate Gateway and board evidence. Do not call the physical effect confirmed just because PUBACK is 0. Gateway escalation alert 110140 can precede actual board execution; both layers must be checked.
This private package contains only the lab tester credential. Do not share it publicly.
