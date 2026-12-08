# SC07 bounded Kali-origin test

This client is fixed to `192.168.42.1:1883`, the SC07 test broker bound to the
Windows VMware NAT interface. It does not target the primary broker or the real
ESP32. The test is capped at 12 MQTT clients and 45 seconds; it uses the
dedicated `sc07-load` credential, a maximum of 1,300 retained 8 KB values, and
up to 120,000 QoS 1 updates on 256 topics. It exits on broker disconnect and
does not reconnect after Shuffle restarts the test broker.

Run from a Kali virtual machine on the lab VMware NAT network only. Keep
`load_password` next to the script and restrict it to the `quang` user.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-kali.txt
chmod 600 load_password
python kali_load.py --password-file ./load_password
```

The Windows host runs the Docker resource monitor. Wazuh alerts at 80% of the
SC07 broker's 16 MiB memory limit. Shuffle blocks only Kali's source address on
the test port, restarts only `sc07-broker`, then verifies the virtual `plug-01`
reconnects. A separate 90% safety action blocks Kali and restarts the broker if
Shuffle has not completed containment.
