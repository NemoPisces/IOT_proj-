# SC07 — MQTT resource pressure and recovery

SC07 runs a bounded retained-message load against a dedicated Mosquitto broker
and one virtual `plug-01`. The broker stays on a dedicated Docker bridge
separate from the primary IoT broker and physical ESP32; outbound masquerading
is disabled for this bridge. For the Kali-origin
variant, only TCP `1883` on VMware NAT address `192.168.42.1` is published and
the Windows Firewall rule allows the configured Kali address only. Its resource
limits are 16 MiB RAM and 0.2 CPU. The test lasts at most 45 seconds and uses
at most 12 publisher clients. It seeds at most
1,300 retained values of 8,000 bytes, then updates only 256 of those topic
names with at most 120,000 QoS 1 messages. This keeps broker memory bounded
without subscriber fanout queues.

The monitor records Docker's CPU reading for context and uses its RAM
percentage as the detection metric. Wazuh rule `110181` fires at 80% RAM
regardless of CPU. At 90% RAM, the host monitor applies a safety response: it
blocks the configured Kali source and restarts only `sc07-broker` for a Kali
run, or stops `sc07-load` for a Docker-origin run. A bounded fallback is used
if Shuffle has not verified containment.

## Components and response

1. `sc07/load_client.py` seeds retained MQTT messages, then repeatedly replaces
   values on 256 fixed retained topics with QoS 1, requiring broker processing
   and acknowledgements. It targets only `sc07-broker:1883` using `sc07-load`.
2. `sc07/monitor.py` records CPU, RAM, and recovery evidence in
   `evidence/local/sc07/events.ndjson`.
3. Wazuh rule `110181` fires when broker RAM reaches 80% of its limit; CPU is
   still recorded for context but does not gate detection. It sends the alert
   to the dedicated Shuffle webhook.
4. The SC07 Shuffle workflow calls the local adapter with the allowlisted
   `sc07_contain` action for `sc07-broker`.
5. For a Docker-origin run, the adapter stops only `sc07-load`. For a Kali-origin
   run, the elevated adapter adds a Windows Firewall block for the Kali source
   to the test port. It then restarts only `sc07-broker` and verifies broker
   health and virtual plug reconnection. The result is written to
   `evidence/local/soar/audit.ndjson`.

The monitor writes detection events only to the dedicated SC07 file. Do not
mirror them into the shared SOAR audit file; Wazuh tails both sources and that
would create duplicate alerts and workflow runs.

## Kali-origin run

Current VMware NAT addresses are stored in `infrastructure/sc07/kali_config.json`.
After a network change, verify the two addresses before running. Start an
Administrator PowerShell in the project root and run:

```powershell
.\infrastructure\sc07\prepare-kali.ps1
.\infrastructure\sc07\run-kali-test.ps1
```

From another Windows PowerShell, copy the script bundle and test-only password
to Kali (SSH prompts for the Kali user's password):

```powershell
ssh quang@192.168.42.160 'mkdir -p /home/quang/KALI_BUNDLE_SC07'
scp .\sc07\SC07_Kali_Bundle.zip .\infrastructure\sc07\secrets\load_password quang@192.168.42.160:/home/quang/
```

On Kali, unpack the files and start the fixed-target, bounded client:

```bash
mkdir -p ~/KALI_BUNDLE_SC07
unzip -o ~/SC07_Kali_Bundle.zip -d ~/KALI_BUNDLE_SC07
mv ~/load_password ~/KALI_BUNDLE_SC07/load_password
cd ~/KALI_BUNDLE_SC07
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-kali.txt
chmod 600 load_password
nc -vz -w3 192.168.42.1 1883
python3 kali_load.py --password-file ./load_password
```

Watch the broker's live resource use in a separate PowerShell with
`docker stats sc07-broker`. Wazuh Threat Hunting query: `rule.id: 110181`.
Shuffle should show the SC07 run as finished and its audit should contain
`sc07_containment_verified` with `source_blocked: true`,
`broker_healthy: true`, and `plug_reconnected: true`.

When the test has finished and evidence is captured, clean the test data and
remove the temporary Kali block from Administrator PowerShell:

```powershell
.\infrastructure\sc07\restore-kali.ps1
```

This recreates only the clean SC07 broker and virtual plug. The inbound allow
rule remains restricted to the configured Kali address for another run.

## Docker-origin run

The original in-Docker bounded run remains available from PowerShell in the
project root:

```powershell
.\infrastructure\sc07\start.ps1
.\infrastructure\sc07\run-load.ps1
```

The first command starts only the SC07 broker and virtual plug. Keep the local
adapter at `http://127.0.0.1:8787` and the SC07 Shuffle workflow active during
the run. The workflow must use rule `110181` and target `sc07-broker`.

## Check results

```powershell
Get-Content evidence\local\sc07\events.ndjson -Tail 40
Get-Content evidence\local\soar\audit.ndjson -Tail 20
docker stats sc07-broker --no-stream
docker logs --since 2m sc07-load
docker inspect sc07-broker --format '{{.State.Status}} {{.State.Health.Status}} {{.State.OOMKilled}}'
```

Success evidence is a `sc07_resource_pressure` event with RAM at or above 80%,
Wazuh rule `110181`, a verified Shuffle `sc07_containment_verified`
record, and a later `sc07_recovery_verified` event. The verified recovery must
show the load stopped, broker healthy, and virtual plug reconnected.

## Restore

```powershell
.\infrastructure\sc07\restore.ps1
```

This removes only SC07 containers and disposable volumes. It does not stop the
primary broker, Wazuh, Shuffle, or other IoT simulators.
