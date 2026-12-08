"""Bounded physical-board negative tests; OFF only, with gateway restoration."""
import json
from pathlib import Path
import queue
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
import paho.mqtt.client as mqtt

ROOT = Path(__file__).resolve().parents[1]
GATEWAY = 'hybrid-iot-security-command-gateway-1'

def events():
    result = subprocess.run([sys.executable, str(ROOT/'scripts/show_events.py'), '--device', 'esp32-s3-01', '--last', '300'], capture_output=True, text=True, check=True, cwd=ROOT)
    return [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]

def main():
    if '--execute' not in sys.argv:
        print('Dry run: use --execute to send four bounded OFF/invalid/expired requests to the physical lab board.')
        return
    recent = events()
    now = time.time()
    heartbeats = [e for e in recent if e.get('event_type') == 'heartbeat' and e.get('payload', {}).get('status') == 'ONLINE' and 0 <= now-datetime.fromisoformat(e['collected_at'].replace('Z','+00:00')).timestamp() < 20]
    if not heartbeats:
        raise SystemExit('No fresh board heartbeat; no commands sent.')
    hb = heartbeats[-1]
    device_time = datetime.fromisoformat(hb['device_timestamp'].replace('Z','+00:00')).timestamp()
    collected = datetime.fromisoformat(hb['collected_at'].replace('Z','+00:00')).timestamp()
    if abs(collected-device_time) > 4:
        raise SystemExit('Board timestamp discrepancy too large; no commands sent.')
    boot = hb['device_metadata']['boot_id']
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='command-gateway', protocol=mqtt.MQTTv5)
    credentials = json.loads((ROOT/'infrastructure/secrets/credentials.json').read_text())
    client.username_pw_set('command-gateway', credentials['command-gateway'])
    connected = queue.Queue()
    client.on_connect = lambda c,u,f,r,p: connected.put(r.value)
    reports = []
    evidence = []
    stopped = False
    try:
        subprocess.run(['docker','stop',GATEWAY],check=True,capture_output=True)
        stopped = True
        client.connect('127.0.0.1',1884)
        client.loop_start()
        if connected.get(timeout=8) != 0:
            raise RuntimeError('Test MQTT authentication failed')
        base = dict(command_id=uuid.uuid4().hex, boot_id=boot, actor_id='node-red', action='set_fan',fan=1,on=False,issued_at_epoch=int(time.time()),ttl_seconds=15)
        cases = [
            ('valid_off',base,'command_executed'),
            ('duplicate_off',base,'command_duplicate'),
            ('invalid_value',dict(base,command_id=uuid.uuid4().hex,on='off'),'command_rejected'),
            ('expired_off',dict(base,command_id=uuid.uuid4().hex,issued_at_epoch=int(time.time())-120),'command_rejected'),
        ]
        for name, command, expected in cases:
            before = {e['event_id'] for e in events()}
            if name != 'expired_off':
                command['issued_at_epoch'] = int(time.time())
            result = client.publish('lab/devices/esp32-s3-01/commands',json.dumps(command),qos=1,retain=False)
            result.wait_for_publish(timeout=5)
            if not result.is_published():
                raise RuntimeError('No broker publish acknowledgement')
            observed=[]
            deadline=time.monotonic()+12
            while time.monotonic()<deadline:
                observed=[e for e in events() if e['event_id'] not in before and e.get('device_metadata',{}).get('boot_id')==boot and e.get('device_source')=='mqtt']
                matches=[e for e in observed if e.get('event_type')==expected and (expected=='command_rejected' or e.get('correlation_id')==command['command_id'])]
                if matches:break
                time.sleep(1)
            passed=bool(matches)
            if name!='valid_off' and any(e.get('event_type') in ('command_executed','fan_control') for e in observed):passed=False
            report={'case':name,'passed':passed,'expected':expected,'command_id':command['command_id'],'observed_types':[e.get('event_type') for e in observed], 'correlation_basis':'exact_command_id' if expected!='command_rejected' else 'isolated_sequential_window_same_boot_no_command_id_in_rejection'}
            reports.append(report)
            evidence.extend(observed)
            print(json.dumps(report),flush=True)
            if not passed:break
    finally:
        client.disconnect()
        client.loop_stop()
        if stopped:
            subprocess.run(['docker','start',GATEWAY],check=True,capture_output=True)
            print('Gateway restored.',flush=True)
        out=ROOT/'docs/examples'
        (out/'phase-4-negative-results.json').write_text(json.dumps({'observed_at':datetime.now(timezone.utc).isoformat(),'boot_id':boot,'results':reports},indent=2)+'\n')
        (out/'phase-4-negative-events.ndjson').write_text(''.join(json.dumps(e)+'\n' for e in evidence))
    if len(reports)!=4 or not all(r['passed'] for r in reports):raise SystemExit(1)

if __name__=='__main__':
    main()
