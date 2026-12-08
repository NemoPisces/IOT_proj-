"""Opt-in real Mosquitto test, isolated from the project broker and hardware."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import subprocess
import time
import uuid

import paho.mqtt.client as mqtt
import pytest

from soar.broker_policy import DockerBroker
from soar.engine import Engine

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(os.environ.get('SOAR_SANDBOX_TEST') != '1', reason='Explicit sandbox opt-in required')


def docker(*args, check=True):
    return subprocess.run(['docker', *args], capture_output=True, text=True, timeout=30, check=check)


def connect(user, password):
    ready, codes = queue.Queue(), queue.Queue()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id='sandbox-'+user, protocol=mqtt.MQTTv5)
    client.username_pw_set(user, password)
    client.on_connect = lambda c,u,f,r,p: ready.put(r.value)
    client.on_publish = lambda c,u,m,r,p: codes.put(r.value)
    deadline = time.monotonic()+10
    while True:
        try:
            client.connect('127.0.0.1', 1885, 20)
            break
        except OSError:
            if time.monotonic() > deadline: raise
            time.sleep(.2)
    client.loop_start()
    assert ready.get(timeout=5) == 0
    return client, codes


def publish(client, codes, topic):
    client.publish(topic, 'SOAR_SANDBOX_PROBE', qos=1, retain=False)
    return codes.get(timeout=5)


def test_real_existing_session_restriction_and_approved_restore():
    # Refuse to touch any pre-existing container using this reserved test name.
    assert not docker('ps','-aq','--filter','name=^/hybrid-iot-soar-testbroker$').stdout.strip()
    folder = ROOT/'evidence/local/phase7'/('sandbox-'+uuid.uuid4().hex)
    folder.mkdir(parents=True)
    config = folder/'config'
    config.mkdir()
    (config/'acl').write_text('user lab-denied-test\ntopic write lab/test/lab-denied-test/events\n\nuser healthcheck\ntopic write lab/healthcheck\n')
    entries = (ROOT/'infrastructure/secrets/password_file').read_text().splitlines()
    selected = [line for line in entries if line.split(':',1)[0] in ('lab-denied-test','healthcheck')]
    assert len(selected) == 2
    (config/'password_file').write_text('\n'.join(selected)+'\n')
    (config/'mosquitto.conf').write_text('listener 1883\nallow_anonymous false\nuse_username_as_clientid true\npassword_file /tmp/broker-auth/password_file\nacl_file /tmp/broker-auth/acl\nlog_dest stdout\n')
    network = 'hybrid-iot-soar-test-'+uuid.uuid4().hex[:10]
    container = None
    clients = []
    engine = None
    # Separate bridge, localhost-only published port. Docker Desktop did not
    # forward the published port from an internal-only bridge in this lab.
    docker('network','create',network)
    try:
        container = docker('run','-d','--name','hybrid-iot-soar-testbroker',
            '--label','hybrid-iot.soar-sandbox=true','--network',network,
            '-p','127.0.0.1:1885:1883','--user','1883:1883','--read-only',
            '--cap-drop','ALL','--security-opt','no-new-privileges:true',
            '--tmpfs','/tmp','--tmpfs','/mosquitto/log:mode=1777',
            '--mount',f'type=bind,source={config},target=/mosquitto/config,readonly',
            '--mount',f'type=bind,source={config / "password_file"},target=/run/secrets/password_file,readonly',
            '--mount',f'type=bind,source={ROOT / "infrastructure/mosquitto/broker.sh"},target=/opt/broker.sh,readonly',
            '--entrypoint','/bin/sh','eclipse-mosquitto:2.0.22','/opt/broker.sh').stdout.strip()
        credentials = json.loads((ROOT/'infrastructure/secrets/credentials.json').read_text())
        bad, bad_codes = connect('lab-denied-test', credentials['lab-denied-test'])
        clients.append(bad)
        normal, normal_codes = connect('healthcheck', credentials['healthcheck'])
        clients.append(normal)
        topic = 'lab/test/lab-denied-test/events'
        baseline = publish(bad,bad_codes,topic)
        assert baseline in (0,16)
        engine = Engine(folder/'state', DockerBroker(sandbox=True))
        hit = {'_index':'wazuh-alerts-sandbox-fixture','_id':uuid.uuid4().hex,'_source':{
            'timestamp':datetime.now(timezone.utc).isoformat(),'rule':{'id':'110101'},
            'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/iot/events.ndjson',
            'data':{'source':'mosquitto','event_type':'mqtt_publish_denied','identity_basis':'local_broker_log',
                'payload':{'actor_id':'lab-denied-test','identity_basis':'broker_username_as_clientid'}}}}
        iid = engine.ingest(hit)
        assert engine.execute(iid)['dry_run']
        # Synthetic analyst approval belongs exclusively to this isolated test.
        token = engine.approve(iid,'restrict','sandbox-fixture','Approved isolated sandbox test')
        engine.execute(iid,token=token,dry_run=False)
        time.sleep(.4)
        denied = publish(bad,bad_codes,topic)
        healthy = publish(normal,normal_codes,'lab/healthcheck')
        assert bad.is_connected() and denied == 135 and healthy in (0,16)
        assert engine.execute(iid,token=token,dry_run=False)['idempotent']
        restore = engine.approve(iid,'restore','sandbox-fixture','Approved isolated sandbox rollback')
        engine.execute(iid,'restore',restore,dry_run=False)
        time.sleep(.4)
        restored = publish(bad,bad_codes,topic)
        assert restored in (0,16)
        engine.close_incident(iid,'sandbox-fixture','MQTT existing session permitted after restore; normal client permitted during containment.')
        engine.flush_audit()
        (ROOT/'evidence/local/phase7/sandbox-results.json').write_text(json.dumps({
            'evidence_type':'isolated_real_broker_with_synthetic_alert_and_approval',
            'main_broker_modified':False,'baseline_puback':baseline,'existing_session_denied_puback':denied,
            'normal_client_puback':healthy,'restored_puback':restored,'replayed_execution_idempotent':True,
            'evidence_directory':str(folder)},indent=2))
    finally:
        for client in clients:
            client.disconnect()
            client.loop_stop()
        if engine:
            engine.db.close()
        if container:
            logs = docker('logs',container,check=False)
            (folder/'broker-console.txt').write_text(logs.stdout+logs.stderr,encoding='utf-8')
            docker('rm','-f',container)
        docker('network','rm',network)
