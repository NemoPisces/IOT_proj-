"""Existing local services, constrained probes and read-only evidence access."""
from datetime import datetime,timezone
import json
from pathlib import Path
import queue
import ssl
import subprocess
import sys
import time
import urllib.request

import paho.mqtt.client as mqtt
from .core import ROOT

sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'scripts'))
from soar.broker_policy import DockerBroker,digest
from verify_wazuh_live import index_query

TEST_ACTOR='lab-denied-test'
CONTROL_ACTOR='lab-rate-test'
INVALID_USER='sc01-invalid-lab'
INVALID_PASSWORD='SC01_FIXED_INVALID_NOT_A_REAL_PASSWORD'
TARGET_TOPIC='lab/devices/plug-01/commands'
CONTROL_TOPIC='lab/requests/lab-rate-test/plug-01'


def command(args,timeout=20):
    result=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if result.returncode: raise RuntimeError('local_read_failed')
    return result.stdout


def credentials():
    return json.loads((ROOT/'infrastructure/secrets/credentials.json').read_text())


def probe(user,password,payload=None,topic=None):
    # No host/port supplied by a payload, CLI argument or model.
    if user not in (TEST_ACTOR,CONTROL_ACTOR,INVALID_USER): raise ValueError('identity_not_allowlisted')
    if topic is not None and topic not in (TARGET_TOPIC,CONTROL_TOPIC,'lab/test/lab-denied-test/events'):
        raise ValueError('topic_not_allowlisted')
    replies=queue.Queue(); client=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
        client_id='scenario-test-'+str(time.time_ns()),protocol=mqtt.MQTTv5,reconnect_on_failure=False)
    client.connect_timeout=3
    client.username_pw_set(user,password)
    client.on_connect=lambda c,u,f,r,p:replies.put(('connect',r.value,None))
    client.on_publish=lambda c,u,mid,r,p:replies.put(('publish',r.value,mid))
    started=time.monotonic()
    try:
        client.connect('127.0.0.1',1884,20); client.loop_start()
        kind,code,_=replies.get(timeout=4)
        result={'connack':code,'puback':None,'packet_id':None,'latency_ms':round((time.monotonic()-started)*1000,2)}
        if code==0 and payload is not None:
            info=client.publish(topic,payload,qos=1,retain=False)
            kind,code,mid=replies.get(timeout=4)
            if kind!='publish' or mid!=info.mid: raise RuntimeError('unexpected_mqtt_ack')
            result.update(puback=code,packet_id=mid,latency_ms=round((time.monotonic()-started)*1000,2))
        return result
    finally:
        client.disconnect(); client.loop_stop()


def device_events(device='plug-01',limit=100):
    if device not in ('plug-01','esp32-s3-01'): raise ValueError('device_not_allowlisted')
    if not isinstance(limit,int) or not 1<=limit<=500: raise ValueError('invalid_event_limit')
    text=command(['docker','exec','hybrid-iot-security-collector-1','python','-m',
                  'collector.inspect_events','--device',device,'--last',str(limit)])
    return [json.loads(line) for line in text.splitlines() if line]


def alerts(since):
    creds=json.loads((ROOT/'infrastructure/wazuh/local/credentials.json').read_text())
    result=index_query(creds,since,rule_ids=['110101','110102'])
    total=result['hits']['total']
    if total['relation']!='eq' or total['value']>100: raise RuntimeError('alert_window_too_large')
    return result['hits']['hits']


def readiness():
    checks={}
    try:
        backend=DockerBroker(); container,acl=backend.read()
        lines=acl.splitlines(); start=lines.index('user '+TEST_ACTOR)+1
        end=next((i for i in range(start,len(lines)) if lines[i].startswith('user ')),len(lines))
        directives=[line.strip() for line in lines[start:end] if line.strip() and not line.lstrip().startswith('#')]
        safe=directives==['topic write lab/test/lab-denied-test/events']
        published=json.loads(command(['docker','inspect',container,'--format','{{json .NetworkSettings.Ports}}']))
        loopback=any(p.get('HostIp')=='127.0.0.1' and p.get('HostPort')=='1884' for p in (published.get('1883/tcp') or []))
        checks['broker']={'status':'READY' if safe and loopback else 'NOT_READY',
            'scope':'loopback_authenticated_acl','acl_sha256':digest(acl)}
    except Exception: checks['broker']={'status':'NOT_READY','reason':'broker_or_expected_test_acl_unavailable'}
    try:
        members=credentials()
        checks['test_identities']={'status':'READY' if TEST_ACTOR in members and CONTROL_ACTOR in members and INVALID_USER not in members else 'NOT_READY'}
    except Exception: checks['test_identities']={'status':'NOT_READY'}
    try:
        events=device_events()
        latest=next((event for event in reversed(events) if event.get('event_type')=='telemetry' and event.get('validation_status')=='valid' and not event.get('mqtt_retained') and event.get('simulated') is True),None)
        age=time.time()-datetime.fromisoformat(latest['collected_at'].replace('Z','+00:00')).timestamp() if latest else 1e9
        checks['simulator_collector']={'status':'READY' if -5<=age<=25 else 'NOT_READY','latest_event_age_seconds':round(age,2)}
    except Exception: checks['simulator_collector']={'status':'NOT_READY'}
    try:
        alerts(datetime.now(timezone.utc).isoformat())
        checks['wazuh']={'status':'READY','scope':'verified_tls_indexer_read'}
    except Exception: checks['wazuh']={'status':'NOT_READY'}
    try:
        with urllib.request.urlopen('http://127.0.0.1:11434/api/tags',timeout=3) as response:
            models=json.load(response).get('models',[])
        checks['ai']={'status':'READY' if any(m.get('name')=='qwen3:1.7b' for m in models) else 'NOT_READY',
                      'fallback_available':True}
    except Exception: checks['ai']={'status':'NOT_READY','fallback_available':True}
    try: status=command(['docker','inspect','hybrid-iot-sensor-suricata-1','--format','{{.State.Status}}']).strip()
    except Exception: status='unavailable'
    checks['suricata']={'status':'READY' if status=='running' else 'NOT_READY','required_for_sc01':False}
    checks['dashboard']={'status':'NOT_READY','reason':'unified_demo_dashboard_not_implemented'}
    checks['tls_lan']={'status':'NOT_READY','reason':'old_lan_bind_requires_separate_verification_or_approval'}
    return {'scenario_id':'SC01','status':'READY' if all(checks[key]['status']=='READY' for key in
        ('broker','test_identities','simulator_collector','wazuh')) else 'NOT_READY','checks':checks}
