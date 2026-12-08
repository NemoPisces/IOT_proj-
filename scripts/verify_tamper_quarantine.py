"""MQTT v5 policy probe: no valid actuator command or sensor reading is sent."""
import ast
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
PROBE=r'''
import sys,json,threading,time,uuid
import paho.mqtt.client as mqtt
cfg=json.load(sys.stdin);ready=threading.Event();acked=threading.Event();suback=threading.Event();delivered=threading.Event();pubready=threading.Event();out={};marker=uuid.uuid4().hex
def conn(c,u,f,r,p):out['connect_reason']=r.value;ready.set()
def published(c,u,m,r,p):out['device_publish_reason']=r.value;acked.set()
def subscribed(c,u,m,reasons,p):out['subscribe_ack']=[r.value for r in reasons];suback.set()
def message(c,u,m):
 if m.payload.decode()==marker:delivered.set()
c=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id='tamper-device-probe',protocol=mqtt.MQTTv5)
c.username_pw_set(cfg['user'],cfg['password']);c.on_connect=conn;c.on_publish=published;c.on_subscribe=subscribed;c.on_message=message
g=None
try:
 c.connect('mosquitto',1883,keepalive=10);c.loop_start()
 if not ready.wait(8):raise ValueError('device_connack_timeout')
 if out['connect_reason']!=0:raise ValueError('device_auth_rejected')
 c.publish('lab/devices/esp32-s3-01/telemetry',json.dumps({'lab_verification_probe':True,'run_id':cfg['run_id']}),qos=1)
 if not acked.wait(5):raise ValueError('device_puback_timeout')
 c.subscribe('lab/devices/esp32-s3-01/commands',qos=1)
 if not suback.wait(5):raise ValueError('device_suback_timeout')
 g=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id='tamper-gateway-probe',protocol=mqtt.MQTTv5)
 g.username_pw_set('command-gateway',cfg['gateway_password'])
 g.on_connect=lambda c,u,f,r,p:(out.update(gateway_connect_reason=r.value),pubready.set())
 g.on_publish=lambda c,u,m,r,p:out.update(gateway_publish_reason=r.value)
 g.connect('mosquitto',1883,keepalive=10);g.loop_start()
 if not pubready.wait(5):raise ValueError('gateway_connack_timeout')
 g.publish('lab/devices/esp32-s3-01/commands',marker,qos=1).wait_for_publish(5)
 out['command_marker_received']=delivered.wait(3)
except Exception as exc:out['error']=str(exc)
finally:
 if g:g.disconnect();g.loop_stop()
 c.disconnect();c.loop_stop()
print(json.dumps(out))
'''


def verify(run):
    run=Path(run);cfg={}
    for node in ast.parse((ROOT/'esp32/config.py').read_text()).body:
        if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name):
            try:cfg[node.targets[0].id]=ast.literal_eval(node.value)
            except (ValueError,TypeError):pass
    args={'user':cfg['MQTT_USERNAME'],'password':cfg['MQTT_PASSWORD'],
        'gateway_password':(ROOT/'infrastructure/secrets/gateway_password').read_text().strip(),
        'run_id':run.name}
    proc=subprocess.run(['docker','exec','-i','hybrid-iot-security-collector-1','python','-c',PROBE],
        input=json.dumps(args).encode(),capture_output=True,timeout=40)
    if proc.returncode:raise RuntimeError('probe_runtime_failed')
    result=json.loads(proc.stdout)
    result['probe_source']='collector_network_mqtt_v5_using_device_identity'
    result['probe_payload_is_not_an_actuator_command']=True
    result['verified']=('error' not in result and result.get('device_publish_reason')==135
        and result.get('gateway_connect_reason')==0 and result.get('gateway_publish_reason')==0
        and result.get('command_marker_received') is False)
    (run/'mqtt-containment-verification.json').write_text(json.dumps(result,indent=2))
    return result


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--run',type=Path,required=True);a=p.parse_args()
    result=verify(a.run);print(json.dumps(result))
    raise SystemExit(0 if result['verified'] else 1)
