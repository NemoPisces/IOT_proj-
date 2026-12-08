"""Two single-request steps for the owner's isolated Gateway escalation lab."""
import argparse
import json
from pathlib import Path
import queue
import socket
import ssl
import sys
import uuid

HERE = Path(__file__).resolve().parent


def request_for(step, request_id):
    if step == 'direct':
        return ('lab/devices/esp32-s3-01/commands',
                {'command_id': request_id, 'action': 'set_light_mode', 'mode': 'auto'})
    return ('lab/requests/physical01-tester/esp32-s3-01',
            {'request_id': request_id, 'action': 'set_light_mode', 'mode': 'auto'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=['direct', 'gateway'])
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    if not sys.platform.startswith('linux'):
        parser.error('Run on the lab Kali VM only')
    rid = 'sc1-' + uuid.uuid4().hex
    topic, payload = request_for(args.step, rid)
    print(json.dumps({'step': args.step, 'request_id': rid, 'topic': topic,
                      'execute': args.execute}), flush=True)
    if not args.execute:
        return
    import paho.mqtt.client as mqtt
    config = json.loads((HERE / 'config.private.json').read_text())
    if socket.gethostbyname('iot-broker.lab') != config['host_ip']:
        parser.error('Set /etc/hosts: 10.217.38.2 iot-broker.lab')
    ready, acks = queue.Queue(), queue.Queue()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                         client_id=config['username'], protocol=mqtt.MQTTv5)
    client.username_pw_set(config['username'], config['password'])
    client.tls_set_context(ssl.create_default_context(cafile=str(HERE / 'ca.pem')))
    client.on_connect = lambda c, u, f, r, p: ready.put(r.value)
    client.on_publish = lambda c, u, m, r, p: acks.put((m, r.value))
    client.connect('iot-broker.lab', 8883, 20)
    client.loop_start()
    try:
        if ready.get(timeout=10) != 0:
            raise RuntimeError('MQTT authentication rejected')
        info = client.publish(topic, json.dumps(payload), qos=1, retain=False)
        if info.rc != 0:
            raise RuntimeError('Publish was not enqueued')
        mid, code = acks.get(timeout=10)
        if mid != info.mid:
            raise RuntimeError('Unexpected acknowledgement')
        print(json.dumps({'request_id': rid, 'puback': code}), flush=True)
        expected = 135 if args.step == 'direct' else 0
        if code != expected:
            raise RuntimeError('Unexpected broker result; stop and review ACL')
        print('DIRECT BLOCKED BY BROKER' if args.step == 'direct' else
              'REQUEST ACCEPTED BY BROKER. Check Gateway/board logs, then walk past PIR. Physical execution is not yet confirmed.')
    finally:
        client.disconnect()
        client.loop_stop()


if __name__ == '__main__':
    main()
