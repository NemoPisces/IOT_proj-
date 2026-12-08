"""Detect a stale sensor netns after broker restart; optionally restart only the sensor."""
import argparse
import json
import subprocess

BROKER='hybrid-iot-security-mosquitto-1'
SENSOR='hybrid-iot-sensor-suricata-1'


def run(*args):
    result=subprocess.run(['docker',*args],capture_output=True,text=True,timeout=30,check=True)
    return result.stdout.strip()


def check(repair=False):
    broker,sensor=json.loads(run('inspect',BROKER,SENSOR))
    for item,project,service in [(broker,'hybrid-iot-security','mosquitto'),(sensor,'hybrid-iot-sensor','suricata')]:
        labels=item['Config'].get('Labels',{})
        if not item['State']['Running'] or labels.get('com.docker.compose.project')!=project or labels.get('com.docker.compose.service')!=service:
            raise ValueError('unexpected_service_identity_or_state')
    if sensor['HostConfig']['NetworkMode']!='container:'+broker['Id']:
        raise ValueError('sensor_config_points_to_different_broker; rerun_full_compose')
    current=run('exec',BROKER,'readlink','/proc/1/ns/net')
    before=run('exec',SENSOR,'readlink','/proc/1/ns/net')
    restarted=False
    if current!=before and repair:
        run('restart',SENSOR);restarted=True
    after=run('exec',SENSOR,'readlink','/proc/1/ns/net')
    return {'broker_namespace':current,'sensor_namespace_before':before,'sensor_namespace':after,
        'sensor_restarted':restarted,'matches':current==after}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--repair',action='store_true')
    report=check(parser.parse_args().repair);print(json.dumps(report))
    raise SystemExit(0 if report['matches'] else 1)
