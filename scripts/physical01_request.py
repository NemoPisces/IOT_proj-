"""Build exactly one lab request from a recent device state. Never connects to MQTT."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import time
import uuid


def build(state,action,lease=60,now=None):
    now=int(time.time()) if now is None else now
    if (not isinstance(state,dict) or state.get('device_id')!='esp32-s3-01'
        or state.get('simulated') is not False or state.get('event_type')!='state'):
        raise ValueError('physical_device_state_required')
    timestamp=state.get('device_timestamp')
    parsed=datetime.fromisoformat(timestamp.replace('Z','+00:00')) if isinstance(timestamp,str) else None
    if parsed is None or parsed.tzinfo is None or not -5<=now-parsed.timestamp()<=30:
        raise ValueError('fresh_device_state_required')
    status=state.get('payload',{}).get('physical01',{})
    if not status.get('lab_armed') or status.get('recovery_fault'):
        raise ValueError('local_admin_arm_required')
    session=status.get('session_id');boot=state.get('boot_id')
    if not isinstance(session,str) or len(session)!=32 or not isinstance(boot,str) or not boot:
        raise ValueError('invalid_session_or_boot')
    if action not in ('invert_near_far','restore_baseline','suppress_light'):raise ValueError('unsupported_action')
    if action=='invert_near_far' and (status.get('mapping_state')!='BASELINE' or status.get('inversion_used')):
        raise ValueError('inversion_already_used')
    if action=='suppress_light' and status.get('light_suppressed'):
        raise ValueError('suppress_already_used')
    result={'scenario_id':'SC-PHYSICAL-01','session_id':session,'boot_id':boot,
        'request_id':uuid.uuid4().hex,'issued_at_epoch':now,'ttl_seconds':30,'action':action}
    if action=='invert_near_far':
        if type(lease) is not int or not 10<=lease<=60:raise ValueError('invalid_lease')
        result['lease_seconds']=lease
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--action',choices=('invert_near_far','restore_baseline','suppress_light'),required=True)
    parser.add_argument('--lease',type=int,default=60)
    args=parser.parse_args()
    if args.state.stat().st_size>32768:raise ValueError('state_file_too_large')
    request=build(json.loads(args.state.read_text(encoding='utf-8')),args.action,args.lease)
    args.output.write_text(json.dumps(request,indent=2),encoding='utf-8')
    print(json.dumps({'request_id':request['request_id'],'output':str(args.output),
        'mqtt_connected':False,'request_sent':False,'expires_in_seconds':30}))


if __name__=='__main__':main()
