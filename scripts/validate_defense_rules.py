"""Offline Wazuh logtest contracts; never writes an alert to the monitored inputs."""
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]


def main():
    base={'schema_version':1,'source':'command_gateway','identity_basis':'mqtt_acl_request_topic',
        'device_id':'esp32-s3-01','event_id':'offline-contract-only','correlation_id':'offline-contract',
        'collected_at':datetime.now(timezone.utc).isoformat()}
    cases=[]
    for kind,rule,level,reason in [('gateway_replay_rejected','110190',7,'duplicate'),
        ('gateway_request_rejected','110191',5,'expired_request'),
        ('command_forward_enqueued','110192',3,None),('gateway_connected','110193',3,None),
        ('gateway_forward_failed','110194',5,'mqtt_enqueue_failed')]:
        cases.append((kind,{**base,'event_type':kind,'payload':{'actor_id':'node-red','reason':reason}},rule,level))
    replay=cases[0][1]
    cases += [('pir_light_policy',{**base,'source':'soar','event_type':'light_policy_violation',
        'payload':{'device_id':'esp32-s3-01','policy_id':'offline-policy'}},'110200',9)]
    for kind,rule,level in [('light_auto_restored_verified','110201',3),
        ('light_physical_recovery_operator_confirmed','110202',3),('light_hold_retest_verified','110203',3),
        ('light_recovery_failed','110204',8),('light_recovery_approved','110205',3)]:
        cases.append((kind,{**base,'source':'soar','event_type':kind,
            'payload':{'approval_basis':'analyst_override'}},rule,level))
    cases += [('fixture_suppressed',{**replay,'test_fixture':True},'110195',0),
        ('spoofed_producer_not_replay',{**replay,'source':'device'},'110100',0),
        ('broker_acl_denial',{**base,'source':'mosquitto','identity_basis':'local_broker_log',
            'event_type':'mqtt_publish_denied','payload':{'actor_id':'lab-denied-test',
                'identity_basis':'broker_username_as_clientid','topic':'lab/requests/node-red/esp32-s3-01'}},'110101',7)]
    folder=ROOT/'.local-deploy/validation/defense';folder.mkdir(parents=True,exist_ok=True)
    results=[]
    for name,event,rule,level in cases:
        process=subprocess.run(['docker','exec','-i','hybrid-iot-siem-wazuh.manager-1',
            '/var/ossec/bin/wazuh-logtest','-U',f'{rule}:{level}:json'],
            input=json.dumps(event)+'\n',text=True,capture_output=True,timeout=20)
        (folder/(name+'-logtest.txt')).write_text(process.stdout+process.stderr,encoding='utf-8')
        results.append({'case':name,'expected_rule':rule,'passed':process.returncode==0,
            'mode':'offline_logtest_not_live_ingestion'})
    (folder/'wazuh-rule-contracts.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
    print(json.dumps(results,indent=2))
    return 0 if all(r['passed'] for r in results) else 1


if __name__=='__main__':raise SystemExit(main())
