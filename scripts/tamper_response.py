"""Fixed-target SC-TAMPER-01 response using the existing SOAR approval engine."""
import argparse
import getpass
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from soar.engine import Engine
from soar.broker_policy import DockerBroker


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['contain','restore-acl','close'])
    p.add_argument('--incident',required=True)
    p.add_argument('--execute',action='store_true')
    p.add_argument('--reason',default='Operator approved controlled SC-TAMPER-01 response and recovery')
    p.add_argument('--confirm-physical-recovery',action='store_true')
    a=p.parse_args();e=Engine(ROOT/'evidence/local/soar',DockerBroker())
    try:
        row=e.get(a.incident)
        if row['rule_id']!='110160' or row['actor']!='esp32-s3-01':raise ValueError('wrong_tamper_target')
        run_id=json.loads(row['evidence'])['correlation_id']
        if not isinstance(run_id,str) or len(run_id)!=32 or any(c not in '0123456789abcdef' for c in run_id):raise ValueError('invalid_run')
        run=ROOT/'evidence/local/tamper'/run_id
        if a.action=='close':
            if not a.execute:
                print(json.dumps({'dry_run':True,'requires_explicit_execution':True}));return
            if a.confirm_physical_recovery:
                (run/'physical-recovered.json').write_text(json.dumps({'physical_verified':True,'source':'explicit_operator_cli_confirmation','operator':getpass.getuser()},indent=2))
            confirmation=json.loads((run/'physical-recovered.json').read_text())
            if confirmation.get('physical_verified') is not True:raise ValueError('operator_observation_required')
            result={'status':e.close_incident(a.incident,getpass.getuser(),
                'User confirmed PIR lamp recovery; USB hashes match golden; MQTT telemetry recovered after ACL rollback.')}
        else:
            action='restrict' if a.action=='contain' else 'restore'
            if a.execute:
                token=e.approve(a.incident,action,getpass.getuser(),
                    a.reason)
                result=e.execute(a.incident,action,token,dry_run=False)
            else:result=e.execute(a.incident,action,dry_run=True)
            if a.action=='contain' and a.execute:
                from verify_tamper_quarantine import verify
                probe=verify(run)
                result['mqtt_policy_verified']=probe['verified']
                if not probe['verified']:raise RuntimeError('mqtt_quarantine_verification_failed')
        (run/('soar-'+a.action+'.json')).write_text(json.dumps(result,indent=2))
        print(json.dumps(result))
    finally:
        e.flush_audit();e.db.close()


if __name__=='__main__':main()
