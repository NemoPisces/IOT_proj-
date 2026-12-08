"""Bounded scenarios with a separate, explicit operator-approved response command."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scenario-runner'))
from scenarios.core import REGISTRY, Run
from scenarios.services import readiness
from scenarios.sc01 import execute


def export(run):
    run.report()
    allowed={'run.json','readiness.json','baseline.json','authentication.json','denied_publish.json',
        'collector.json','wazuh.json','device_observation.json','incident.json',
        'response_proposal.json','ai_analysis.json','postcheck.json','source_logs.json',
        'response_verification.json','REPORT.md','events.ndjson'}
    files=[path for path in run.folder.iterdir() if path.is_file() and not path.is_symlink()
           and path.name in allowed]
    manifest={path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    target=run.folder/'evidence.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as archive:
        for path in files: archive.write(path,path.name)
        archive.writestr('checksums.json',json.dumps(manifest,indent=2))
    return target


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('status','start','stop','report','export','respond'))
    parser.add_argument('scenario',choices=tuple(REGISTRY),default='SC01',nargs='?')
    parser.add_argument('--run')
    parser.add_argument('--ai',choices=('auto','fallback'),default='auto')
    parser.add_argument('--step-mode',action='store_true',help='Pause for dashboard stage controls')
    parser.add_argument('--operator')
    parser.add_argument('--approve-temporary-containment-and-restore',action='store_true')
    args=parser.parse_args()
    if args.action=='status':
        result=readiness() if args.scenario=='SC01' else {'scenario_id':args.scenario,'status':'NOT_READY','reason':'not_implemented'}
        print(json.dumps(result,indent=2)); return
    if args.scenario!='SC01': parser.error('Only SC01 is implemented; other phases not started')
    if args.action=='start':
        if args.run: parser.error('start creates a new run ID')
        run=execute(args.ai,step_mode=args.step_mode)
        print(json.dumps({'run_id':run.id,'state':run.data['state'],'result':run.data['result'],
            'incident_id':run.data['incident_id'],'report':str(run.folder/'REPORT.md')},indent=2))
        return 1 if run.data['result']=='FAIL' else 0
    if not args.run: parser.error('--run required')
    run=Run(args.run)
    if args.action=='respond':
        if not args.operator or not args.approve_temporary_containment_and_restore:
            parser.error('Explicit operator approval for BOTH containment and immediate restore is required')
        from scenarios.core import exclusive_run
        from scenarios.response import approved_response
        with exclusive_run(): run=approved_response(run,args.operator)
        print(json.dumps({'run_id':run.id,'state':run.data['state'],'result':run.data['result']}))
        return 0 if run.data['result']=='PASS' else 1
    elif args.action=='stop':
        (run.folder/'STOP_REQUESTED').touch(); print('Stop requested; existing MQTT probe may finish within its bounded timeout.')
    elif args.action=='export': print(export(run))
    else:
        run.report(); print(json.dumps(run.data,indent=2))


if __name__=='__main__': sys.exit(main())
