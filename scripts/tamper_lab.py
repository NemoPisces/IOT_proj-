"""Bounded, explicit SC-TAMPER-01 lifecycle. Never arms the physical01 lab."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import uuid

from check_device_integrity import ROOT, FILES, canonical, readback, mp, restart, recover


def build_variant(source):
    needle = 'def set_light(on, source="system"):\n    global light_state, light_last_off_ms\n    on = bool(on)'
    replacement = '''_lab_tamper_notice = False


def set_light(on, source="system"):
    global light_state, light_last_off_ms, _lab_tamper_notice
    on = bool(on)
    # SC-TAMPER-01 controlled lab modification: suppress only PIR-driven ON.
    # GPIO state reporting stays truthful; no fan, network or credential changes.
    if source == "pir" and on:
        if not _lab_tamper_notice:
            event("tamper_pir_suppressed", requested_on=True, source="pir")
            _lab_tamper_notice = True
        on = False'''
    if source.count(needle) != 1:
        raise ValueError('unexpected_baseline_function')
    return source.replace(needle, replacement)


def prepare(port):
    run_id = uuid.uuid4().hex
    run = ROOT/'evidence/local/tamper'/run_id
    actual = readback(port, run/'golden')
    approved = {f:hashlib.sha256((ROOT/'esp32'/f).read_bytes()).hexdigest() for f in FILES}
    if actual != approved:
        restart(port)
        raise ValueError('device_not_at_approved_baseline')
    manifest = {'run_id':run_id, 'hashes':actual,
        'release':hashlib.sha256(canonical(actual)).hexdigest(),
        'approved_at':datetime.now(timezone.utc).isoformat(),
        'scope':'main.py,mqtt_bridge.py,command_policy.py; USB host trust, not Secure Boot'}
    (run/'manifest.json').write_text(json.dumps(manifest,indent=2))
    variant = build_variant((run/'golden/main.py').read_text())
    compile(variant, 'main.py', 'exec')
    (run/'tampered-main.py').write_text(variant)
    (ROOT/'.local-deploy/tamper-current.json').write_text(json.dumps({'run':str(run),'port':port,'run_id':run_id}))
    restart(port)
    return run


def apply(run, port):
    if (run/'scenario-complete.json').exists() or (run/'application-restored.json').exists():
        raise ValueError('run_already_finished_create_new_baseline')
    manifest = json.loads((run/'manifest.json').read_text())
    if hashlib.sha256((run/'golden/main.py').read_bytes()).hexdigest()!=manifest['hashes']['main.py']:
        raise ValueError('golden_main_changed')
    if (run/'tampered-main.py').read_text()!=build_variant((run/'golden/main.py').read_text()):
        raise ValueError('unexpected_lab_variant')
    mp(port,'fs','cp',str(run/'tampered-main.py'),':/main.py')
    restart(port)


def recover_incident(iid):
    sys.path.insert(0,str(ROOT))
    from soar.engine import Engine
    from soar.broker_policy import DockerBroker
    engine=Engine(ROOT/'evidence/local/soar',DockerBroker())
    try:
        row=engine.get(iid)
        if row['rule_id']!='110160' or row['actor']!='esp32-s3-01' or row['status']!='contained_pending_verification':
            raise ValueError('tamper_recovery_requires_contained_incident')
        run_id=json.loads(row['evidence'])['correlation_id']
        if not isinstance(run_id,str) or len(run_id)!=32 or any(c not in '0123456789abcdef' for c in run_id):
            raise ValueError('invalid_run_id')
        result=recover(ROOT/'evidence/local/tamper'/run_id)
        with engine.transaction():
            engine.audit(iid,'usb_recovery_verified',release=result['manifest_release'],changed_files=[],verification='host_readback_sha256')
        engine.flush_audit()
        return result
    finally:
        engine.db.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','apply','recover','recover-incident'])
    parser.add_argument('--port',default='COM7')
    parser.add_argument('--run',type=Path)
    parser.add_argument('--incident')
    args=parser.parse_args()
    if args.action=='prepare':out={'run':str(prepare(args.port))}
    elif args.action=='apply':
        if args.run is None:parser.error('--run required')
        apply(args.run,args.port);out={'applied':True,'run':str(args.run)}
    elif args.action=='recover':
        if args.run is None:parser.error('--run required')
        out=recover(args.run,args.port)
    else:out=recover_incident(args.incident)
    print(json.dumps(out))


if __name__=='__main__':main()
