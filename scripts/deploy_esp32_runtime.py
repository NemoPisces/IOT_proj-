"""Back up, stage, verify and install the approved MicroPython runtime over USB."""
import argparse
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import sys
import uuid

from mpremote.transport_serial import SerialTransport

ROOT=Path(__file__).resolve().parents[1]
FILES={'main.py','mqtt_bridge.py','command_policy.py','web_ui.py','config.py','ca.der','mqtt_as/__init__.py'}


def deploy(port,execute=False):
    bundle=ROOT/'deployment/thonny'
    manifest=json.loads((bundle/'MANIFEST.json').read_text())
    if set(manifest)!=FILES:raise ValueError('unexpected_runtime_manifest')
    for name in FILES:
        content=(bundle/name).read_bytes()
        if hashlib.sha256(content).hexdigest()!=manifest[name]:raise ValueError('runtime_checksum_mismatch')
        if name.endswith('.py'):compile(content,name,'exec')
    if not execute:return {'status':'validated_not_uploaded','file_count':len(FILES)}
    run=ROOT/'.local-deploy/device-backups'/(
        datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8])
    run.mkdir(parents=True,exist_ok=False)
    report={'status':'connecting','port':port,'file_count':len(FILES),'backup':str(run),'uploaded':False}
    def save():
        (run/'deployment.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    save();transport=None
    stage='/deploy_'+uuid.uuid4().hex[:12]
    try:
        transport=SerialTransport(port,timeout=5)
        transport.enter_raw_repl(soft_reset=False,timeout_overall=15)
        original={}
        for name in sorted(FILES):
            if transport.fs_exists('/'+name):
                content=transport.fs_readfile('/'+name)
                path=run/'before'/name;path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(content);original[name]=hashlib.sha256(content).hexdigest()
        report.update(status='backup_complete',original_sha256=original);save()
        for directory in [stage,stage+'/new',stage+'/old',stage+'/new/mqtt_as',stage+'/old/mqtt_as']:
            transport.fs_mkdir(directory)
        for name in sorted(FILES):
            remote=stage+'/new/'+name
            transport.fs_writefile(remote,(bundle/name).read_bytes())
            if transport.fs_hashfile(remote,'sha256').hex()!=manifest[name]:
                raise ValueError('staged_device_checksum_mismatch')
        report.update(status='staged_and_verified',remote_staging=stage);save()
        # Keep previous files on-device too. main.py is installed last.
        order=sorted(FILES,key=lambda name:(name=='main.py',name))
        code='import os\n'
        code+="try:\n os.mkdir('/mqtt_as')\nexcept OSError:\n pass\n"
        for name in order:
            if name in original:code+='os.rename('+repr('/'+name)+','+repr(stage+'/old/'+name)+')\n'
            code+='os.rename('+repr(stage+'/new/'+name)+','+repr('/'+name)+')\n'
        report['status']='committing';save()
        transport.exec(code)
        for name in FILES:
            if transport.fs_hashfile('/'+name,'sha256').hex()!=manifest[name]:
                raise ValueError('installed_device_checksum_mismatch')
        report.update(status='installed_and_verified',uploaded=True);save()
        # Valid UTC is needed by the existing TLS/TTL policy after a power cycle.
        now=datetime.now(timezone.utc)
        rtc=(now.year,now.month,now.day,now.weekday(),now.hour,now.minute,now.second,0)
        transport.exec('import machine; machine.RTC().datetime('+repr(rtc)+')')
        report['status']='reset_requested';save()
        transport.exec_raw_no_follow('import machine; machine.reset()')
        return report
    except Exception as exc:
        report.update(status='failed_requires_readback_before_retry',error_type=type(exc).__name__)
        save()
        raise
    finally:
        if transport is not None:transport.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port',default='COM7');p.add_argument('--execute',action='store_true');args=p.parse_args()
    try:print(json.dumps(deploy(args.port,args.execute),indent=2))
    except Exception as exc:
        # Transport exceptions can include source/config fragments. Never print them.
        print(json.dumps({'status':'upload_not_confirmed','error_type':type(exc).__name__}),file=sys.stderr)
        sys.exit(1)
