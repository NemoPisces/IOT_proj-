"""Approved lab auth/ACL deployment with snapshots, CAS checks and guarded rollback."""
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from soar.broker_policy import DockerBroker,digest
from prepare_physical01_acl import candidate
from provision_mqtt import restrict_directory

USERS=('physical01-tester','physical01-responder')
ACL=ROOT/'infrastructure/mosquitto/acl'
PASSWORDS=ROOT/'infrastructure/secrets/password_file'
LOCAL=ROOT/'infrastructure/secrets/physical01'
ACTIVE=ROOT/'evidence/local/physical01/active-deployment.json'


def sha(data):return hashlib.sha256(data).hexdigest()


def usernames(data):
    names=[]
    for line in data.decode().splitlines():
        if line:
            if ':' not in line:raise ValueError('invalid_password_record')
            names.append(line.split(':',1)[0])
    if len(names)!=len(set(names)):raise ValueError('duplicate_password_identity')
    return names


def append_hashes(original,additional):
    existing=usernames(original)
    if any(user in existing for user in USERS):raise ValueError('lab_identity_already_exists')
    if set(usernames(additional))!=set(USERS):raise ValueError('unexpected_new_identity')
    if not all(line.split(':',1)[1].startswith('$7$') for line in additional.decode().splitlines() if line):
        raise ValueError('new_passwords_not_hashed')
    return original+(b'' if original.endswith(b'\n') else b'\n')+additional


def docker(backend,args,data=None):
    return backend._run(args,data)


def runtime_read(backend,container,kind):
    if kind not in ('acl','password_file'):raise ValueError('invalid_runtime_file')
    return docker(backend,['exec',container,'cat','/tmp/broker-auth/'+kind]).encode()


def runtime_replace(backend,container,kind,expected,data):
    if kind not in ('acl','password_file'):raise ValueError('invalid_runtime_file')
    if backend.identity()!=container:raise RuntimeError('broker_recreated')
    # Constant script; only an allowlisted filename and validated digest are argv.
    command=('test "$(sha256sum /tmp/broker-auth/"$1" | cut -d " " -f1)" = "$2" || exit 42; '
        'umask 077; cat > /tmp/broker-auth/"$1".physical01-next && '
        'chmod 600 /tmp/broker-auth/"$1".physical01-next && '
        'mv /tmp/broker-auth/"$1".physical01-next /tmp/broker-auth/"$1"')
    docker(backend,['exec','-i',container,'/bin/sh','-c',command,'physical01',kind,expected],data)
    if runtime_read(backend,container,kind)!=data:raise RuntimeError('runtime_write_not_verified')


def reload_auth(backend,container):
    docker(backend,['exec',container,'/bin/sh','-c','kill -HUP "$(pidof mosquitto)"'])


def write_canonical(path,expected,data):
    if sha(path.read_bytes())!=expected:raise RuntimeError('canonical_changed_concurrently')
    # Preserve bind-mounted file identity; write/fsync before the final HUP.
    with path.open('wb') as stream:
        stream.write(data);stream.flush();os.fsync(stream.fileno())
    if path.read_bytes()!=data:raise RuntimeError('canonical_write_not_verified')


def rollback(record,backend):
    container=record['container']
    if backend.identity()!=container:raise RuntimeError('rollback_broker_identity_changed')
    folder=Path(record['backup_directory'])
    # Refuse to overwrite policy edits outside this deployment.
    for name,path in (('acl',ACL),('password_file',PASSWORDS)):
        expected={record['before'][name],record['after'][name]}
        if sha(path.read_bytes()) not in expected or sha(runtime_read(backend,container,name)) not in expected:
            raise RuntimeError('rollback_conflict_requires_reconciliation')
    for name,path in (('password_file',PASSWORDS),('acl',ACL)):
        original=(folder/(name+'.before')).read_bytes()
        current=runtime_read(backend,container,name)
        runtime_replace(backend,container,name,sha(current),original)
        write_canonical(path,sha(path.read_bytes()),original)
    reload_auth(backend,container)
    record['status']='ROLLED_BACK'
    ACTIVE.write_text(json.dumps(record,indent=2),encoding='utf-8')


def deploy():
    backend=DockerBroker();container=backend.identity()
    if ACTIVE.exists():
        record=json.loads(ACTIVE.read_text())
        if record['status']=='DEPLOYED':
            if record['container']!=container:raise RuntimeError('deployment_container_changed')
            for name,path in (('acl',ACL),('password_file',PASSWORDS)):
                if sha(path.read_bytes())!=record['after'][name] or sha(runtime_read(backend,container,name))!=record['after'][name]:
                    raise RuntimeError('deployment_drift_requires_review')
            print(json.dumps({'status':'DEPLOYED','idempotent':True,'accounts':list(USERS)}));return
        raise RuntimeError('existing_deployment_requires_review')
    if LOCAL.exists():raise RuntimeError('existing_private_directory_requires_review')
    before={'acl':ACL.read_bytes(),'password_file':PASSWORDS.read_bytes()}
    for name,data in before.items():
        if runtime_read(backend,container,name)!=data:raise RuntimeError('runtime_canonical_mismatch')
    next_acl=candidate(before['acl'].decode()).encode()
    if any(user in usernames(before['password_file']) for user in USERS):raise ValueError('identity_already_exists')
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    folder=ROOT/'infrastructure/secrets'/('physical01-backup-'+stamp)
    folder.mkdir();restrict_directory(folder)
    for name,data in before.items():(folder/(name+'.before')).write_bytes(data)
    LOCAL.mkdir();restrict_directory(LOCAL)
    credentials={user:secrets.token_urlsafe(32) for user in USERS}
    (LOCAL/'credentials.json').write_text(json.dumps(credentials,indent=2),encoding='utf-8')
    for role,user in (('tester',USERS[0]),('responder',USERS[1])):
        (LOCAL/(role+'.conf')).write_text('-u '+user+'\n-P '+credentials[user]+'\n',encoding='utf-8')
    # Hash only new users inside the already-running image; no secret in argv/output.
    program=('set -eu; umask 077; stage=$(mktemp /tmp/physical01-password.XXXXXX); '
        'trap \'rm -f "$stage"\' EXIT; cat > "$stage"; '
        'mosquitto_passwd -U "$stage"; cat "$stage"')
    plain=''.join(user+':'+credentials[user]+'\n' for user in USERS).encode()
    hashed=docker(backend,['exec','-i',container,'/bin/sh','-c',program],plain).encode()
    after={'acl':next_acl,'password_file':append_hashes(before['password_file'],hashed)}
    record={'status':'PREPARED','timestamp':datetime.now(timezone.utc).isoformat(),'container':container,
        'backup_directory':str(folder),'private_profiles':str(LOCAL),
        'before':{name:sha(value) for name,value in before.items()},
        'after':{name:sha(value) for name,value in after.items()},'accounts':list(USERS)}
    ACTIVE.parent.mkdir(parents=True,exist_ok=True)
    ACTIVE.write_text(json.dumps(record,indent=2),encoding='utf-8')
    try:
        for name,path in (('password_file',PASSWORDS),('acl',ACL)):
            runtime_replace(backend,container,name,record['before'][name],after[name])
            write_canonical(path,record['before'][name],after[name])
        reload_auth(backend,container)
        for name,path in (('acl',ACL),('password_file',PASSWORDS)):
            if runtime_read(backend,container,name)!=after[name] or path.read_bytes()!=after[name]:
                raise RuntimeError('deployment_not_verified')
        record['status']='DEPLOYED'
        ACTIVE.write_text(json.dumps(record,indent=2),encoding='utf-8')
    except BaseException:
        try:rollback(record,backend)
        except Exception:
            record['status']='ROLLBACK_FAILED'
            ACTIVE.write_text(json.dumps(record,indent=2),encoding='utf-8')
        raise
    print(json.dumps({'status':record['status'],'accounts':list(USERS),'private_profiles':str(LOCAL),
        'container_unchanged':backend.identity()==container,'broker_restart_performed':False,'mapping_request_sent':False}))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--apply-approved',action='store_true')
    group.add_argument('--rollback-approved',action='store_true')
    args=parser.parse_args()
    if args.apply_approved:deploy()
    else:
        record=json.loads(ACTIVE.read_text());rollback(record,DockerBroker())
        print(json.dumps({'status':record['status']}))


if __name__=='__main__':main()
