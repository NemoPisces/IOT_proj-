"""Build a reviewable ACL candidate only. Never writes running config or credentials."""
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def candidate(acl):
    lines=acl.splitlines()
    if any(line.strip() in ('user physical01-tester','user physical01-responder') for line in lines):
        raise ValueError('lab_identities_already_present_review_manually')
    matches=[i for i,line in enumerate(lines) if line.strip()=='user esp32-s3-01']
    if len(matches)!=1: raise ValueError('ambiguous_device_acl')
    insert=matches[0]+1
    lines[insert:insert]=['topic read lab/physical01/esp32-s3-01/request',
        'topic read lab/physical01/esp32-s3-01/restore']
    lines+=['','user physical01-tester','topic write lab/physical01/esp32-s3-01/request',
        'topic read lab/devices/esp32-s3-01/state','','user physical01-responder',
        'topic write lab/physical01/esp32-s3-01/restore','topic read lab/devices/esp32-s3-01/state']
    return '\n'.join(lines)+'\n'


def main():
    path=ROOT/'infrastructure/mosquitto/acl'
    original=path.read_text(encoding='utf-8')
    folder=ROOT/'evidence/local/physical01/deployment-plan'
    folder.mkdir(parents=True,exist_ok=True)
    target=folder/'acl.candidate'
    target.write_text(candidate(original),encoding='utf-8')
    print(json.dumps({'candidate':str(target),'baseline_sha256':hashlib.sha256(original.encode()).hexdigest(),
        'running_acl_modified':False,'credentials_modified':False}))


if __name__=='__main__':main()
