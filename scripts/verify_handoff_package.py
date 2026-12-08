"""Read-only archive/SQLite checks and SHA256 manifest for a private handoff."""
import argparse
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tarfile


def validate(root):
    backup=root/'DOCKER_BACKUP'
    inventory=json.loads((backup/'inventory.json').read_text())
    archives=[]
    for name in ['docker-images.tar']+[n+'.tar' for n in inventory['volumes']]:
        path=backup/name
        with tarfile.open(path,'r:') as archive:
            members=archive.getmembers()
            if not members:raise ValueError('empty_archive:'+name)
            if any(m.name.startswith('/') or '..' in Path(m.name).parts for m in members):
                raise ValueError('unsafe_archive_path:'+name)
            archives.append({'name':name,'bytes':path.stat().st_size,'members':len(members)})
        print('Archive readable: '+name,flush=True)
    db=root/'PROJECT/evidence/local/soar/incidents.sqlite3'
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as conn:
        integrity=conn.execute('PRAGMA integrity_check').fetchone()[0]
        cases=conn.execute('SELECT count(*) FROM incidents').fetchone()[0]
    if integrity!='ok':raise ValueError('sqlite_integrity_failed')
    result={'checked_utc':datetime.now(timezone.utc).isoformat(),'archive_headers_and_members_validated':archives,
        'sqlite_integrity':integrity,'incident_count':cases,'restored_on_second_machine':False,
        'firmware_uploaded_or_attack_executed':False}
    (root/'VALIDATION.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    files=[]
    for path in sorted(root.rglob('*')):
        if not path.is_file() or path.name=='MANIFEST.sha256.json':continue
        digest=hashlib.sha256()
        with path.open('rb') as stream:
            for block in iter(lambda:stream.read(8*1024*1024),b''):digest.update(block)
        files.append({'path':path.relative_to(root).as_posix(),'bytes':path.stat().st_size,'sha256':digest.hexdigest()})
    manifest={'created_utc':datetime.now(timezone.utc).isoformat(),'algorithm':'SHA256','files':files}
    (root/'MANIFEST.sha256.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'files':len(files),'bytes':sum(f['bytes'] for f in files),'sqlite_integrity':integrity,'volumes':len(inventory['volumes'])}),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('folder',type=Path);validate(p.parse_args().folder)
