"""Private local handoff: exact project copy, Docker images and quiesced volumes."""
import argparse
from datetime import datetime,timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import time

ROOT=Path(__file__).resolve().parents[1]
DOCKER=Path('C:/Users/ASUS/AppData/Local/Programs/DockerDesktop/resources/bin/docker.exe')
PROJECTS={'hybrid-iot-security','hybrid-iot-sensor','hybrid-iot-siem','hybrid-iot-ai'}


def docker(*args):
    return subprocess.check_output([str(DOCKER),'--context','desktop-linux',*args],text=True,encoding='utf-8',errors='replace').strip()


def progress(text):print(datetime.now().isoformat(timespec='seconds')+' '+text,flush=True)


def package(destination):
    destination=destination.resolve()
    if destination.exists() or ROOT==destination or ROOT in destination.parents:
        raise ValueError('new_destination_outside_project_required')
    destination.mkdir(parents=True)
    backup=destination/'DOCKER_BACKUP';backup.mkdir()
    names=docker('ps','--format','{{.Names}}').splitlines()
    inspected=json.loads(docker('inspect',*names))
    selected=[c for c in inspected if c['Config'].get('Labels',{}).get('com.docker.compose.project') in PROJECTS]
    if len(selected)!=8:raise ValueError('expected_eight_project_services')
    volumes=sorted({m['Name'] for c in selected for m in c['Mounts'] if m['Type']=='volume'})
    images=sorted({c['Image'] for c in selected})
    inventory=[]
    for c in selected:
        inventory.append({'name':c['Name'].lstrip('/'),'image_id':c['Image'],'image_reference':c['Config']['Image'],
            'mounts':[{k:m[k] for k in ('Type','Name','Source','Destination','RW') if k in m} for m in c['Mounts']]})
    (backup/'inventory.json').write_text(json.dumps({'containers':inventory,'volumes':volumes,'image_ids':images},indent=2),encoding='utf-8')
    tags=[];snapshots=[]
    for image in images:
        try:im=json.loads(docker('image','inspect',image))[0]
        except subprocess.CalledProcessError:
            # A running container can reference a previously deleted image.
            # Preserve its exact root filesystem without replacing that container.
            owner=next(c for c in selected if c['Image']==image)
            tag='hybrid-iot-handoff-'+owner['Config']['Labels']['com.docker.compose.service'].replace('.','-')+':20261112'
            progress('Preserving missing image from running container: '+owner['Name'])
            try:committed=docker('commit','--pause=true',owner['Name'].lstrip('/'),tag)
            except subprocess.CalledProcessError:
                # Missing parent content can prevent commit, although export of
                # the mounted running rootfs remains available. Mounted data is
                # independently backed up below, never folded into the image.
                archive=backup/(owner['Name'].lstrip('/')+'-rootfs.tar')
                docker('export','-o',str(archive),owner['Name'].lstrip('/'))
                cfg=owner['Config'];changes=[]
                for instruction,key in [('USER','User'),('WORKDIR','WorkingDir')]:
                    if cfg.get(key):changes.extend(['--change',instruction+' '+cfg[key]])
                for instruction,key in [('CMD','Cmd'),('ENTRYPOINT','Entrypoint')]:
                    if cfg.get(key):changes.extend(['--change',instruction+' '+json.dumps(cfg[key])])
                # Preserve runtime environment locally; never log its values.
                for entry in cfg.get('Env') or []:
                    key,value=entry.split('=',1)
                    changes.extend(['--change','ENV '+key+'='+json.dumps(value)])
                committed=docker('import',*changes,str(archive),tag)
            snapshots.append({'container':owner['Name'].lstrip('/'),'original_missing_image':image,'snapshot_image':tag,'snapshot_id':committed})
            im=json.loads(docker('image','inspect',tag))[0]
        tags.extend(im.get('RepoTags') or [im['Id']])
    (backup/'image-snapshots.json').write_text(json.dumps(snapshots,indent=2),encoding='utf-8')
    progress('Exporting installed images (no pull/build)')
    docker('image','save','-o',str(backup/'docker-images.tar'),*sorted(set(tags)))
    order={'mosquitto':0,'wazuh.indexer':1,'wazuh.manager':2,'collector':3,'command-gateway':4,'suricata':5,'ollama':6,'wazuh.dashboard':7}
    running=[c['Name'].lstrip('/') for c in sorted(selected,key=lambda c:order.get(c['Config']['Labels'].get('com.docker.compose.service'),99))]
    stopped=False
    try:
        progress('Stopping project services for consistent volume copy')
        stopped=True
        docker('stop','--time','30',*running)
        progress('Copying current project, including private configuration and evidence')
        def ignore(folder,items):
            return [n for n in items if n in {'.git','.venv','__pycache__','.pytest_cache'} or n.endswith(('.pyc','.pyo'))]
        shutil.copytree(ROOT,destination/'PROJECT',ignore=ignore)
        # SQLite online backup API also protects against an unrelated read-only UI connection.
        db=ROOT/'evidence/local/soar/incidents.sqlite3'
        with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as source:
            with sqlite3.connect(destination/'PROJECT/evidence/local/soar/incidents.sqlite3') as target:
                source.backup(target)
        for i,volume in enumerate(volumes,1):
            progress(f'Volume {i}/{len(volumes)}: {volume}')
            docker('run','--rm','--network','none','--read-only','--user','0',
                '--mount',f'type=volume,source={volume},target=/source,readonly',
                '--mount',f'type=bind,source={backup},target=/backup',
                '--entrypoint','tar','eclipse-mosquitto:2.0.22','-cf',f'/backup/{volume}.tar','-C','/source','.')
    finally:
        if stopped:
            progress('Restarting original project containers')
            for name in running:docker('start',name)
    installed=sorted(f'{d.metadata["Name"]}=={d.version}' for d in importlib.metadata.distributions() if d.metadata.get('Name'))
    (destination/'python-installed.txt').write_text('\n'.join(installed)+'\n',encoding='utf-8')
    (destination/'package-status.json').write_text(json.dumps({'created_utc':datetime.now(timezone.utc).isoformat(),
        'private_confidential_package':True,'project_source':str(ROOT),'excluded_regenerable':['.git','.venv','__pycache__','.pytest_cache','*.pyc','*.pyo'],
        'volume_backup_mode':'tar after graceful stop; original containers restarted','volumes':volumes,'image_ids':images,
        'hardware_firmware_not_uploaded':True,'no_incident_approval_or_recovery_performed':True},indent=2),encoding='utf-8')
    progress('Package data complete; handoff documents and checksum verification follow')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('destination',type=Path);a=p.parse_args()
    try:package(a.destination)
    except Exception as exc:
        # Docker import arguments may contain private ENV values. Never print them.
        progress('Packaging failed: '+type(exc).__name__+'; inspect safe progress and service state')
        raise SystemExit(1)
