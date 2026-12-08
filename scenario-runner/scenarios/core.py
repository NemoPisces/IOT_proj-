"""Run records and evidence envelopes. Never mutate upstream source events."""
from contextlib import contextmanager
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import re
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
RUNS=ROOT/'evidence/local/scenarios'
SUITE='master-5-local-v1'
STEPS=('baseline','authentication_attempts','unauthorized_publish','collector','wazuh',
       'device_nonexecution','incident','ai','response_proposal','legitimate_client_recheck',
       'containment','recovery','closure')
REGISTRY={
 'SC01':{'name':'Ghost in the Wire: Unauthorized MQTT Access','implemented':True},
 'SC02':{'name':'Evil Twin: Network Redirection / Connectivity Simulation','implemented':False},
 'SC03':{'name':'Lazy Botnet / Low-and-Slow Resource Abuse','implemented':False},
 'SC04':{'name':'Gateway Pivot','implemented':False},
 'SC05':{'name':'Covert Communication: Unauthorized Network Communication','implemented':False},
}


def utc(): return datetime.now(timezone.utc).isoformat()


def run_id(value):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{32}',value): raise ValueError('invalid_run_id')
    return value


class Stopped(Exception): pass


@contextmanager
def exclusive_run(directory=RUNS):
    directory.mkdir(parents=True,exist_ok=True)
    path=directory/'active.lock'
    with path.open('a+b') as handle:
        if path.stat().st_size==0: handle.write(b'0'); handle.flush()
        handle.seek(0)
        if os.name=='nt':
            import msvcrt
            try: msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            except OSError: raise RuntimeError('another_scenario_is_running') from None
        else:
            import fcntl
            try: fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError: raise RuntimeError('another_scenario_is_running') from None
        try: yield
        finally:
            handle.seek(0)
            if os.name=='nt': msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else: fcntl.flock(handle,fcntl.LOCK_UN)


class Run:
    def __init__(self, identifier=None, directory=RUNS):
        self.id=run_id(identifier) if identifier else uuid.uuid4().hex
        self.folder=Path(directory)/'SC01'/self.id
        if identifier:
            self.data=json.loads((self.folder/'run.json').read_text(encoding='utf-8'))
        else:
            self.folder.mkdir(parents=True,exist_ok=False)
            self.data={'suite_version':SUITE,'scenario_id':'SC01','run_id':self.id,
                'timestamp':utc(),'target':'plug-01','trusted_actor':None,
                'state':'NEW','result':'NOT_RUN','event_type':'scenario_run','evidence_refs':[],
                'limits':{'failed_auth_attempts':2,'unauthorized_publishes':1,'minimum_auth_spacing_seconds':1,
                          'mqtt_host':'127.0.0.1','mqtt_port':1884,'simulation_timeout_seconds':60},
                'steps':{step:{'result':'NOT_RUN','reason':'not_executed','evidence_refs':[]} for step in STEPS},
                'incident_id':None,'approval_required':True}
            self.save()

    def save(self):
        self.data['updated_utc']=utc()
        path=self.folder/'run.json'
        temp=path.with_suffix('.tmp')
        temp.write_text(json.dumps(self.data,ensure_ascii=False,indent=2),encoding='utf-8')
        temp.replace(path)

    def check_stop(self):
        if (self.folder/'STOP_REQUESTED').exists(): raise Stopped('operator_stop_requested')

    def gate(self,name):
        """Optional operator pacing before simulation stages; never delays rollback."""
        if name not in ('authentication','publish','analysis'): raise ValueError('invalid_demo_gate')
        if not self.data.get('step_mode'): return
        self.data['presentation']={'status':'WAITING_OPERATOR','gate':name}
        self.event('presentation_waiting','NOT_RUN',details={'gate':name})
        self.save()
        marker=self.folder/('ADVANCE_'+name)
        deadline=time.monotonic()+600
        while not marker.exists():
            if time.monotonic()>deadline: raise Stopped('presentation_wait_timeout')
            self.check_stop(); time.sleep(.2)
        self.check_stop()
        marker.unlink()
        self.data['presentation']={'status':'RUNNING','gate':None}
        self.event('presentation_advanced','PASS',details={'gate':name})
        self.save()

    def artifact(self,name,value):
        if not re.fullmatch(r'[a-z0-9_-]+\.json',name): raise ValueError('invalid_evidence_filename')
        path=self.folder/name
        path.write_text(json.dumps(value,ensure_ascii=True,indent=2,allow_nan=False),encoding='utf-8')
        return {'path':str(path.relative_to(ROOT)).replace('\\','/'),
                'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}

    def event(self,event_type,result,*,actor=None,refs=None,details=None):
        event={'scenario_id':'SC01','run_id':self.id,'timestamp':utc(),'target':'plug-01',
            'trusted_actor':actor,'event_type':event_type,'result':result,
            'evidence_refs':refs or [],'details':details or {}}
        with (self.folder/'events.ndjson').open('a',encoding='utf-8') as output:
            output.write(json.dumps(event,ensure_ascii=True,allow_nan=False)+'\n')

    def step(self,name,result,reason,refs=None):
        if name not in STEPS or result not in ('PASS','FAIL','NOT_RUN'): raise ValueError('invalid_step_result')
        self.data['steps'][name]={'result':result,'reason':reason,'evidence_refs':refs or []}
        self.event(name,result,refs=refs,details={'reason':reason})
        self.save()

    def report(self):
        lines=['# SC01 — Ghost in the Wire','',f'Run: `{self.id}`',
            f"State: **{self.data['state']}**; result: **{self.data['result']}**",'',
            'TLS LAN and Suricata live status are reported separately; no claim of Wi-Fi takeover.',
            '', '| Step | Result | Evidence / reason |','|---|---|---|']
        for step,value in self.data['steps'].items():
            lines.append('| '+step+' | '+value['result']+' | '+value['reason'].replace('|','/')+' |')
        lines += ['', 'Simulation start never approves or changes shared infrastructure. Explicit operator-approved respond performs temporary containment and immediate restoration.',
                  '', 'Auth failure attribution may be time-window only; unverified actor remains null.',
                  '', 'See run.json and evidence artifacts for original source references and hashes.']
        (self.folder/'REPORT.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
