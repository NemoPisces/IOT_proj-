"""Local SC01 dashboard. Fixed subprocesses, same-origin writes and explicit consent."""
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit,parse_qs
import zipfile

from scenarios.core import ROOT,RUNS,REGISTRY,Run,run_id,utc
from scenarios.services import readiness
if str(ROOT) not in sys.path: sys.path.insert(0,str(ROOT))

ASSETS=Path(__file__).resolve().parent
ARTIFACTS=('readiness','baseline','authentication','denied_publish','collector','wazuh',
    'device_observation','incident','response_proposal','ai_analysis','postcheck','response_verification','source_logs')

# SC-PHYSICAL-01 Defender console (separate from the SC01 runner flow).
COLLECTOR='hybrid-iot-security-collector-1'
PHYS_RULE='110130'
PHYS_DB=ROOT/'evidence/local/soar/incidents.sqlite3'
PHYS_REPORTS=ROOT/'evidence/local/ai/reports'
PHYS_EVENTS=('gesture_mapping_request_accepted','gesture_mapping_request_rejected',
    'gesture_mapping_changed','light_suppression_changed','light_suppressed',
    'gesture_mapping_restored','gesture_mapping_recovery_failed',
    'motion_detected','motion_cleared','light_control',
    'replay_attempt_detected','fan_command_executed','fan_control',
    'device_code_integrity_match','device_code_integrity_mismatch','device_code_integrity_restored','tamper_pir_suppressed')


def response_eligible(row, now=None):
    age=(time.time() if now is None else now)-row.get('alert_time',0)
    return bool(row.get('eligible')) and row.get('actor') in ('physical01-tester','esp32-s3-01') and row.get('status') in ('awaiting_approval','action_failed') and -5<=age<=600


def read_json(path):
    try:
        if path.stat().st_size>400000: return {'unavailable':'artifact_exceeds_display_limit'}
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError,ValueError): return None


def evidence_zip(run):
    """Read-only in-memory export; never races Run.save or mutates reports."""
    import io
    stream=io.BytesIO(); checks={}
    names=['run.json','REPORT.md','events.ndjson']+[name+'.json' for name in ARTIFACTS]
    with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            path=run.folder/name
            if not path.is_file() or path.is_symlink(): continue
            content=path.read_bytes(); archive.writestr(name,content)
            checks[name]=hashlib.sha256(content).hexdigest()
        archive.writestr('checksums.json',json.dumps(checks,indent=2))
    return stream.getvalue()


class Controller:
    def __init__(self):
        self.token=secrets.token_urlsafe(32)
        self.lock=threading.RLock(); self.selected=None
        self.metrics_cache={'status':'loading'}; self.metrics_checked=0.; self.metrics_refreshing=False
        self.job={'active':False,'kind':None,'error':None}
        self.ai_job={'active':False,'kind':None,'error':None}
        self.health={'status':'NOT_CHECKED','checks':{},'checked_at':None}
        self.checked_monotonic=0

    def launch(self,kind,task):
        with self.lock:
            attribute='ai_job' if kind=='phys_analyze' else 'job'
            if getattr(self,attribute)['active']: raise ValueError('operation_already_running')
            job={'active':True,'kind':kind,'error':None,'started':utc()}
            setattr(self,attribute,job)
        def worker():
            try: task()
            except Exception as exc:
                with self.lock: job['error']=type(exc).__name__
            finally:
                with self.lock: job.update(active=False,finished=utc())
        threading.Thread(target=worker,daemon=True).start()

    def subprocess(self,args,capture_run=False):
        # No shell and no user supplied executable, host, target or command text.
        flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
        with subprocess.Popen([sys.executable,str(ROOT/'scripts/run_scenario.py')]+args,
            cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,
            creationflags=flags) as process:
            for line in process.stdout:
                if capture_run:
                    try:
                        value=json.loads(line)
                        identifier=run_id(value['run_id'])
                        with self.lock: self.selected=identifier
                    except (ValueError,KeyError,TypeError): pass
            if process.wait()!=0: raise RuntimeError('scenario_operation_failed')

    def action(self,action,payload):
        if action=='check':
            def check():
                health=readiness(); health['checked_at']=utc()
                with self.lock: self.health=health; self.checked_monotonic=time.monotonic()
            self.launch('check',check); return
        if action=='start':
            backend=payload.get('ai','auto')
            if backend not in ('auto','fallback'): raise ValueError('invalid_ai_backend')
            with self.lock:
                if self.health['status']!='READY' or time.monotonic()-self.checked_monotonic>90:
                    raise ValueError('fresh_ready_check_required')
                self.launch('simulation',lambda:self.subprocess(['start','SC01','--ai',backend,'--step-mode'],True))
            return
        identifier=run_id(payload.get('run_id'))
        with self.lock:
            if action=='select':
                if self.job['active']: raise ValueError('operation_already_running')
                Run(identifier); self.selected=identifier; return
            if identifier!=self.selected: raise ValueError('selected_run_mismatch')
        run=Run(identifier)
        if action=='advance':
            gate=payload.get('gate')
            if (gate not in ('authentication','publish','analysis') or
                run.data.get('presentation')!={'status':'WAITING_OPERATOR','gate':gate}):
                raise ValueError('stage_not_waiting')
            if not self.job['active'] or self.job['kind']!='simulation': raise ValueError('simulation_not_running')
            (run.folder/('ADVANCE_'+gate)).touch(); return
        if action=='stop':
            if self.job.get('kind')=='response' and self.job['active']:
                raise ValueError('response_must_finish_recovery')
            (run.folder/'STOP_REQUESTED').touch(); return
        if action=='respond':
            if payload.get('consent') is not True: raise ValueError('explicit_containment_and_restore_consent_required')
            operator=payload.get('operator','')
            if not isinstance(operator,str) or not 1<=len(operator)<=80 or any(ord(c)<32 for c in operator):
                raise ValueError('invalid_operator')
            if run.data['state']!='AWAITING_APPROVAL' or run.data['steps']['ai']['result']!='PASS':
                raise ValueError('incident_not_ready_for_operator_response')
            self.launch('response',lambda:self.subprocess(['respond','SC01','--run',identifier,
                '--operator',operator,'--approve-temporary-containment-and-restore']))
            return
        raise ValueError('unsupported_action')

    def run_fixed(self,args,capture=False):
        # Fixed program and fixed subcommands only; no caller-supplied executable,
        # host, command text or shell. Identifiers are validated before reaching here.
        flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
        proc=subprocess.run([sys.executable]+args,cwd=ROOT,capture_output=True,text=True,
            timeout=300,creationflags=flags)
        if proc.returncode!=0: raise RuntimeError('fixed_command_failed')
        return proc.stdout if capture else None

    def siem_snapshot(self):
        with self.lock:
            if time.monotonic()-self.metrics_checked>10 and not self.metrics_refreshing:
                self.metrics_refreshing=True
                def refresh():
                    try:
                        from soar.observability import overview
                        result=overview()
                    except Exception as exc:
                        result={'status':'error','error':type(exc).__name__,'note':'Metrics unavailable; no fabricated counters'}
                    with self.lock:
                        self.metrics_cache=result;self.metrics_checked=time.monotonic();self.metrics_refreshing=False
                threading.Thread(target=refresh,daemon=True).start()
            return dict(self.metrics_cache)

    def phys_incidents(self):
        if not PHYS_DB.exists(): return []
        rows=[]
        try:
            conn=sqlite3.connect(PHYS_DB.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)
            conn.row_factory=sqlite3.Row; conn.execute('PRAGMA query_only=ON')
            for r in conn.execute("SELECT id,rule_id,actor,eligible,status,alert_time FROM incidents "
                                  "WHERE rule_id IN ('110130','110140','110150','110151','110160') "
                                  "ORDER BY alert_time DESC LIMIT 20"):
                item={k:r[k] for k in ('id','rule_id','actor','eligible','status','alert_time')}
                item['actionable']=response_eligible(item)
                rows.append(item)
            conn.close()
        except sqlite3.Error: return []
        return rows

    def phys_device(self):
        state={}; events=[]
        try:
            flags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0
            out=subprocess.run(['docker','exec',COLLECTOR,'sh','-c','tail -n 150 /data/events.ndjson'],
                capture_output=True,text=True,timeout=10,creationflags=flags).stdout
        except (OSError,subprocess.SubprocessError): return state,events
        for line in out.splitlines():
            try: event=json.loads(line)
            except ValueError: continue
            if event.get('device_id')!='esp32-s3-01': continue
            kind=event.get('event_type'); payload=event.get('payload') or {}
            if kind in ('state','health'):
                physical01=payload.get('physical01')
                state=dict(physical01) if isinstance(physical01,dict) else dict(payload)
                state['state_observed_at']=event.get('collected_at')
            elif kind in PHYS_EVENTS:
                events.append({'collected_at':event.get('collected_at'),'event_type':kind,
                    'action':payload.get('action'),'actor_id':payload.get('actor_id'),
                    'requested':payload.get('requested'),'reason':payload.get('reason')})
        return state,events[-40:]

    def phys_report(self,iid=None):
        if not PHYS_REPORTS.exists(): return None
        if iid is not None and not re.fullmatch('[0-9a-f]{32}',iid):return None
        files=sorted(PHYS_REPORTS.glob((iid+'-' if iid else '')+'*.json'),key=lambda p:p.stat().st_mtime,reverse=True)
        if not files: return None
        try:
            if files[0].stat().st_size>300000: return {'error':'report_too_large','file':files[0].name}
            r=json.loads(files[0].read_text(encoding='utf-8'))
        except (OSError,ValueError): return None
        # The report is already allowlisted/redacted by the AI context pipeline, so the
        # full advisory can be shown; it never contains raw logs or secrets.
        return r

    def phys_snapshot(self,iid=None):
        with self.lock: job=dict(self.job); ai_job=dict(self.ai_job)
        state,events=self.phys_device()
        return {'job':job,'ai_job':ai_job,'device':state,'events':events,'incidents':self.phys_incidents(),
            'ai_report':self.phys_report(iid),'server_time':utc()}

    def _soar_two_step(self,incident,soar_action,reason):
        row=next((r for r in self.phys_incidents() if r['id']==incident),None)
        if not row or row['actor'] not in ('physical01-tester','esp32-s3-01'):
            raise ValueError('response_target_not_allowlisted')
        target=row['actor']
        out=self.run_fixed(['-m','soar','approve',incident,'--action',soar_action,
            '--confirm-target',target,'--reason',reason],capture=True)
        approval_file=json.loads(out)['approval_file']
        self.run_fixed(['-m','soar','execute',incident,'--action',soar_action,'--approval-file',approval_file])

    def _soar_close_reset(self,incident,operator,reason):
        self._soar_two_step(incident,'restore',reason)
        self.run_fixed(['-m','soar','close',incident,'--verification-note',
            'Dashboard analyst '+operator+': ACL contained then rolled back; device restored'])

    def phys_action(self,action,payload):
        if action=='sync':
            self.launch('phys_sync',lambda:self.run_fixed(['-m','soar','sync'])); return
        incident=payload.get('incident')
        if not isinstance(incident,str) or not re.fullmatch('[0-9a-f]{32}',incident):
            raise ValueError('invalid_incident_id')
        if not any(row['id']==incident for row in self.phys_incidents()):
            raise ValueError('unknown_physical01_incident')
        if action=='analyze':
            def investigate_task():
                # Build the correlated evidence snapshot first so the agent sees the alert and
                # device attack chain, not just the bare incident row; tolerate snapshot failure.
                try: self.run_fixed([str(ROOT/'scripts/snapshot_ai_context.py'),incident])
                except (RuntimeError,OSError,ValueError): pass
                self.run_fixed([str(ROOT/'scripts/analyze_incident.py'),incident])
            self.launch('phys_analyze',investigate_task); return
        # Mutating Defender actions need explicit operator consent; the containment
        # target is fixed server-side and never taken from the client.
        if payload.get('consent') is not True: raise ValueError('explicit_consent_required')
        operator=payload.get('operator','')
        if not isinstance(operator,str) or not 1<=len(operator)<=80 or any(ord(c)<32 for c in operator):
            raise ValueError('invalid_operator')
        reason='Dashboard analyst '+operator+': physical01 reviewed'
        if action=='contain':
            self.launch('phys_contain',lambda:self._soar_two_step(incident,'restrict',reason)); return
        if action=='restore_device':
            row=next(r for r in self.phys_incidents() if r['id']==incident)
            if row['rule_id']=='110160':
                self.launch('tamper_recover',lambda:self.run_fixed([str(ROOT/'scripts/tamper_lab.py'),'recover-incident','--incident',incident])); return
            self.launch('phys_restore',lambda:self.run_fixed([str(ROOT/'scripts/responder_restore.py')])); return
        if action=='close_reset':
            self.launch('phys_close',lambda:self._soar_close_reset(incident,operator,reason)); return
        raise ValueError('unsupported_action')

    def snapshot(self):
        with self.lock:
            selected=self.selected; job=dict(self.job); health=dict(self.health)
        history=[]
        for path in sorted((RUNS/'SC01').glob('*/run.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:20]:
            data=read_json(path)
            if data: history.append({key:data.get(key) for key in ('run_id','timestamp','state','result')})
        data=None; artifacts={}; events=[]
        if selected:
            folder=RUNS/'SC01'/selected
            data=read_json(folder/'run.json')
            for name in ARTIFACTS:
                value=read_json(folder/(name+'.json'))
                if value is not None: artifacts[name]=value
            try:
                for line in (folder/'events.ndjson').read_text(encoding='utf-8').splitlines()[-150:]:
                    try: events.append(json.loads(line))
                    except ValueError: pass
            except OSError: pass
        return {'health':health,'job':job,'selected':selected,'run':data,'artifacts':artifacts,
            'events':events,'history':history,'scenarios':REGISTRY,'server_time':utc()}


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass

    def send(self,status,content,mime='application/json; charset=utf-8',download=None):
        if isinstance(content,dict): content=json.dumps(content,ensure_ascii=True).encode()
        if isinstance(content,str): content=content.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(content)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if download: self.send_header('Content-Disposition','attachment; filename="'+download+'"')
        try:
            self.end_headers(); self.wfile.write(content)
        except (BrokenPipeError,ConnectionResetError,ConnectionAbortedError):
            pass

    def allowed_host(self):
        return self.headers.get('Host')=='127.0.0.1:'+str(self.server.server_port)

    def do_GET(self):
        if not self.allowed_host(): self.send(403,{'error':'loopback_host_required'}); return
        path=urlsplit(self.path).path
        if path=='/':
            html=(ASSETS/'index.html').read_text(encoding='utf-8').replace('__CSRF_TOKEN__',self.server.controller.token)
            self.send(200,html,'text/html; charset=utf-8')
        elif path in ('/app.js','/style.css'):
            mime='text/javascript; charset=utf-8' if path.endswith('.js') else 'text/css; charset=utf-8'
            self.send(200,(ASSETS/path[1:]).read_bytes(),mime)
        elif path=='/api/state': self.send(200,self.server.controller.snapshot())
        elif path in ('/physical01','/tamper'):
            html=(ASSETS/'physical01.html').read_text(encoding='utf-8').replace('__CSRF_TOKEN__',self.server.controller.token)
            self.send(200,html,'text/html; charset=utf-8')
        elif path=='/physical01.js':
            self.send(200,(ASSETS/'physical01.js').read_bytes(),'text/javascript; charset=utf-8')
        elif path=='/api/phys/state':
            iid=parse_qs(urlsplit(self.path).query).get('incident',[None])[0]
            if iid is not None and not re.fullmatch('[0-9a-f]{32}',iid):self.send(400,{'error':'invalid_incident'});return
            self.send(200,self.server.controller.phys_snapshot(iid) if iid else self.server.controller.phys_snapshot())
        elif path=='/api/siem/overview': self.send(200,self.server.controller.siem_snapshot())
        elif path=='/api/export':
            try:
                identifier=run_id(parse_qs(urlsplit(self.path).query).get('run',[''])[0])
                self.send(200,evidence_zip(Run(identifier)),'application/zip','SC01-'+identifier+'.zip')
            except (ValueError,OSError): self.send(404,{'error':'unknown_run'})
        else: self.send(404,{'error':'not_found'})

    def do_POST(self):
        expected='http://127.0.0.1:'+str(self.server.server_port)
        if (not self.allowed_host() or self.headers.get('Origin')!=expected or
            not secrets.compare_digest(self.headers.get('X-Demo-Token',''),self.server.controller.token)):
            # Drain only a bounded body before closing: unread POST bytes can
            # make Windows reset the TCP socket before the client reads the 403.
            length=self.headers.get('Content-Length','0')
            if length.isdigit() and 0<int(length)<=4096:
                self.connection.settimeout(1)
                try: self.rfile.read(int(length))
                except OSError: pass
            self.send(403,{'error':'same_origin_operator_session_required'}); return
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 0<size<=4096: raise ValueError('invalid_request_size')
            if self.headers.get('Content-Type')!='application/json': raise ValueError('json_required')
            payload=json.loads(self.rfile.read(size))
            if not isinstance(payload,dict): raise ValueError('object_required')
            phys_prefix='/api/action/phys/'; prefix='/api/action/'
            if self.path.startswith(phys_prefix):
                self.server.controller.phys_action(self.path[len(phys_prefix):],payload)
            elif self.path.startswith(prefix):
                self.server.controller.action(self.path[len(prefix):],payload)
            else:
                raise ValueError('unsupported_route')
            self.send(202,{'accepted':True})
        except (ValueError,OSError) as exc:
            self.send(409,{'error':str(exc) if isinstance(exc,ValueError) else 'run_unavailable'})


def serve(port=8765):
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
    server.controller=Controller()
    print('SC01 demonstration: http://127.0.0.1:'+str(server.server_port),flush=True)
    print('Closing the dashboard does not terminate an active scenario or rollback process.',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
