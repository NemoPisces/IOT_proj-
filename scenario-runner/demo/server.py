"""Local SC01 dashboard. Fixed subprocesses, same-origin writes and explicit consent."""
import hashlib
from datetime import datetime,timezone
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
if str(ROOT/'ai-agent') not in sys.path:sys.path.insert(0,str(ROOT/'ai-agent'))

ASSETS=Path(__file__).resolve().parent
DEFENSE_REVISION=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16]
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
    return bool(row.get('eligible')) and row.get('actor') in ('physical01-tester','esp32-s3-01','lab-denied-test','lab-rate-test') and row.get('status') in ('awaiting_approval','action_failed') and -5<=age<=600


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
        self.monitor=None
        self.health={'status':'NOT_CHECKED','checks':{},'checked_at':None}
        self.acl_cache={}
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
                with self.lock: job['error']=str(exc) if isinstance(exc,RuntimeError) and re.fullmatch(r'fixed_command_failed(?::[a-z_]{1,80})?',str(exc)) else type(exc).__name__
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
            timeout=360 if any('analyze_incident.py' in str(a) for a in args) else 300,creationflags=flags)
        if proc.returncode!=0:
            match=re.search(r'(?:ValueError|RuntimeError): ([a-z_]{1,80})(?:\s|$)',proc.stderr or '')
            raise RuntimeError('fixed_command_failed'+(':'+match[1] if match else ''))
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
                                  "WHERE rule_id IN ('110200','110101','110103','110104','110107','110108','110130','110140','110150','110151','110160','110170','110171','110190') "
                                  "ORDER BY CASE WHEN rule_id IN ('110103','110108') THEN 1 ELSE 0 END, alert_time DESC LIMIT 40"):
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
        if state:
            try:
                observed=datetime.fromisoformat(str(state.get('state_observed_at')).replace('Z','+00:00'))
                age=(datetime.now(timezone.utc)-observed).total_seconds()
                state['observed_age_seconds']=round(age,1)
                state['state_is_current']=-5<=age<=45
            except (ValueError,TypeError):
                state['observed_age_seconds']=None
                state['state_is_current']=False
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
        if r.get('backend') in ('ollama_agent','openai_agent'):
            from ai_agent.agent import validate_assessment,evidence_refs
            refs=set()
            for trace in r.get('investigation_trace',[]):refs.update(trace.get('result_evidence_refs',[]))
            try:validate_assessment(r.get('model_assessment'),refs,rule_id=r.get('rule_id') or next((row['rule_id'] for row in self.phys_incidents() if row['id']==r.get('incident_id')),None))
            except (ValueError,TypeError):return {'error':'previous_model_report_failed_current_validation; run analysis again'}
        # The report is already allowlisted/redacted by the AI context pipeline, so the
        # full advisory can be shown; it never contains raw logs or secrets.
        return r

    def phys_response_evidence(self,iid):
        if not isinstance(iid,str) or not re.fullmatch('[0-9a-f]{32}',iid):return {'incident':None,'audit':[],'reports':[]}
        audit=[];reports=[]
        if PHYS_DB.exists():
            with sqlite3.connect(PHYS_DB.resolve().as_uri()+'?mode=ro',uri=True,timeout=2) as db:
                for stamp,event,details in db.execute('SELECT timestamp,event_type,details FROM audit WHERE incident=? ORDER BY seq DESC LIMIT 20',(iid,)):
                    data=json.loads(details)
                    audit.append({'timestamp':stamp,'event_type':event,'details':{k:data[k] for k in ('action','artifact','verification','records','available_action','target','analysis_incident','rejection_code','failure_code','approval_basis','operator','analyst_reason','command_id','policy_id','http_isolated','hold_retained','mode') if k in data}})
        paths=[]
        for folder in ('investigations','network'):
            paths.extend((ROOT/'evidence/local/soar'/folder).glob(iid+'-*.json'))
        for path in sorted(paths,key=lambda p:p.stat().st_mtime,reverse=True)[:3]:
            if path.stat().st_size>300000:continue
            try:reports.append(json.loads(path.read_text(encoding='utf-8')))
            except (OSError,ValueError):continue
        return {'incident':iid,'audit':list(reversed(audit)),'reports':reports}

    def soar_api(self,kind,iid=None):
        """Read-only SOAR views derived from the real audit journal (no writes, no fabricated steps)."""
        from soar import runs,playbooks
        with self.lock: jobs={'job':dict(self.job),'ai_job':dict(self.ai_job)}
        if not PHYS_DB.exists():return {'error':'soar_journal_missing'}
        conn=sqlite3.connect(PHYS_DB.resolve().as_uri()+'?mode=ro',uri=True,timeout=2)
        try:
            conn.execute('PRAGMA query_only=ON')
            if kind=='overview':return dict(runs.overview(conn,jobs),server_time=utc())
            if kind=='runs':return {'runs':runs.history(conn)}
            if kind=='playbooks':return {'playbooks':playbooks.for_json(conn),
                'engine':'SOAR là package Python soar/, ghi nhật ký vào SQLite; dự án này không dùng n8n.'}
            if kind=='run':return dict(runs.build_run(conn,iid,self.phys_report(iid),jobs),server_time=utc())
            raise ValueError('unsupported_soar_view')
        finally:conn.close()

    def ip_block_actions(self,iid):
        """Block/unblock events the admin helper recorded for this incident (read-only)."""
        f=ROOT/'evidence/local/firewall/actions.ndjson'
        if not f.exists(): return []
        out=[]
        for line in f.read_text(encoding='utf-8',errors='ignore').splitlines():
            try: e=json.loads(line)
            except ValueError: continue
            if e.get('incident')==iid and e.get('event') in ('blocked','unblocked'):
                out.append({'event':e['event'],'ip':e.get('ip'),'operator':e.get('operator'),'utc':e.get('utc')})
        return out

    def firewall_sources(self,alert_time):
        """Correlate the admin-exported firewall log with the alert window: per-IP connection counts to
        TCP 8883, each IP classified as the ESP32 device network, the Kali attacker network, or other.
        This is the agent actively tracing the real source behind the Docker NAT address Suricata saw."""
        f=ROOT/'evidence/local/firewall/pfirewall-tail.log'
        if alert_time is None or not f.exists():
            return {'available':False,'reason':'no_firewall_log_exported','window_seconds':120,'sources':[]}
        t0=datetime.fromtimestamp(alert_time); window=120
        counts={}; first={}; last={}
        for line in f.read_text(encoding='utf-8',errors='ignore').splitlines():
            p=line.split()
            if len(p)<8 or p[2]!='ALLOW' or p[3]!='TCP' or p[7]!='8883': continue
            try: ts=datetime.strptime(p[0]+' '+p[1],'%Y-%m-%d %H:%M:%S')
            except ValueError: continue
            if abs((ts-t0).total_seconds())>window: continue
            ip=p[4]
            counts[ip]=counts.get(ip,0)+1
            first.setdefault(ip,ts); last[ip]=ts
        def classify(ip):
            if ip.startswith('10.217.38.'): return 'thiết bị / mạng nội bộ của broker'
            if ip.startswith('192.168.42.'): return 'mạng VMnet8 (máy tấn công Kali)'
            return 'nguồn khác'
        rows=[{'ip':ip,'connections':counts[ip],'role':classify(ip),
               'span_seconds':round((last[ip]-first[ip]).total_seconds(),1)}
              for ip in counts]
        rows.sort(key=lambda x:-x['connections'])
        return {'available':True,'window_seconds':window,'nat_address':'172.20.0.1',
                'alert_time_utc':t0.strftime('%Y-%m-%dT%H:%M:%SZ'),'sources':rows}

    def identity_view(self,actor):
        """Read-only view of the broker permissions of one allowlisted MQTT account, from the live ACL.
        Cached briefly so polling does not run a container command on every refresh."""
        from soar.broker_policy import TARGETS, DockerBroker, identity_directives
        if actor not in TARGETS: return None
        now=time.monotonic(); cached=self.acl_cache.get(actor)
        if cached and now-cached[0]<20: return cached[1]
        try:
            _,acl=DockerBroker().read()
            lines=identity_directives(acl,actor)
            if lines is None: view={'account':actor,'error':'no_single_identity_block'}
            else: view={'account':actor,'rules':lines,'restricted':'topic deny #' in lines,'checked_at':utc()}
        except Exception as exc:
            view={'account':actor,'error':str(exc)[:120] or type(exc).__name__}
        self.acl_cache[actor]=(now,view)
        return view

    def phys_snapshot(self,iid=None):
        with self.lock: job=dict(self.job); ai_job=dict(self.ai_job)
        state,events=self.phys_device()
        incidents=self.phys_incidents()
        row=next((r for r in incidents if r['id']==iid),None) if iid else None
        identity=self.identity_view(row['actor']) if row else None
        network_sources=self.firewall_sources(row['alert_time']) if row and row['rule_id'] in ('110170','110171') else None
        ip_actions=self.ip_block_actions(iid) if iid else []
        from soar.light_response import load as light_load
        from soar.engine import Engine
        light_engine=Engine(ROOT/'evidence/local/soar',object())
        try:light_policy=light_load(light_engine)
        finally:light_engine.db.close()
        return {'light_policy':light_policy,'job':job,'ai_job':ai_job,'device':state,'events':events,'incidents':incidents,
            'soar_evidence':self.phys_response_evidence(iid),'ai_report':self.phys_report(iid),'monitor':dict(self.monitor.state) if self.monitor else None,'identity':identity,'network_sources':network_sources,'ip_actions':ip_actions,'server_time':utc()}

    def _soar_two_step(self,incident,soar_action,reason):
        row=next((r for r in self.phys_incidents() if r['id']==incident),None)
        if not row or row['actor'] not in ('physical01-tester','esp32-s3-01','lab-denied-test','lab-rate-test'):
            raise ValueError('response_target_not_allowlisted')
        target=row['actor']
        out=self.run_fixed(['-m','soar','approve',incident,'--action',soar_action,
            '--confirm-target',target,'--reason',reason],capture=True)
        approval_file=json.loads(out)['approval_file']
        self.run_fixed(['-m','soar','execute',incident,'--action',soar_action,'--approval-file',approval_file])

    def _soar_close_reset(self,incident,operator,reason):
        self._soar_two_step(incident,'restore',reason)
        self.run_fixed(['-m','soar','close',incident,'--verification-note',
            'Dashboard analyst '+operator+': ACL restored; physical device recovery is not asserted'])

    def phys_action(self,action,payload):
        if action in ('arm_light','release_light'):
            operator=payload.get('operator','')
            if payload.get('consent') is not True or not isinstance(operator,str) or not 1<=len(operator)<=80 or any(ord(c)<32 for c in operator):
                raise ValueError('explicit_operator_approval_required')
            self.launch(action,lambda:self.run_fixed([str(ROOT/'scripts/light_defense.py'),
                'arm' if action=='arm_light' else 'release','--approve','--operator',operator]));return
        if action=='sync':
            self.launch('phys_sync',lambda:self.run_fixed(['-m','soar','sync'])); return
        incident=payload.get('incident')
        if not isinstance(incident,str) or not re.fullmatch('[0-9a-f]{32}',incident):
            raise ValueError('invalid_incident_id')
        if not any(row['id']==incident for row in self.phys_incidents()):
            raise ValueError('unknown_physical01_incident')
        if action in ('collect_network','collect_evidence'):
            self.launch('network_collection',lambda:self.run_fixed([str(ROOT/'scripts/collect_defense_evidence.py'),incident])); return
        if action=='analyze':
            def investigate_task():
                # Build the correlated evidence snapshot first so the agent sees the alert and
                # device attack chain, not just the bare incident row. Fail if SIEM is unavailable.
                self.run_fixed([str(ROOT/'scripts/snapshot_ai_context.py'),incident])
                self.run_fixed([str(ROOT/'scripts/analyze_incident.py'),incident])
                self.run_fixed([str(ROOT/'scripts/collect_defense_evidence.py'),incident,'--from-agent'])
            self.launch('phys_analyze',investigate_task)
            self.ai_job['incident']=incident
            return
        if action=='confirm_physical':
            # Operator records a direct observation of the device (light/fan) so the next AI analysis
            # can mark the physical effect as human-confirmed instead of 'chưa xác minh'.
            operator=payload.get('operator','')
            observed=payload.get('observed')
            if payload.get('consent') is not True or not isinstance(operator,str) or not 1<=len(operator)<=80 or any(ord(c)<32 for c in operator):
                raise ValueError('explicit_operator_approval_required')
            from soar.engine import Engine
            engine=Engine(ROOT/'evidence/local/soar',object())
            try:
                kind='light_physical_impact_operator_confirmed' if observed is not False else 'light_physical_impact_operator_denied'
                engine.audit(incident,kind,operator=operator,
                    observation=('Quan sát trực tiếp: thiết bị ĐỔI trạng thái theo lệnh' if observed is not False
                                 else 'Quan sát trực tiếp: thiết bị KHÔNG đổi trạng thái'))
                engine.flush_audit()
            finally:engine.db.close()
            return
        if action=='reject_response':
            operator=payload.get('operator','');note=payload.get('reason')
            if payload.get('consent') is not True or not isinstance(operator,str) or not 1<=len(operator)<=80 or any(ord(c)<32 for c in operator):
                raise ValueError('explicit_operator_decision_required')
            if not isinstance(note,str) or not 5<=len(note)<=300 or any(ord(c)<32 for c in note):
                raise ValueError('invalid_rejection_reason')
            from soar.engine import Engine
            engine=Engine(ROOT/'evidence/local/soar',object())
            try:
                engine.reject(incident,operator,note);engine.flush_audit()
            finally:engine.db.close()
            return
        # Mutating Defender actions need explicit operator consent; the containment
        # target is fixed server-side and never taken from the client.
        if payload.get('consent') is not True: raise ValueError('explicit_consent_required')
        operator=payload.get('operator','')
        if not isinstance(operator,str) or not 1<=len(operator)<=80 or any(ord(c)<32 for c in operator):
            raise ValueError('invalid_operator')
        reason='Dashboard analyst '+operator+': Wazuh evidence reviewed'
        if action in ('firewall_block','firewall_unblock'):
            # Request only: the admin helper (scripts/firewall_ip_helper.ps1) applies the rule.
            ip=payload.get('ip','')
            if not isinstance(ip,str) or not re.fullmatch(r'(\d{1,3})(\.\d{1,3}){3}',ip) or any(int(x)>255 for x in ip.split('.')):
                raise ValueError('invalid_ip')
            req_dir=ROOT/'evidence/local/firewall/requests'; req_dir.mkdir(parents=True,exist_ok=True)
            request_id=secrets.token_hex(8)
            body={'request_id':request_id,'action':'block' if action=='firewall_block' else 'unblock','ip':ip,
                  'incident':incident,'operator':operator,'utc':utc()}
            (req_dir/(request_id+'.json')).write_text(json.dumps(body,ensure_ascii=False),encoding='utf-8')
            return
        if action=='restore_acl':
            # Analyst-approved restore of the contained identity's ACL (runs the same
            # approve+execute path as containment, with restore semantics).
            row=next((r for r in self.phys_incidents() if r['id']==incident),None)
            if not row or row['status']!='contained_pending_verification' or row['actor'] not in ('physical01-tester','esp32-s3-01','lab-denied-test','lab-rate-test'):
                raise ValueError('restore_not_available_for_incident')
            restore_reason='Dashboard analyst '+operator+': restore ACL after demo containment'
            self.launch('restore_acl',lambda:self._soar_two_step(incident,'restore',restore_reason)); return
        if action=='recover_light_analyst':
            note=payload.get('reason')
            if not isinstance(note,str) or not 20<=len(note)<=300 or any(ord(c)<32 for c in note):
                raise ValueError('explicit_analyst_recovery_reason_required')
            self.launch(action,lambda:self.run_fixed([str(ROOT/'scripts/light_defense.py'),'recover',
                '--incident',incident,'--approve','--operator',operator,'--analyst-override-reason',note]));return
        if action in ('recover_light','confirm_light'):
            self.launch(action,lambda:self.run_fixed([str(ROOT/'scripts/light_defense.py'),
                'recover' if action=='recover_light' else 'confirm-physical','--incident',incident,
                '--approve','--operator',operator]));return
        if action=='close_review':
            self.launch('close_review',lambda:self.run_fixed(['-m','soar','close-review',incident,
                '--verification-note','Analyst '+operator+': reviewed collected SIEM evidence; no physical recovery assertion']))
            return
        if action=='contain':
            report=self.phys_report(incident) or {}
            row=next(r for r in self.phys_incidents() if r['id']==incident)
            plans=report.get('response_proposals') or []
            if report.get('backend') not in ('ollama_agent','openai_agent') or not row.get('actionable') or not any(p.get('soar_action')=='restrict' and p.get('target')==row.get('actor') and p.get('executable_after_approval') is True for p in plans):
                raise ValueError('validated_agent_containment_proposal_required')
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
        self.send_header('X-Defense-Revision',DEFENSE_REVISION)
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
        elif path in ('/app.js','/overview.js','/style.css'):
            mime='text/javascript; charset=utf-8' if path.endswith('.js') else 'text/css; charset=utf-8'
            self.send(200,(ASSETS/path[1:]).read_bytes(),mime)
        elif path=='/api/state': self.send(200,self.server.controller.snapshot())
        elif path in ('/defender','/console'):
            # Main console: one AI Security Agent + one five-stage SOAR workflow (same backend APIs).
            html=(ASSETS/'console.html').read_text(encoding='utf-8').replace('__CSRF_TOKEN__',self.server.controller.token)
            self.send(200,html,'text/html; charset=utf-8')
        elif path in ('/console.js','/console.css'):
            self.send(200,(ASSETS/path[1:]).read_bytes(),'text/javascript; charset=utf-8' if path.endswith('.js') else 'text/css; charset=utf-8')
        elif path in ('/physical01','/tamper'):
            # Previous full Defender page, kept untouched as the technical view.
            html=(ASSETS/'physical01.html').read_text(encoding='utf-8').replace('__CSRF_TOKEN__',self.server.controller.token)
            self.send(200,html,'text/html; charset=utf-8')
        elif path=='/soar':
            # The separate SOAR page is retired: its workflow now lives inside Defender.
            q=urlsplit(self.path).query
            self.send_response(302); self.send_header('Location','/defender'+('?'+q if q else '')); self.send_header('Content-Length','0'); self.end_headers()
        elif path.startswith('/api/soar/'):
            view=path[len('/api/soar/'):]
            iid=parse_qs(urlsplit(self.path).query).get('incident',[None])[0]
            if view=='run' and (iid is None or not re.fullmatch('[0-9a-f]{32}',iid)):self.send(400,{'error':'invalid_incident'});return
            try:self.send(200,self.server.controller.soar_api(view,iid))
            except ValueError as exc:self.send(404 if str(exc)=='unknown_incident' else 400,{'error':str(exc)})
            except (OSError,sqlite3.Error):self.send(503,{'error':'soar_journal_unavailable'})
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
    print('Defense revision: '+DEFENSE_REVISION,flush=True)
    from soar.monitor import Monitor
    from scripts.ensure_sensor_namespace import check as check_sensor_namespace
    server.controller.monitor=Monitor(ROOT,server.controller,namespace_check=lambda:check_sensor_namespace(repair=True))
    server.controller.monitor.recover_pending()
    threading.Thread(target=server.controller.monitor.run,daemon=True).start()
    print('IoT Security Operations: http://127.0.0.1:'+str(server.server_port),flush=True)
    print('Closing the dashboard does not terminate an active scenario or rollback process.',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally:
        server.controller.monitor.stop.set()
        server.server_close()
