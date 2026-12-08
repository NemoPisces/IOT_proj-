"""Bounded SC01 rehearsal using existing services. No response execution."""
from datetime import datetime
import json
import subprocess
import sys
import time
import uuid

from . import services as svc
from .core import ROOT, Run, Stopped, exclusive_run, utc
from soar.engine import Engine


def stamp(value):
    return datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()


def select_events(events, since, event_type, actor=None):
    selected=[]
    for event in events:
        if (event.get('source')!='mosquitto' or event.get('event_type')!=event_type
            or stamp(event['collected_at'])<stamp(since)):
            continue
        payload=event.get('payload',{})
        if actor is not None and (payload.get('actor_id')!=actor or payload.get('topic')!=svc.TARGET_TOPIC
            or payload.get('identity_basis')!='broker_username_as_clientid'):
            continue
        selected.append(event)
    return selected


def broker_events(event_type):
    output=svc.command(['docker','exec','hybrid-iot-security-collector-1','python','-m',
        'collector.inspect_events','--event-type',event_type,'--last','100'])
    return [json.loads(line) for line in output.splitlines() if line]


def join_alerts(hits, events, rule):
    # Exact normalized source-event identity; do not join merely by rule description.
    ids={event['event_id'] for event in events}
    return [hit for hit in hits if str(hit['_source'].get('rule',{}).get('id'))==rule
            and hit['_source'].get('data',{}).get('event_id') in ids]


def pause(run,seconds):
    until=time.monotonic()+seconds
    while time.monotonic()<until:
        run.check_stop(); time.sleep(min(.2,max(0,until-time.monotonic())))


def execute(ai_backend='auto',step_mode=False):
    if ai_backend not in ('auto','fallback'): raise ValueError('invalid_ai_backend')
    with exclusive_run():
        run=Run()
        run.data['step_mode']=bool(step_mode); run.save()
        print(json.dumps({'run_id':run.id,'evidence_directory':str(run.folder)}),flush=True)
        try:
            workflow(run,ai_backend)
        except (Stopped,KeyboardInterrupt):
            run.data.update(simulation_status='STOPPED',result='NOT_RUN')
            run.event('simulation_stopped','NOT_RUN')
        except Exception as exc:
            # Record exception class only; subprocess/credentials must not leak.
            run.data.update(state='FAILED',result='FAIL',error=type(exc).__name__)
            run.event('runner_failed','FAIL',details={'error':type(exc).__name__})
        finally:
            run.data['presentation']={'status':'FINISHED','gate':None}
            run.save(); run.report()
        return run


def workflow(run,ai_backend):
    ready=svc.readiness()
    ref=run.artifact('readiness.json',ready)
    if ready['status']!='READY':
        run.step('baseline','NOT_RUN','Readiness prerequisites not satisfied',[ref]); return
    run.check_stop()
    backend=svc.DockerBroker(); container,acl=backend.read(); before_hash=svc.digest(acl)
    members=svc.credentials()
    # The credentials file contains username -> password strings; no export.
    def probe(actor,payload,topic):
        run.check_stop()
        return svc.probe(actor,members[actor],json.dumps(payload),topic)
    normal_probe={'scenario_probe':True,'run_id':run.id,'purpose':'non_command_permission_check'}
    baseline=svc.device_events()
    control=probe(svc.CONTROL_ACTOR,normal_probe,svc.CONTROL_TOPIC)
    own=probe(svc.TEST_ACTOR,normal_probe,'lab/test/lab-denied-test/events')
    ref=run.artifact('baseline.json',{'device_events':baseline[-5:],'control_probe':control,
        'test_identity_own_topic':own,'broker_container':container,'acl_sha256':before_hash,
        'transport':'authenticated MQTT over TCP loopback; not TLS LAN'})
    if not all(item['connack']==0 and item['puback'] in (0,16) for item in (control,own)):
        run.step('baseline','FAIL','Permitted probe rejected',[ref]); raise RuntimeError('baseline_failed')
    run.step('baseline','PASS','Fresh simulated device events and permitted publishes',[ref])
    run.gate('authentication')
    started=utc(); simulation_deadline=time.monotonic()+60
    attempts=[]
    for number in range(2):
        run.check_stop()
        if time.monotonic()>simulation_deadline: raise RuntimeError('simulation_timeout')
        if number: pause(run,1)
        ack=svc.probe(svc.INVALID_USER,svc.INVALID_PASSWORD)
        attempts.append({'timestamp':utc(),'trusted_actor':None,'ack':ack})
        run.event('authentication_result','DENIED' if ack['connack'] in (134,135) else 'UNEXPECTED',
            details={'attempt':number+1,'connack':ack['connack'],'identity_basis':'unauthenticated_identity_unknown'})
    ref=run.artifact('authentication.json',{'attempts':attempts,'attribution':'untrusted attempted identity; time-window correlation only'})
    passed=all(item['ack']['connack'] in (134,135) for item in attempts)
    run.step('authentication_attempts','PASS' if passed else 'FAIL','Exactly two fixed fake authentication attempts',[ref])
    if not passed: raise RuntimeError('unexpected_auth_acceptance')
    run.gate('publish')
    # Operator presentation time is outside the hard active-traffic budget.
    simulation_deadline=time.monotonic()+60
    cid=uuid.uuid4().hex
    payload={'command_id':cid,'issued_at':utc(),'ttl_seconds':10,'action':'set_state','on':False,
        'scenario_id':'SC01','run_id':run.id}
    run.check_stop()
    if time.monotonic()>simulation_deadline: raise RuntimeError('simulation_timeout')
    run.event('command_attempted','PENDING',actor=svc.TEST_ACTOR,
        details={'topic':svc.TARGET_TOPIC,'command':payload})
    denied=probe(svc.TEST_ACTOR,payload,svc.TARGET_TOPIC)
    run.event('command_acknowledged','DENIED' if denied['puback']==135 else 'UNEXPECTED',
        actor=svc.TEST_ACTOR,details={'topic':svc.TARGET_TOPIC,'ack':denied})
    attack_end=utc()
    ref=run.artifact('denied_publish.json',{'timestamp':attack_end,'trusted_actor':svc.TEST_ACTOR,
        'topic':svc.TARGET_TOPIC,'payload':payload,'ack':denied})
    passed=denied['connack']==0 and denied['puback']==135
    run.step('unauthorized_publish','PASS' if passed else 'FAIL','MQTT5 PUBACK Not authorized expected',[ref])
    if not passed: raise RuntimeError('acl_did_not_deny')
    run.data.update(simulation_status='COMPLETED',attack_window={'started':started,'ended':attack_end})
    run.save()
    # Attack traffic has stopped; this loop only reads evidence.
    deadline=time.monotonic()+50; auth=[]; denial=[]; auth_hits=[]; denial_hits=[]
    while time.monotonic()<deadline:
        run.check_stop()
        auth=select_events(broker_events('mqtt_authentication_rejected'),started,'mqtt_authentication_rejected')
        denial=select_events(broker_events('mqtt_publish_denied'),started,'mqtt_publish_denied',svc.TEST_ACTOR)
        hits=svc.alerts(started)
        auth_hits=join_alerts(hits,auth,'110102'); denial_hits=join_alerts(hits,denial,'110101')
        if len(auth)>=2 and denial and len(auth_hits)>=2 and denial_hits: break
        pause(run,2)
    ref=run.artifact('collector.json',{'authentication':auth,'denial':denial,
        'auth_attribution':'time window only; concurrent authentication errors cannot be excluded',
        'denial_attribution':'authenticated broker identity + topic + isolated run window; payload ID absent in broker log'})
    run.step('collector','PASS' if len(auth)>=2 and denial else 'FAIL','Normalized original broker events with offsets/hashes',[ref])
    ref=run.artifact('wazuh.json',{'authentication':auth_hits,'denial':denial_hits,
        'mapping':'Existing rule110101 historical SC02 label maps to master SC01; original document preserved'})
    run.step('wazuh','PASS' if len(auth_hits)>=2 and denial_hits else 'FAIL','Fresh indexed alerts joined by normalized source event_id',[ref])
    device=svc.device_events(limit=250)
    recent=[event for event in device if stamp(event['collected_at'])>=stamp(started)]
    execution=[event for event in recent if event.get('event_type')=='command_executed'
        and (event.get('correlation_id')==cid or event.get('payload',{}).get('command_id')==cid)]
    fresh=any(event.get('validation_status')=='valid' and not event.get('mqtt_retained') for event in recent)
    ref=run.artifact('device_observation.json',{'events':recent,'attempted_command_id':cid,
        'matching_execution_count':len(execution),'observation_ended':utc(),
        'limitation':'Bounded observation only; broker denial is primary prevention evidence'})
    run.step('device_nonexecution','PASS' if fresh and not execution else 'FAIL','Fresh device events; no matching command execution in recorded window',[ref])
    if not denial_hits or len(auth_hits)<2: raise RuntimeError('fresh_detection_missing')
    engine=Engine(ROOT/'evidence/local/soar',backend)
    try:
        iid=engine.ingest(denial_hits[0]); row=engine.get(iid)
        with engine.transaction():
            engine.audit(iid,'scenario_linked',scenario_id='SC01',run_id=run.id,target='plug-01',
                related_auth_alerts=[hit['_id'] for hit in auth_hits],source_event=denial[0]['event_id'])
        proposal=engine.execute(iid,dry_run=True)
        engine.flush_audit()
        run.data.update(incident_id=iid,state='AWAITING_APPROVAL',native_incident_state=row['status'])
        ref=run.artifact('incident.json',{key:row[key] for key in ('id','rule_id','actor','eligible','status','evidence')})
        run.step('incident','PASS','Created in existing shared SOAR store; authentication alerts linked in audit',[ref])
        ref=run.artifact('response_proposal.json',proposal)
        run.step('response_proposal','PASS','Dry-run only; no token, approval or broker mutation',[ref])
    finally: engine.db.close()
    run.gate('analysis')
    run.check_stop()
    run.event('analysis_started','PENDING',details={'backend_requested':ai_backend,'advisory_only':True})
    try:
        svc.command([sys.executable,str(ROOT/'scripts/snapshot_ai_context.py'),iid],timeout=45)
        metadata=json.loads(svc.command([sys.executable,str(ROOT/'scripts/analyze_incident.py'),iid,
            '--backend',ai_backend],timeout=240))
        report_path=ROOT/'evidence/local/ai/reports'/__import__('pathlib').Path(metadata['json_report']).name
        report=json.loads(report_path.read_text(encoding='utf-8'))
        ref=run.artifact('ai_analysis.json',{'metadata':metadata,'report':report,
            'scope':'Primary ACL incident. Related authentication attempts remain separate evidence, not proven same actor.'})
        run.step('ai','PASS','Read-only analysis; actual backend '+metadata['backend'],[ref])
    except Exception as exc:
        run.step('ai','FAIL','AI analysis unavailable: '+type(exc).__name__)
    run.check_stop()
    control=probe(svc.CONTROL_ACTOR,normal_probe,svc.CONTROL_TOPIC)
    current_container,current_acl=backend.read()
    after=svc.device_events()
    latest=after[-1] if after else {}
    age=time.time()-stamp(latest['collected_at']) if latest else 1e9
    stable=(control['connack']==0 and control['puback'] in (0,16) and current_container==container
        and svc.digest(current_acl)==before_hash and -5<=age<=25)
    ref=run.artifact('postcheck.json',{'control_probe':control,'acl_unchanged':svc.digest(current_acl)==before_hash,
        'broker_container_unchanged':current_container==container,'latest_device_event':latest,'latest_age_seconds':age})
    run.step('legitimate_client_recheck','PASS' if stable else 'FAIL','Permitted client and fresh simulated telemetry; original broker/ACL preserved',[ref])
    for step in ('containment','recovery','closure'):
        run.step(step,'NOT_RUN','Requires explicit operator approval and verified response/recovery; no shared ACL change authorized')
    run.data['result']='FAIL' if any(value['result']=='FAIL' for value in run.data['steps'].values()) else 'NOT_RUN'
    run.data['evidence_refs']=[ref for value in run.data['steps'].values() for ref in value['evidence_refs']]
    run.save()
