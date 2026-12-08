"""Explicit operator-approved SC01 containment, bounded probes and rollback."""
import json
import time
from . import services as svc
from .core import ROOT, Run, exclusive_run, utc
from soar.engine import Engine


def approved_response(run,operator,backend=None):
    """Caller must obtain explicit consent for BOTH temporary restriction and restore."""
    if not operator or len(operator)>80: raise ValueError('operator_required')
    if not run.data.get('incident_id') or run.data['steps']['wazuh']['result']!='PASS':
        raise ValueError('verified_detection_required')
    backend=backend or svc.DockerBroker()
    baseline=json.loads((run.folder/'baseline.json').read_text(encoding='utf-8'))
    container,acl=backend.read()
    if container!=baseline['broker_container'] or svc.digest(acl)!=baseline['acl_sha256']:
        raise ValueError('baseline_changed_requires_fresh_review')
    engine=Engine(ROOT/'evidence/local/soar',backend)
    iid=run.data['incident_id']; evidence={'operator':operator,'approved_utc':utc(),
        'scope':'Temporary lab-denied-test restriction and immediate restoration only','probes':{}}
    members=svc.credentials()
    def probe(actor,topic):
        return svc.probe(actor,members[actor],json.dumps({'scenario_probe':True,'run_id':run.id}),topic)
    own='lab/test/lab-denied-test/events'
    def accepted(ack): return ack['connack']==0 and ack['puback'] in (0,16)
    try:
        row=engine.get(iid)
        if row['actor']!=svc.TEST_ACTOR or row['status']!='awaiting_approval':
            raise ValueError('unexpected_response_scope_or_state')
        run.data['state']='EXECUTING'; run.save()
        with engine.transaction():
            engine.audit(iid,'scenario_response_authorized',scenario_id='SC01',run_id=run.id,
                operator=operator,scope=evidence['scope'])
        try:
            token=engine.approve(iid,'restrict',operator,'User approved temporary SC01 lab identity containment and immediate recovery')
            evidence['restriction']=engine.execute(iid,token=token,dry_run=False)
            # ACL reload may be asynchronous; at most three QoS1 own-topic probes.
            attempts=[]
            for _ in range(3):
                ack=probe(svc.TEST_ACTOR,own); attempts.append(ack)
                if ack['puback']==135: break
                time.sleep(.5)
            evidence['probes']['restricted_own_topic']=attempts
            normal=probe(svc.CONTROL_ACTOR,svc.CONTROL_TOPIC)
            evidence['probes']['normal_during_containment']=normal
            contained=attempts[-1]['puback']==135 and accepted(normal)
            evidence['containment_verified']=contained
            run.step('containment','PASS' if contained else 'FAIL','Real own-topic denial and legitimate control probe during approved restriction')
            if contained: run.data['state']='CONTAINED'; run.save()
        finally:
            # Recovery is mandatory after any attempted change, including probe failure.
            row=engine.get(iid)
            if row['status'] in ('executing','reconciliation_required'):
                engine.reconcile(iid); row=engine.get(iid)
            if row['status']=='contained_pending_verification':
                token=engine.approve(iid,'restore',operator,'User approved immediate restoration of original SC01 ACL')
                evidence['restoration']=engine.execute(iid,action='restore',token=token,dry_run=False)
            elif row['status']!='restored_pending_verification':
                raise RuntimeError('rollback_requires_manual_reconciliation')
        attempts=[]
        for _ in range(3):
            ack=probe(svc.TEST_ACTOR,own); attempts.append(ack)
            if accepted(ack): break
            time.sleep(.5)
        normal=probe(svc.CONTROL_ACTOR,svc.CONTROL_TOPIC)
        actual_container,actual_acl=backend.read()
        device=svc.device_events()
        from .sc01 import stamp
        age=time.time()-stamp(device[-1]['collected_at']) if device else 1e9
        recovered=(accepted(attempts[-1]) and accepted(normal) and actual_container==container
            and svc.digest(actual_acl)==baseline['acl_sha256'] and -5<=age<=25)
        evidence.update(probes={**evidence['probes'],'restored_own_topic':attempts,'normal_after_recovery':normal},
            acl_restored=svc.digest(actual_acl)==baseline['acl_sha256'],latest_device_event_age_seconds=age,
            recovery_verified=recovered)
        ref=run.artifact('response_verification.json',evidence)
        run.data['steps']['containment']['evidence_refs']=[ref]
        run.event('containment_evidence','PASS' if evidence.get('containment_verified') else 'FAIL',
            actor=svc.TEST_ACTOR,refs=[ref])
        run.step('recovery','PASS' if recovered else 'FAIL','Original ACL hash and MQTT permissions restored; fresh plug telemetry',[ref])
        if recovered:
            run.data['state']='RECOVERED'
            engine.close_incident(iid,operator,'SC01 MQTT probes verified denied own-topic during containment, permitted own-topic after restore, normal client operational, original ACL restored')
            run.step('closure','PASS','Shared incident closed after recorded MQTT recovery verification',[ref])
            run.data.update(state='CLOSED',native_incident_state=engine.get(iid)['status'])
        else: run.data['state']='FAILED'
    except BaseException as exc:
        evidence['error']=type(exc).__name__
        ref=run.artifact('response_verification.json',evidence)
        # Do not report successful rollback solely because an exception was caught.
        try:
            _,current=backend.read()
            restored=svc.digest(current)==baseline['acl_sha256']
        except Exception: restored=False
        run.data['state']='FAILED' if restored else 'ROLLBACK_FAILED'
        run.step('recovery','FAIL','Response interrupted; consult shared incident journal and actual ACL',[ref])
    finally:
        engine.flush_audit(); engine.db.close()
        run.data['result']='PASS' if all(value['result']=='PASS' for value in run.data['steps'].values()) else 'FAIL'
        run.data['evidence_refs']=[ref for value in run.data['steps'].values() for ref in value['evidence_refs']]
        run.save(); run.report()
    return run
