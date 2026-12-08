"""Offline safety checks; never take live MQTT identities or stop containers."""
import importlib.util
import json
from pathlib import Path
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scenario-runner'))
from scenarios import core, services, sc01


@pytest.mark.parametrize('value',['../x','A'*32,'a'*31,'a'*33,None,42])
def test_run_id_rejects_untrusted_paths(value):
    with pytest.raises(ValueError): core.run_id(value)


@pytest.mark.parametrize('user,topic',[
    ('command-gateway',services.TARGET_TOPIC),('node-red',services.TARGET_TOPIC),
    (services.TEST_ACTOR,'lab/devices/esp32-s3-01/commands'),
    (services.TEST_ACTOR,'lab/devices/smoke-01/commands')])
def test_probes_never_use_physical_topics_or_live_service_identities(user,topic):
    with pytest.raises(ValueError): services.probe(user,'unused','{}',topic)


def test_evidence_and_stop(tmp_path,monkeypatch):
    monkeypatch.setattr(core,'ROOT',tmp_path)
    run=core.Run(directory=tmp_path/'runs')
    ref=run.artifact('input.json',{'result':'real'})
    run.event('test','PASS',refs=[ref])
    event=json.loads((run.folder/'events.ndjson').read_text())
    assert set(('scenario_id','run_id','timestamp','target','trusted_actor','event_type','result','evidence_refs'))<=event.keys()
    assert event['trusted_actor'] is None and len(ref['sha256'])==64
    assert all(item['result']=='NOT_RUN' for item in run.data['steps'].values())
    (run.folder/'STOP_REQUESTED').touch()
    with pytest.raises(core.Stopped): run.check_stop()
    with pytest.raises(ValueError): run.artifact('../escape.json',{})


def test_source_identity_join_does_not_trust_matching_rule_alone():
    events=[{'event_id':'actual'}]
    hits=[{'_source':{'rule':{'id':'110101'},'data':{'event_id':'other'}}},
          {'_source':{'rule':{'id':'110101'},'data':{'event_id':'actual'}}}]
    assert sc01.join_alerts(hits,events,'110101')==hits[1:]


def test_auth_correlation_preserves_unknown_actor():
    event={'event_id':'1','source':'mosquitto','event_type':'mqtt_authentication_rejected',
        'collected_at':'2026-11-01T10:00:01Z','payload':{'actor_id':None}}
    result=sc01.select_events([event],'2026-11-01T10:00:00Z','mqtt_authentication_rejected')
    assert result==[event] and result[0]['payload']['actor_id'] is None


def test_denial_requires_trusted_broker_identity_and_exact_target():
    event={'source':'mosquitto','event_type':'mqtt_publish_denied','collected_at':'2026-11-01T10:00:01Z',
        'payload':{'actor_id':services.TEST_ACTOR,'topic':services.TARGET_TOPIC}}
    assert not sc01.select_events([event],'2026-11-01T10:00:00Z','mqtt_publish_denied',services.TEST_ACTOR)
    event['payload']['identity_basis']='broker_username_as_clientid'
    assert sc01.select_events([event],'2026-11-01T10:00:00Z','mqtt_publish_denied',services.TEST_ACTOR)==[event]


def test_not_ready_workflow_has_no_mqtt_side_effects(tmp_path,monkeypatch):
    monkeypatch.setattr(core,'ROOT',tmp_path)
    run=core.Run(directory=tmp_path/'runs')
    monkeypatch.setattr(services,'readiness',lambda:{'status':'NOT_READY'})
    monkeypatch.setattr(services,'probe',lambda *a,**k:pytest.fail('Network probe forbidden'))
    sc01.workflow(run,'fallback')
    assert run.data['steps']['baseline']['result']=='NOT_RUN'
    assert run.data['incident_id'] is None


def test_mqtt_reconnection_is_disabled(monkeypatch):
    # A rejected CONNECT must never silently turn into repeated auth attempts.
    seen={}
    def client(*args,**kwargs):
        seen.update(kwargs)
        raise RuntimeError('mock_stop_before_network')
    monkeypatch.setattr(services.mqtt,'Client',client)
    with pytest.raises(RuntimeError): services.probe(services.INVALID_USER,'fixed')
    assert seen['reconnect_on_failure'] is False


def test_export_excludes_secrets_and_symlinks(tmp_path,monkeypatch):
    spec=importlib.util.spec_from_file_location('scenario_cli',ROOT/'scripts/run_scenario.py')
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    monkeypatch.setattr(core,'ROOT',tmp_path)
    run=core.Run(directory=tmp_path/'runs')
    (run.folder/'secret.key').write_text('NEVER_EXPORT')
    (run.folder/'credentials.json').write_text('{"secret":"NEVER_EXPORT"}')
    archive=module.export(run)
    import zipfile
    with zipfile.ZipFile(archive) as stream:
        assert 'secret.key' not in stream.namelist()
        assert 'credentials.json' not in stream.namelist()
        assert 'checksums.json' in stream.namelist()
        assert 'run.json' in stream.namelist()


def test_pipeline_integration_uses_shared_engine_without_response_execution(tmp_path,monkeypatch):
    """Synthetic fixtures test orchestration; not evidence of live deployment."""
    from soar.broker_policy import digest
    monkeypatch.setattr(core,'ROOT',tmp_path)
    monkeypatch.setattr(sc01,'ROOT',tmp_path)
    now=core.utc()
    acl='user lab-denied-test\ntopic write lab/test/lab-denied-test/events\n'
    class Broker:
        def read(self): return 'fixture-broker',acl
        def replace(self,*args): pytest.fail('Shared response must never execute')
    monkeypatch.setattr(services,'DockerBroker',Broker)
    monkeypatch.setattr(services,'readiness',lambda:{'status':'READY'})
    monkeypatch.setattr(services,'credentials',lambda:{services.TEST_ACTOR:'fixture-only',services.CONTROL_ACTOR:'fixture-only'})
    monkeypatch.setattr(sc01,'pause',lambda *args:None)
    calls=[]
    def probe(user,password,payload=None,topic=None):
        calls.append((user,topic))
        return {'connack':135 if user==services.INVALID_USER else 0,
                'puback':135 if topic==services.TARGET_TOPIC else 0}
    monkeypatch.setattr(services,'probe',probe)
    monkeypatch.setattr(services,'device_events',lambda **kw:[{'event_type':'telemetry','collected_at':core.utc(),
        'validation_status':'valid','simulated':True,'mqtt_retained':False}])
    def source(kind,eid):
        return {'event_id':eid,'event_type':kind,'source':'mosquitto','collected_at':core.utc(),
            'identity_basis':'local_broker_log','device_id':None,'payload':{'actor_id':services.TEST_ACTOR,
            'topic':services.TARGET_TOPIC,'identity_basis':'broker_username_as_clientid'}}
    auth=[source('mqtt_authentication_rejected','auth1'),source('mqtt_authentication_rejected','auth2')]
    for event in auth: event['payload']['actor_id']=None
    denial=[source('mqtt_publish_denied','denial')]
    def broker_events(kind):
        values=denial if kind=='mqtt_publish_denied' else auth
        for event in values: event['collected_at']=core.utc()
        return values
    monkeypatch.setattr(sc01,'broker_events',broker_events)
    def hit(event,rule):
        return {'_index':'wazuh-alerts-fixture','_id':event['event_id'],'_source':{
            'timestamp':now,'rule':{'id':rule},'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},
            'location':'/iot/events.ndjson','data':event}}
    monkeypatch.setattr(services,'alerts',lambda *args:[hit(denial[0],'110101')]+[hit(e,'110102') for e in auth])
    report=tmp_path/'evidence/local/ai/reports/fixture.json'
    report.parent.mkdir(parents=True); report.write_text('{}')
    monkeypatch.setattr(services,'command',lambda *args,**kw:json.dumps({'backend':'rule_based_fallback',
        'json_report':str(report),'can_execute':False,'can_approve':False}))
    run=core.Run(directory=tmp_path/'runs')
    sc01.workflow(run,'fallback')
    assert len([c for c in calls if c[0]==services.INVALID_USER])==2
    assert len([c for c in calls if c[1]==services.TARGET_TOPIC])==1
    assert run.data['state']=='AWAITING_APPROVAL' and run.data['result']=='NOT_RUN'
    assert run.data['steps']['wazuh']['result']=='PASS'
    assert run.data['steps']['containment']['result']=='NOT_RUN'
    import sqlite3
    with sqlite3.connect(tmp_path/'evidence/local/soar/incidents.sqlite3') as conn:
        assert conn.execute('SELECT count(*) FROM approvals').fetchone()[0]==0


@pytest.mark.parametrize('fail_probe',[False,True])
def test_approved_response_restores_original_acl_even_when_probe_fails(tmp_path,monkeypatch,fail_probe):
    from scenarios import response
    from soar.engine import Engine
    from soar.broker_policy import digest
    monkeypatch.setattr(core,'ROOT',tmp_path)
    monkeypatch.setattr(response,'ROOT',tmp_path)
    acl='user lab-denied-test\ntopic write lab/test/lab-denied-test/events\n'
    class Broker:
        current=acl
        changes=0
        def read(self): return 'fixture-broker',self.current
        def replace(self,container,expected,candidate):
            assert expected==digest(self.current)
            self.current=candidate; self.changes+=1
    backend=Broker()
    run=core.Run(directory=tmp_path/'runs')
    run.artifact('baseline.json',{'broker_container':'fixture-broker','acl_sha256':digest(acl)})
    now=core.utc()
    hit={'_index':'wazuh-alerts-fixture','_id':'fixture','_source':{'timestamp':now,'rule':{'id':'110101'},
        'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/iot/events.ndjson','data':{
        'source':'mosquitto','event_type':'mqtt_publish_denied','identity_basis':'local_broker_log',
        'payload':{'actor_id':services.TEST_ACTOR,'identity_basis':'broker_username_as_clientid'}}}}
    engine=Engine(tmp_path/'evidence/local/soar',backend)
    run.data['incident_id']=engine.ingest(hit); engine.db.close()
    for step in run.data['steps']: run.data['steps'][step]['result']='PASS'
    monkeypatch.setattr(services,'credentials',lambda:{services.TEST_ACTOR:'fake',services.CONTROL_ACTOR:'fake'})
    def probe(actor,password,payload,topic):
        if actor==services.TEST_ACTOR and 'topic deny #' in backend.current:
            if fail_probe: raise TimeoutError('fixture_probe_failure')
            return {'connack':0,'puback':135}
        return {'connack':0,'puback':0}
    monkeypatch.setattr(services,'probe',probe)
    monkeypatch.setattr(services,'device_events',lambda:[{'collected_at':core.utc()}])
    response.approved_response(run,'fixture-operator',backend)
    assert backend.current==acl and backend.changes==2
    if fail_probe:
        assert run.data['result']=='FAIL' and run.data['state']=='FAILED'
    else:
        assert run.data['result']=='PASS' and run.data['state']=='CLOSED'
