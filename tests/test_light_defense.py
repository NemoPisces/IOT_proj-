"""Offline only: no test fixtures enter live SIEM or GPIO."""
from copy import deepcopy
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from collections import deque
from unittest.mock import Mock
import pytest
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'ai-agent'))
from soar.engine import Engine
from soar import light_response as light
from collector.gateway import Gateway,REQUEST,light_hold_active
from collector.storage import JsonlWriter
from ai_agent.context import build_context
from ai_agent.reasoning import response_proposals
NOW=1794474000
def stamp(n):return datetime.fromtimestamp(n,timezone.utc).isoformat()
def hit(n,mode='auto',motion=False,on=False,boot='boot'):
    return {'_index':'wazuh-alerts-offline','_id':str(n),'_source':{'timestamp':stamp(n),
        'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/iot/events.ndjson',
        'rule':{'id':'110180'},'data':{'source':'device','device_id':light.DEVICE,'event_type':'health',
            'simulated':False,'mqtt_retained':False,'duplicate_observed':False,'validation_status':'valid',
            'collected_at':stamp(n),'device_timestamp':stamp(n),'device_event_id':str(n),
            'device_metadata':{'boot_id':boot},'payload':{'light_mode':mode,'motion':motion,'light':on}}}}
def result(rows):return {'hits':{'total':{'relation':'eq','value':len(rows)},'hits':rows}}
@pytest.fixture
def environment(tmp_path,monkeypatch):
    clock=[NOW];monkeypatch.setattr(light.time,'time',lambda:clock[0])
    e=Engine(tmp_path/'evidence/local/soar',object(),clock=lambda:clock[0])
    rows=[hit(NOW)];query=lambda body:result(rows)
    light.arm(e,query,'analyst');yield e,rows,query,clock,tmp_path
    e.db.close()
def test_needs_explicit_auto_baseline(tmp_path):
    e=Engine(tmp_path,object(),clock=lambda:NOW)
    with pytest.raises(ValueError,match='baseline'):light.arm(e,lambda _:result([]),'analyst')
def test_detects_only_two_distinct_live_motion_samples(environment):
    e,rows,q,clock,_=environment;clock[0]+=10
    rows[:]=[hit(NOW+4,'manual',True),hit(NOW+7,'manual',True)]
    light.observe(e,q);light.observe(e,q)
    assert light.load(e)['status']=='detected'
    assert e.db.execute("select count(*) from audit where event_type='light_policy_violation'").fetchone()[0]==1
@pytest.mark.parametrize('samples',[
    [hit(NOW+4,'manual',False),hit(NOW+7,'manual',False)],
    [hit(NOW+4,'auto',True),hit(NOW+7,'auto',True)],
    [hit(NOW+4,'manual',True,True),hit(NOW+7,'manual',True,True)],
    [hit(NOW+4,'manual',True),hit(NOW+4,'manual',True)],
    [hit(NOW+4,'manual',True),hit(NOW+5,'manual',True)],
    [hit(NOW+4,'manual',True,boot='other'),hit(NOW+7,'manual',True,boot='other')],
    [hit(NOW+4,'manual',True),hit(NOW+5,'auto'),hit(NOW+7,'manual',True)]])
def test_does_not_infer_attack_from_insufficient_or_contradictory_states(environment,samples):
    e,rows,q,clock,_=environment;clock[0]+=10;rows[:]=deepcopy(samples)
    light.observe(e,q);assert light.load(e)['status']=='armed'
@pytest.mark.parametrize('field,value',[('mqtt_retained',True),('simulated',True),('test_fixture',True),('source','simulator'),('validation_status','rejected')])
def test_rejects_untrusted_producer(field,value):
    h=hit(NOW);h['_source']['data'][field]=value
    with pytest.raises(ValueError):light.state(h,now=NOW,fresh=True)
def test_rejects_delayed_telemetry():
    h=hit(NOW);h['_source']['data']['device_timestamp']=stamp(NOW-90)
    with pytest.raises(ValueError,match='delayed'):light.state(h,now=NOW,fresh=True)
def test_policy_expires(environment):
    e,rows,q,clock,_=environment;clock[0]+=1801
    light.observe(e,q);assert light.load(e)['status']=='armed'

def test_real_pir_low_between_motion_pulses_does_not_erase_lost_auto_mode(environment):
    e,rows,q,clock,_=environment;clock[0]+=12
    rows[:]=[hit(NOW+4,'manual',True),hit(NOW+6,'manual',False),hit(NOW+9,'manual',True),hit(NOW+11,'manual',False)]
    light.observe(e,q);assert light.load(e)['status']=='detected'
def test_hold_blocks_light_but_allows_auto_and_fans(tmp_path,monkeypatch):
    path=tmp_path/'light-hold.json';path.write_text(json.dumps({'active':True,'expires':NOW+300}))
    monkeypatch.setenv('LIGHT_HOLD_FILE',str(path));monkeypatch.setattr('collector.gateway.time.time',lambda:NOW)
    g=Gateway.__new__(Gateway);g.audit_writer=JsonlWriter(tmp_path/'audit.ndjson');g.boot=('boot',NOW);g.seen=deque(maxlen=128);g.rate=deque()
    client=Mock();client.publish.return_value=SimpleNamespace(rc=0)
    for i,fields in enumerate([{'action':'set_light','on':False},{'action':'set_light_mode','mode':'manual'},
        {'action':'set_light_mode','mode':'auto'},{'action':'set_fan','fan':1,'on':False}]):
        msg=SimpleNamespace(topic=REQUEST,retain=False,dup=False,payload=json.dumps(dict(fields,command_id=str(i),issued_at_epoch=NOW)).encode())
        g.message(client,None,msg)
    assert client.publish.call_count==2
    events=[json.loads(l) for l in g.audit_writer.path.read_text().splitlines()]
    assert [e['payload'].get('reason') for e in events[:2]]==['light_protection_hold']*2
def test_malformed_hold_fails_closed(tmp_path):
    p=tmp_path/'hold';p.write_text('{')
    assert light_hold_active(p,NOW)
def test_recovery_needs_model_proposal(environment):
    e,rows,q,clock,root=environment;publisher=Mock()
    with pytest.raises(ValueError,match='agent'):light.recover(e,'x',q,publisher,root,'analyst')
    publisher.assert_not_called()
def test_agent_has_supported_recovery_and_readonly_adapter():
    context={'incident':{'rule_id':'110200','actor':None,'status':'review_required','alert_time':stamp(NOW)}}
    plans=response_proposals({'recommendation_codes':['review_light_policy','restore_light_auto']},context,datetime.fromtimestamp(NOW,timezone.utc))
    assert plans[0]['soar_action']=='review_light_policy'
    assert plans[1]['executable_after_approval'] and plans[1]['requires_operator_approval']

def detection_case(environment):
    e,rows,q,clock,root=environment
    baseline=deepcopy(rows[0]);clock[0]+=10
    rows[:]=[hit(NOW+4,'manual',True),hit(NOW+7,'manual',True)]
    light.observe(e,q)
    record=e.db.execute("select event_id,timestamp,details from audit where event_type='light_policy_violation'").fetchone()
    primary={'_index':'wazuh-alerts-offline','_id':'policy-alert','_source':{
        'timestamp':record['timestamp'],'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},
        'location':'/soar/audit.ndjson','rule':{'id':'110200'},'data':{
            'source':'soar','event_type':'light_policy_violation','event_id':record['event_id'],
            'payload':json.loads(record['details'])}}}
    iid=e.ingest(primary);documents={h['_id']:h for h in [baseline,*rows,primary]}
    executed=[]
    def query(body):
        filters=body['query']['bool']['filter']
        ids=next((f['ids']['values'] for f in filters if 'ids' in f),None)
        if ids:return result([documents[i] for i in ids if i in documents])
        if any(f.get('term',{}).get('data.event_type')=='command_executed' for f in filters):return result(executed)
        return result(rows)
    return e,rows,query,clock,root,iid,executed,documents

def test_evidence_rechecks_actual_producer_documents(environment):
    e,rows,q,clock,root,iid,executed,documents=detection_case(environment)
    path=light.collect(e,iid,q)
    assert json.loads(Path(path).read_text())['physical_effect_verified'] is False
    documents[str(NOW+4)]['_source']['data']['payload']['motion']=False
    with pytest.raises(ValueError,match='changed'):light.verify(e,iid,q)

def test_recovery_requires_execution_and_new_auto_state(environment):
    e,rows,q,clock,root,iid,executed,documents=detection_case(environment)
    def publish(command):
        assert command['action']=='set_light_mode' and command['mode']=='auto'
        assert light_hold_active(root/'evidence/local/gateway/light-hold.json',clock[0])
        clock[0]+=1;rows[:]=[hit(clock[0],'auto',True,True)]
        executed.append({'_source':{'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},
            'data':{'source':'device','payload':{'action':'set_light_mode','actor_id':'node-red'}}}})
    outcome=light.recover(e,iid,q,publish,root,'analyst',True,wait=lambda _:None)
    assert outcome['status']=='restored_software_verified'
    assert 'physical_recovery_verified_by_operator' not in outcome
    with pytest.raises(ValueError,match='already_claimed'):
        light.recover(e,iid,q,publish,root,'analyst',True,wait=lambda _:None)

def test_publish_ack_without_execution_never_claims_recovery(environment):
    e,rows,q,clock,root,iid,executed,documents=detection_case(environment)
    def publish(command):
        clock[0]+=1;rows[:]=[hit(clock[0],'auto')]
    with pytest.raises(ValueError,match='confirmation_timeout'):
        light.recover(e,iid,q,publish,root,'analyst',True,wait=lambda _:None)
    assert light.load(e)['status']=='recovery_failed_hold_retained'
    assert light_hold_active(root/'evidence/local/gateway/light-hold.json',clock[0])
    assert not e.db.execute("select 1 from audit where event_type='light_auto_restored_verified'").fetchone()

def test_explicit_release_does_not_change_hardware(environment):
    e,rows,q,clock,root=environment
    session=light.load(e);light.write_hold(root,session)
    light.release(e,root,'analyst')
    assert not light_hold_active(root/'evidence/local/gateway/light-hold.json',clock[0])
    assert light.load(e)['status']=='released'

def test_incident_tool_exposes_capabilities_without_requiring_a_tool_flow(environment):
    from ai_agent.agent import ReadOnlyTools
    e,rows,q,clock,root,iid,executed,documents=detection_case(environment)
    row=e.get(iid);row['evidence']=json.loads(row['evidence'])
    context=build_context(row,documents['policy-alert'])
    bundle=ReadOnlyTools(context).call('get_incident',{})
    assert any(p['soar_action']=='restore_light_auto' for p in bundle['response_capabilities'])
    assert bundle['agent_has_changed_device_or_acl'] is False

def test_agent_cannot_claim_the_minimum_duration_is_an_exact_measurement():
    from ai_agent.agent import validate_assessment
    raw={'summary':'Hai trạng thái cách nhau 2 giây.', 'suspected_causes':['Cấu hình manual.'],
        'evidence_refs':['alert:known'],'uncertainty':['Chưa rõ ý đồ.'],
        'recommendation_codes':['review_light_policy'],'confidence':'medium'}
    with pytest.raises(ValueError,match='light_duration_requires_measured_metrics'):
        validate_assessment(raw,{'alert:known'},rule_id='110200')

def test_explicit_analyst_decision_is_audited_separately_from_model(environment):
    e,rows,q,clock,root,iid,executed,documents=detection_case(environment)
    def publish(command):
        clock[0]+=1;rows[:]=[hit(clock[0],'auto')]
        executed.append({'_source':{'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},
            'data':{'source':'device','payload':{'action':'set_light_mode','actor_id':'node-red'}}}})
    light.recover(e,iid,q,publish,root,'human-analyst',wait=lambda _:None,
        analyst_override_reason='Restore approved AUTO policy after checking original SIEM evidence.')
    details=json.loads(e.db.execute("select details from audit where event_type='light_recovery_approved'").fetchone()[0])
    assert details['approval_basis']=='analyst_override'
    assert details['operator']=='human-analyst'

def test_short_or_missing_override_reason_cannot_bypass_model_gate(environment):
    e,rows,q,clock,root=environment;publish=Mock()
    with pytest.raises(ValueError,match='agent'):
        light.recover(e,'x',q,publish,root,'analyst',analyst_override_reason='yes')
    publish.assert_not_called()
