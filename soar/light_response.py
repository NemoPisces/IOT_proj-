"""PIR light policy: real SIEM observations, bounded sessions, approved recovery.

No firmware modifications. GPIO telemetry is not physical lamp feedback. The
MQTT hold does not close the ESP32's direct HTTP control surface.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import uuid

DEVICE = 'esp32-s3-01'
RULE = '110200'


def setup(engine):
    engine.db.execute('CREATE TABLE IF NOT EXISTS light_sessions (id TEXT PRIMARY KEY, body TEXT NOT NULL)')


def load(engine):
    setup(engine)
    row=engine.db.execute('SELECT body FROM light_sessions ORDER BY rowid DESC LIMIT 1').fetchone()
    return json.loads(row[0]) if row else None


def save(engine, session):
    engine.db.execute('INSERT OR REPLACE INTO light_sessions(id,body) VALUES(?,?)',
                      (session['id'],json.dumps(session)))


def state(hit, now=None, fresh=False):
    """Validate producer AND device timestamp; delayed/backfilled logs cannot trigger."""
    now=time.time() if now is None else now
    s=hit.get('_source',{}); d=s.get('data',{}); p=d.get('payload',{})
    if (not str(hit.get('_index','')).startswith('wazuh-alerts-') or not hit.get('_id')
        or s.get('manager',{}).get('name')!='wazuh.manager' or s.get('agent',{}).get('id')!='000'
        or s.get('location')!='/iot/events.ndjson' or d.get('source')!='device'
        or d.get('device_id')!=DEVICE or d.get('event_type') not in ('state','health')
        or d.get('validation_status')!='valid' or d.get('simulated') not in (False,'false')
        or d.get('mqtt_retained') not in (False,'false') or d.get('duplicate_observed') in (True,'true')
        or d.get('test_fixture') in (True,'true')):
        raise ValueError('untrusted_light_state')
    observed=datetime.fromisoformat(d['collected_at'].replace('Z','+00:00'))
    device_stamp=datetime.fromisoformat(d['device_timestamp'].replace('Z','+00:00'))
    indexed=datetime.fromisoformat(s['timestamp'].replace('Z','+00:00'))
    if any(t.tzinfo is None for t in (observed,device_stamp,indexed)):
        raise ValueError('light_time_requires_timezone')
    if abs((observed-device_stamp).total_seconds())>30 or abs((indexed-observed).total_seconds())>45:
        raise ValueError('delayed_light_state')
    if fresh and not -5<=now-observed.timestamp()<=45:raise ValueError('stale_light_state')
    boot=d.get('device_metadata',{}).get('boot_id'); eid=d.get('device_event_id')
    if not isinstance(boot,str) or not boot or not isinstance(eid,str) or not eid:
        raise ValueError('missing_light_session_identity')
    def boolean(k):
        v=p.get(k)
        if v in ('true','false'):return v=='true'
        if type(v) is not bool:raise ValueError('invalid_light_boolean')
        return v
    if p.get('light_mode') not in ('auto','manual'):raise ValueError('invalid_light_mode')
    return {'index':hit['_index'],'document_id':hit['_id'],'event_id':eid,'boot_id':boot,
            'observed':observed.timestamp(),'light_mode':p['light_mode'],
            'light':boolean('light'),'motion':boolean('motion')}


def states(query):
    result=query({'size':60,'track_total_hits':True,'sort':[{'timestamp':'asc'}],
        'query':{'bool':{'filter':[{'term':{'data.device_id':DEVICE}},
            {'term':{'location':'/iot/events.ndjson'}},
            {'terms':{'data.event_type':['state','health']}},
            {'range':{'timestamp':{'gte':'now-45s'}}}]}}})
    total=result['hits']['total']
    if total['relation']!='eq' or total['value']>60:raise ValueError('light_state_window_truncated')
    rows=[]
    for hit in result['hits']['hits']:
        try:rows.append(state(hit,fresh=True))
        except (ValueError,KeyError,TypeError):continue
    # One producer event may have been indexed more than once.
    return sorted({r['event_id']:r for r in rows}.values(),key=lambda r:r['observed'])


def arm(engine, query, operator):
    rows=states(query)
    if not rows or rows[-1]['light_mode']!='auto':raise ValueError('fresh_auto_baseline_required')
    with engine.transaction():
        old=load(engine)
        if old and old['status']!='released' and old['expires']>engine.clock():
            raise ValueError('light_session_already_active')
        session={'id':uuid.uuid4().hex,'status':'armed','armed_at':engine.clock(),
            'expires':engine.clock()+1800,'operator':operator,'baseline':rows[-1],
            'policy':'PIR auto lighting must remain enabled during this approved test',
            'physical_baseline_verified':False,'http_isolated':False}
        save(engine,session)
        engine.audit(session['id'],'light_policy_armed',device_id=DEVICE,policy_id=session['id'],
            baseline=rows[-1],expires=session['expires'],operator=operator)
    engine.flush_audit()
    return session


def observe(engine,query):
    session=load(engine)
    if not session or session['status']!='armed' or session['expires']<=engine.clock():return
    rows=states(query); candidates=[]
    for row in rows:
        if row['observed']<=session['armed_at']:continue
        if row['boot_id']!=session['baseline']['boot_id']:
            candidates=[];continue
        if row['light_mode']!='manual' or row['light']:
            candidates=[]
        elif row['motion']:
            # HC-SR501 produces pulses. LOW between separate motion observations
            # does not restore AUTO and must not erase evidence of lost lighting.
            candidates.append(row)
            candidates=[r for r in candidates if row['observed']-r['observed']<=30]
    if len(candidates)<2 or not 2<=candidates[-1]['observed']-candidates[0]['observed']<=30:return
    with engine.transaction():
        current=load(engine)
        if current['id']!=session['id'] or current['status']!='armed':return
        current.update(status='detected',observations=[candidates[0],candidates[-1]])
        save(engine,current)
        engine.audit(session['id'],'light_policy_violation',device_id=DEVICE,policy_id=session['id'],
            baseline=session['baseline'],observations=current['observations'],
            finding='manual_mode_motion_present_light_output_off',
            physical_effect_verified=False,actor_verified=False,http_isolated=False)
    engine.flush_audit()


def verify(engine,iid,query):
    row=engine.get(iid)
    if row['rule_id']!=RULE:raise ValueError('light_incident_required')
    evidence=json.loads(row['evidence'])
    hits=query({'size':2,'query':{'bool':{'filter':[
        {'ids':{'values':[evidence['document_id']]}},{'term':{'_index':evidence['index']}}]}}})['hits']['hits']
    if len(hits)!=1:raise ValueError('exact_light_alert_required')
    s=hits[0]['_source'];d=s.get('data',{});p=d.get('payload',{})
    if (s.get('location')!='/soar/audit.ndjson' or s.get('manager',{}).get('name')!='wazuh.manager'
        or s.get('agent',{}).get('id')!='000' or str(s['rule']['id'])!=RULE
        or d.get('source')!='soar' or d.get('event_type')!='light_policy_violation'):
        raise ValueError('untrusted_light_alert')
    session=load(engine)
    if not session or p.get('policy_id')!=session['id']:raise ValueError('light_policy_session_mismatch')
    audit=engine.db.execute('SELECT details FROM audit WHERE event_id=? AND event_type=?',
        (d.get('event_id'),'light_policy_violation')).fetchone()
    if not audit or json.loads(audit[0])!=p:
        # Indexer serializes scalar numbers and booleans as strings; compare the
        # exact source refs and session, then re-validate those producer documents.
        if not audit:raise ValueError('light_detection_not_in_local_journal')
        expected=json.loads(audit[0])
        for key in ('policy_id','finding','baseline','observations'):
            if json.dumps(expected.get(key),sort_keys=True,default=str)!=json.dumps(p.get(key),sort_keys=True,default=str):
                if key in ('baseline','observations'):continue
                raise ValueError('light_detection_journal_mismatch')
        p=expected
    original=json.loads(audit[0]);refs=[original['baseline']]+original['observations']
    checked=[]
    for reference in refs:
        h=query({'size':2,'query':{'bool':{'filter':[{'ids':{'values':[reference['document_id']]}},
            {'term':{'_index':reference['index']}}]}}})['hits']['hits']
        if len(h)!=1:raise ValueError('light_producer_evidence_missing')
        value=state(h[0])
        if value!=reference:raise ValueError('light_producer_evidence_changed')
        checked.append(value)
    baseline,a,b=checked
    if (baseline['light_mode']!='auto' or a['event_id']==b['event_id']
        or not 2<=b['observed']-a['observed']<=30
        or any(x['boot_id']!=baseline['boot_id'] or x['observed']<=session['armed_at']
            or x['light_mode']!='manual' or not x['motion'] or x['light'] for x in (a,b))):
        raise ValueError('light_policy_evidence_invalid')
    return session,checked


def collect(engine,iid,query):
    session,checked=verify(engine,iid,query)
    report={'kind':'soar_light_policy_evidence','action':'review_light_policy','incident':iid,
        'policy_id':session['id'],'source':'wazuh_indexer_tls_verified','evidence':checked,
        'physical_effect_verified':False,'actor_identity_verified':False,'http_isolated':False,
        'created_utc':datetime.now(timezone.utc).isoformat()}
    folder=engine.directory/'investigations';folder.mkdir(exist_ok=True)
    path=folder/(iid+'-'+uuid.uuid4().hex+'.json');path.write_text(json.dumps(report,indent=2))
    engine.audit(iid,'evidence_collection_completed',action='review_light_policy',artifact=path.name,
        verification='baseline_and_two_distinct_wazuh_producer_documents',records=len(checked))
    engine.flush_audit();return str(path)


def write_hold(root,session,active=True):
    path=Path(root)/'evidence/local/gateway/light-hold.json';path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps({'policy_id':session['id'],'active':active,'expires':session['expires']}))
    temp.replace(path)


def recover(engine,iid,query,publish,root,operator,advice_validated=False,wait=time.sleep,analyst_override_reason=None):
    override=(isinstance(analyst_override_reason,str) and 20<=len(analyst_override_reason)<=300
        and not any(ord(c)<32 for c in analyst_override_reason))
    if engine.rejected(iid):raise ValueError('operator_rejected_response_for_this_incident')
    if not advice_validated and not override:raise ValueError('validated_agent_light_recovery_proposal_required')
    session,_=verify(engine,iid,query)
    row=engine.get(iid)
    if session['status']!='detected':raise ValueError('light_response_already_claimed')
    if not -5<=engine.clock()-row['alert_time']<=1800 or session['expires']-engine.clock()<45:
        raise ValueError('fresh_light_response_required')
    rows=states(query)
    if not rows or rows[-1]['boot_id']!=session['baseline']['boot_id']:
        raise ValueError('fresh_same_boot_device_required')
    if rows[-1]['light_mode']!='manual' or rows[-1]['light']:
        raise ValueError('current_suppressed_light_state_required')
    cid=uuid.uuid4().hex
    with engine.transaction():
        current=load(engine)
        if current['id']!=session['id'] or current['status']!='detected':raise ValueError('light_response_already_claimed')
        current.update(status='recovering',incident=iid,recovery_command_id=cid)
        save(engine,current)
        engine.audit(iid,'light_recovery_approved',operator=operator,policy_id=session['id'],command_id=cid,
            approval_basis='analyst_override' if override else 'validated_agent_proposal',
            analyst_reason=analyst_override_reason if override else None)
    engine.flush_audit()
    try:
        write_hold(root,session)
        engine.audit(iid,'light_mqtt_hold_installed',policy_id=session['id'],http_isolated=False)
        command={'action':'set_light_mode','mode':'auto','command_id':cid,'issued_at_epoch':int(engine.clock())}
        started=engine.clock();publish(command)
        engine.audit(iid,'light_recovery_request_published',command_id=cid,mode='auto')
        engine.flush_audit()
        for _ in range(20):
            wait(1)
            hits=query({'size':5,'query':{'bool':{'filter':[
                {'term':{'data.device_id':DEVICE}},{'term':{'data.correlation_id':cid}},
                {'term':{'data.event_type':'command_executed'}},{'term':{'location':'/iot/events.ndjson'}}]}}})['hits']['hits']
            executed=any(h['_source'].get('data',{}).get('source')=='device'
                and h['_source'].get('data',{}).get('payload',{}).get('action')=='set_light_mode'
                and h['_source'].get('data',{}).get('payload',{}).get('actor_id')=='node-red'
                and h['_source'].get('manager',{}).get('name')=='wazuh.manager'
                and h['_source'].get('agent',{}).get('id')=='000' for h in hits)
            rows=states(query)
            if executed and rows and rows[-1]['observed']>=started and rows[-1]['boot_id']==session['baseline']['boot_id'] and rows[-1]['light_mode']=='auto':
                with engine.transaction():
                    current=load(engine);current['status']='restored_software_verified';save(engine,current)
                    engine.audit(iid,'light_auto_restored_verified',command_id=cid,state=rows[-1],
                        physical_effect_verified=False,http_isolated=False)
                engine.flush_audit();return current
        raise ValueError('light_recovery_confirmation_timeout')
    except Exception:
        with engine.transaction():
            current=load(engine);current['status']='recovery_failed_hold_retained';save(engine,current)
            engine.audit(iid,'light_recovery_failed',command_id=cid,hold_retained=True)
        engine.flush_audit();raise


def release(engine,root,operator):
    session=load(engine)
    if not session:raise ValueError('no_light_session')
    if session['status']=='recovering':raise ValueError('light_recovery_in_progress_wait_for_confirmation_or_timeout')
    write_hold(root,session,False)
    with engine.transaction():
        session['status']='released';save(engine,session)
        engine.audit(session.get('incident',session['id']),'light_policy_released',operator=operator)
    engine.flush_audit();return session
