"""Read-only SIEM verification of two post-recovery Kali requests; journal result."""
import argparse
import json
from pathlib import Path
import re
import sys
from datetime import datetime
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from soar.engine import Engine
from soar.source import query_indexer
from soar.light_response import load


def verify(engine,iid,cids,query):
    if len(set(cids))!=2 or any(not re.fullmatch('[A-Za-z0-9_-]{1,80}',c) for c in cids):
        raise ValueError('two_distinct_retest_ids_required')
    session=load(engine)
    if not session or session.get('incident')!=iid or session['status']!='restored_software_verified':
        raise ValueError('verified_light_recovery_required')
    restored=engine.db.execute("SELECT timestamp FROM audit WHERE incident=? AND event_type='light_auto_restored_verified' ORDER BY seq DESC LIMIT 1",(iid,)).fetchone()
    if not restored:raise ValueError('recovery_audit_required')
    start=datetime.fromisoformat(restored[0]).timestamp()
    result=query({'size':100,'track_total_hits':True,'query':{'bool':{'filter':[
        {'terms':{'data.correlation_id':cids}},{'term':{'manager.name':'wazuh.manager'}},
        {'term':{'agent.id':'000'}},{'terms':{'location':['/gateway/events.ndjson','/iot/events.ndjson']}}]}}})
    total=result['hits']['total']
    if total['relation']!='eq' or total['value']>100:raise ValueError('retest_window_truncated')
    accepted=[];seen=set();denied=set()
    for h in result['hits']['hits']:
        s=h['_source'];d=s.get('data',{});p=d.get('payload',{});cid=d.get('correlation_id')
        if (not h['_index'].startswith('wazuh-alerts-') or s.get('manager',{}).get('name')!='wazuh.manager'
            or s.get('agent',{}).get('id')!='000' or cid not in cids or d.get('test_fixture') in (True,'true')):
            raise ValueError('untrusted_retest_record')
        when=datetime.fromisoformat(s['timestamp'].replace('Z','+00:00')).timestamp()
        if not start<=when<=session['expires']:raise ValueError('retest_outside_verified_hold_window')
        if d.get('event_type') in ('command_forward_enqueued','command_executed'):
            raise ValueError('retest_was_forwarded_or_executed')
        if (s.get('location')!='/gateway/events.ndjson' or d.get('source')!='command_gateway'
            or d.get('identity_basis')!='mqtt_acl_request_topic'
            or d.get('event_type')!='gateway_request_rejected' or p.get('reason')!='light_protection_hold'):
            raise ValueError('expected_hold_rejection_missing')
        if d.get('event_id') not in seen:
            seen.add(d.get('event_id'));denied.add(cid)
            accepted.append({'index':h['_index'],'document_id':h['_id'],'timestamp':s['timestamp'],'correlation_id':cid})
    if denied!=set(cids):raise ValueError('both_hold_rejections_required')
    report={'incident':iid,'policy_id':session['id'],'blocked_requests':len(denied),
        'forwarded_requests_in_query':0,'device_executions_in_query':0,
        'verification_scope':'two exact post-recovery command IDs in Wazuh, not all network traffic',
        'evidence':accepted,'physical_recovery_confirmation':'operator' if session.get('physical_recovery_verified_by_operator') else 'pending',
        'http_isolated':False,'ai_recovery_recommendation_executed':False,
        'recovery_authorization':'explicit_user_approved_analyst_decision'}
    path=engine.directory/'investigations'/(iid+'-hold-retest.json')
    path.parent.mkdir(exist_ok=True);path.write_text(json.dumps(report,indent=2))
    engine.audit(iid,'light_hold_retest_verified',action='verify_light_hold',records=len(denied),
        artifact=path.name,verification='two_wazuh_hold_rejections_no_forward_or_execution_in_query')
    engine.flush_audit();return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('incident')
    parser.add_argument('mode_command_id');parser.add_argument('off_command_id');args=parser.parse_args()
    engine=Engine(ROOT/'evidence/local/soar',object())
    try:print(json.dumps(verify(engine,args.incident,[args.mode_command_id,args.off_command_id],query_indexer)))
    finally:engine.db.close()
