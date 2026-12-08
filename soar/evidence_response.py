"""Real read-only SOAR playbooks for ACL denial and application replay."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re


def collect(engine, iid, query):
    row=engine.get(iid)
    if row['rule_id'] not in ('110101','110190'): raise ValueError('unsupported_evidence_playbook')
    evidence=json.loads(row['evidence'])
    found=query({'size':2,'query':{'bool':{'filter':[
        {'ids':{'values':[evidence['document_id']]}},{'term':{'_index':evidence['index']}}]}}})['hits']['hits']
    if len(found)!=1: raise ValueError('exact_primary_alert_unavailable')
    primary=found[0];s=primary['_source'];d=s.get('data',{})
    replay=row['rule_id']=='110190'
    location='/gateway/events.ndjson' if replay else '/iot/events.ndjson'
    if (primary['_id']!=evidence['document_id'] or primary['_index']!=evidence['index']
        or s.get('manager',{}).get('name')!='wazuh.manager' or s.get('agent',{}).get('id')!='000'
        or s.get('location')!=location or str(s.get('rule',{}).get('id'))!=row['rule_id']
        or d.get('test_fixture') in (True,'true') or d.get('historical_broker_event') in (True,'true')):
        raise ValueError('untrusted_primary_evidence')
    if replay:
        if (d.get('source')!='command_gateway' or d.get('identity_basis')!='mqtt_acl_request_topic'
            or d.get('event_type')!='gateway_replay_rejected' or d.get('payload',{}).get('reason')!='duplicate'):
            raise ValueError('untrusted_replay_evidence')
    elif (d.get('source')!='mosquitto' or d.get('identity_basis')!='local_broker_log'
        or d.get('event_type')!='mqtt_publish_denied'
        or d.get('payload',{}).get('identity_basis')!='broker_username_as_clientid'):
        raise ValueError('untrusted_denial_evidence')
    action='verify_replay_protection' if replay else 'review_acl'
    engine.audit(iid,'evidence_collection_started',action=action)
    engine.flush_audit()
    try:
        stamp=datetime.fromtimestamp(row['alert_time'],timezone.utc)
        filters=[{'term':{'manager.name':'wazuh.manager'}},{'term':{'agent.id':'000'}},
            {'range':{'timestamp':{'gte':(stamp-timedelta(seconds=120)).isoformat(),
                'lte':(stamp+timedelta(seconds=120)).isoformat()}}}]
        if replay:
            cid=d.get('correlation_id')
            if not isinstance(cid,str) or not re.fullmatch('[A-Za-z0-9_-]{1,80}',cid):
                raise ValueError('untrusted_correlation_id')
            filters += [{'term':{'data.correlation_id':cid}},
                {'term':{'data.device_id':'esp32-s3-01'}},
                {'terms':{'location':['/gateway/events.ndjson','/iot/events.ndjson']}}]
        else:
            actor=d['payload'].get('actor_id')
            if not isinstance(actor,str) or not re.fullmatch('[A-Za-z0-9_.:-]{1,128}',actor):
                raise ValueError('untrusted_broker_identity')
            filters += [{'term':{'data.payload.actor_id':actor}}, {'term':{'location':'/iot/events.ndjson'}},
                {'term':{'data.source':'mosquitto'}}, {'term':{'data.event_type':'mqtt_publish_denied'}}]
        result=query({'size':100,'track_total_hits':True,'sort':[{'timestamp':'asc'}],
            'query':{'bool':{'filter':filters}}})['hits']
        records=[]
        for item in result['hits']:
            src=item['_source'];data=src.get('data',{})
            if (src.get('manager',{}).get('name')!='wazuh.manager' or src.get('agent',{}).get('id')!='000'
                or data.get('test_fixture') in (True,'true') or data.get('historical_broker_event') in (True,'true')):continue
            when=datetime.fromisoformat(src['timestamp'].replace('Z','+00:00'))
            if when.tzinfo is None or abs((when-stamp).total_seconds())>120:continue
            if replay:
                if data.get('correlation_id')!=cid or data.get('device_id')!='esp32-s3-01':continue
                if src.get('location')=='/gateway/events.ndjson' and data.get('source')!='command_gateway':continue
                if src.get('location')=='/iot/events.ndjson' and data.get('source')!='device':continue
                if src.get('location') not in ('/gateway/events.ndjson','/iot/events.ndjson'):continue
            elif (src.get('location')!='/iot/events.ndjson' or data.get('source')!='mosquitto'
                or data.get('payload',{}).get('actor_id')!=actor or data.get('event_type')!='mqtt_publish_denied'):continue
            records.append({'index':item['_index'],'document_id':item['_id'],
                'timestamp':src['timestamp'],'event_id':data.get('event_id'),
                'event_type':data.get('event_type'),'correlation_id':data.get('correlation_id'),
                'mqtt_rc':data.get('payload',{}).get('mqtt_rc')})
        # Count unique producer events: ingestion duplicates must not look like repeat execution.
        unique={r['event_id'] or r['index']+':'+r['document_id']:r for r in records}
        counts=dict(Counter(r['event_type'] for r in unique.values()))
        total=result['total']
        report={'kind':'soar_readonly_evidence_collection','action':action,'incident':iid,
            'source':'wazuh_indexer_tls_verified','primary':evidence,'records':records,
            'unique_events':len(unique),'counts_by_event':counts,'total_matches':total,
            'truncated':total['relation']!='eq' or total['value']>100,
            'containment_executed':False,'physical_effect_verified':False,
            'absence_is_not_proof_of_no_execution':True,
            'created_utc':datetime.now(timezone.utc).isoformat()}
        if replay:
            report['correlation_id']=cid
            report['verification']=('multiple_forward_events_observed' if counts.get('command_forward_enqueued',0)>1
                else 'one_forward_and_duplicate_rejection_observed' if counts.get('command_forward_enqueued')==1
                and counts.get('gateway_replay_rejected',0)>0 else 'insufficient_correlated_evidence')
        else:
            container,acl=engine.backend.read()
            lines=acl.splitlines();starts=[i for i,l in enumerate(lines) if l.strip()=='user '+actor]
            if len(starts)>1: raise ValueError('ambiguous_acl_identity')
            start=starts[0]+1 if starts else 0
            end=next((i for i in range(start,len(lines)) if lines[i].strip().startswith('user ')),len(lines)) if starts else 0
            report['acl_review']={'actor':actor,'broker_container':container,
                'acl_sha256':hashlib.sha256(acl.encode()).hexdigest(),
                'current_identity_directives':[l.strip() for l in lines[start:end] if l.strip().startswith('topic ')],
                'identity_found_in_acl':bool(starts),'identity_verified_for_containment':bool(starts) and row['actor']==actor,
                'note':'Current ACL snapshot; the broker denial is the evidence of past enforcement.'}
            report['verification']='broker_denial_correlated_and_current_acl_read' if starts else 'client_id_has_no_matching_acl_identity; attribution_unresolved'
            # Exact correlation with the raw Mosquitto log (file id + byte offset recorded by the Collector).
            file_id, position = d.get('broker_file_id'), str(d.get('broker_offset', ''))
            if isinstance(file_id, str) and position.isdigit() and hasattr(engine.backend, 'read_log_window'):
                from soar.broker_log import session_for
                session = session_for(engine.backend, file_id, int(position))
                report['broker_session'] = {k: v for k, v in session.items() if k != 'timeline'} if session.get('available') else session
                if session.get('available'):
                    report['verification'] += '; broker_session_correlated_by_log_offset'
        folder=engine.directory/'investigations';folder.mkdir(exist_ok=True)
        path=folder/(iid+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
        path.write_text(json.dumps(report,indent=2),encoding='utf-8')
        engine.audit(iid,'evidence_collection_completed',action=action,artifact=path.name,
            records=len(records),verification=report['verification'])
        engine.flush_audit()
        return path
    except Exception as exc:
        code=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[a-z_]{1,80}',str(exc)) else type(exc).__name__
        engine.audit(iid,'evidence_collection_failed',action=action,failure_code=code)
        engine.flush_audit()
        raise
