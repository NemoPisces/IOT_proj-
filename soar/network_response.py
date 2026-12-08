"""Read-only network investigation playbook. No IP blocking behind Docker NAT."""
from datetime import datetime,timedelta,timezone
import json
from pathlib import Path

from soar.network import normalize_hit,SIGNATURES


def collect(engine,iid,query):
    row=engine.get(iid)
    if row['rule_id'] not in SIGNATURES:raise ValueError('network_incident_required')
    evidence=json.loads(row['evidence'])
    primary=query({'size':2,'query':{'bool':{'filter':[
        {'ids':{'values':[evidence['document_id']]}},{'term':{'_index':evidence['index']}}]}}})['hits']['hits']
    if len(primary)!=1:raise ValueError('exact_network_alert_unavailable')
    hit=primary[0];normalize_hit(hit)
    s=hit['_source']
    if (hit.get('_id')!=evidence['document_id'] or hit.get('_index')!=evidence['index']
        or s.get('manager',{}).get('name')!='wazuh.manager' or s.get('agent',{}).get('id')!='000'
        or s.get('location')!='/sensor/eve.json'):
        raise ValueError('untrusted_network_producer')
    if str(hit['_source']['rule']['id'])!=row['rule_id']:raise ValueError('network_rule_mismatch')
    source=hit['_source']['data'].get('src_ip')
    import ipaddress
    source=str(ipaddress.ip_address(source))
    stamp=datetime.fromtimestamp(row['alert_time'],timezone.utc)
    engine.audit(iid,'network_collection_started',action='collect_network_evidence')
    engine.flush_audit()
    try:
        result=query({'size':100,'track_total_hits':True,'sort':[{'timestamp':'asc'}],
            'query':{'bool':{'filter':[{'term':{'location':'/sensor/eve.json'}},
                {'term':{'data.src_ip':source}}, {'range':{'timestamp':{
                    'gte':(stamp-timedelta(seconds=120)).isoformat(),
                    'lte':(stamp+timedelta(seconds=120)).isoformat()}}}]}}})
        hits=result['hits'];total=hits['total'];rows=[]
        for item in hits['hits']:
            s=item['_source'];d=s.get('data',{})
            if (s.get('manager',{}).get('name')!='wazuh.manager' or s.get('agent',{}).get('id')!='000'
                or s.get('location')!='/sensor/eve.json' or d.get('src_ip')!=source):continue
            when=datetime.fromisoformat(s['timestamp'].replace('Z','+00:00'))
            if when.tzinfo is None or abs((when-stamp).total_seconds())>120:continue
            rows.append({'index':item['_index'],'document_id':item['_id'],'timestamp':s['timestamp'],
                'rule_id':s['rule']['id'],'src_ip':d.get('src_ip'),'dest_ip':d.get('dest_ip'),
                'dest_port':d.get('dest_port'),'signature_id':d.get('alert',{}).get('signature_id')})
        report={'kind':'soar_readonly_network_collection','source':'wazuh_indexer',
            'incident':iid,'observed_source_ip':source,'actor_identity_verified':False,
            'ip_block_executed':False,'total':total,'truncated':total['value']>100 or total['relation']!='eq',
            'alerts':rows,'created_utc':datetime.now(timezone.utc).isoformat()}
        if hasattr(engine.backend,'health_snapshot'):
            report['service_health_at_collection']=engine.backend.health_snapshot()
        report['availability_impact_proven']=False
        report['response_scope']='collect_network_evidence_and_check_service_health; no NAT IP blocking'
        folder=engine.directory/'network';folder.mkdir(exist_ok=True)
        path=folder/(iid+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
        path.write_text(json.dumps(report,indent=2),encoding='utf-8')
        engine.audit(iid,'network_collection_completed',action='collect_network_evidence',
            records=len(rows),artifact=path.name,verification='wazuh_document_references')
        engine.flush_audit()
        return path
    except Exception:
        engine.audit(iid,'network_collection_failed',action='collect_network_evidence')
        engine.flush_audit()
        raise
