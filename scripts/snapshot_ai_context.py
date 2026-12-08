"""Build Agent evidence from Wazuh Indexer only; journal supplies incident references."""
import argparse
from datetime import datetime,timedelta,timezone
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.context import build_context,load_incident
from soar.source import query_indexer

def snapshot(iid):
    row=load_incident(ROOT/'evidence/local/soar/incidents.sqlite3',iid)
    primary=query_indexer({'size':2,'query':{'bool':{'filter':[
        {'ids':{'values':[row['evidence']['document_id']]}},
        {'term':{'_index':row['evidence']['index']}}]}}})['hits']['hits']
    if len(primary)!=1:raise RuntimeError('exact_wazuh_alert_missing_or_ambiguous')
    hit=primary[0];stamp=datetime.fromtimestamp(row['alert_time'],timezone.utc)
    history=[];provenance=[];truncated=False
    window=120 if row['rule_id'] in ('110200','110101','110190','110170','110171') else 900
    if row['device']:
        transaction_filter=[]
        if row['rule_id']=='110190':
            cid=hit['_source']['data'].get('correlation_id')
            transaction_filter=[{'bool':{'should':[{'term':{'data.correlation_id':cid}},
                {'terms':{'data.event_type':['health','state','telemetry','motion_detected','motion_cleared']}}],
                'minimum_should_match':1}}]
        result=query_indexer({'size':200,'track_total_hits':True,'sort':[{'timestamp':'asc'}],
            'query':{'bool':{'filter':transaction_filter+[{'term':{'data.device_id':row['device']}},
                {'term':{'manager.name':'wazuh.manager'}},{'term':{'agent.id':'000'}},
                {'terms':{'location':['/iot/events.ndjson','/gateway/events.ndjson']}},
                {'range':{'timestamp':{'gte':(stamp-timedelta(seconds=window)).isoformat(),
                    'lte':(stamp+timedelta(seconds=window)).isoformat()}}}]}}})
        total=result['hits']['total'];truncated=total['value']>200 or total['relation']!='eq'
        for item in result['hits']['hits']:
            source=item['_source'];data=source.get('data',{})
            if data.get('device_id')!=row['device']:continue
            if (source.get('manager',{}).get('name')!='wazuh.manager' or source.get('agent',{}).get('id')!='000'
                or data.get('test_fixture') in (True,'true') or data.get('historical_broker_event') in (True,'true')):continue
            if source.get('location')=='/gateway/events.ndjson':
                if data.get('source')!='command_gateway':continue
            elif source.get('location')!='/iot/events.ndjson':continue
            simulated=data.get('simulated')
            if simulated in ('true','false'):simulated=simulated=='true'
            history.append({'event_id':data.get('event_id',item['_id']),
                'event_type':data.get('event_type'),'device_id':data['device_id'],
                'collected_at':source['timestamp'],'simulated':simulated,
                'validation_status':'valid','payload':data.get('payload',{})})
            provenance.append({'index':item['_index'],'document_id':item['_id'],
                'rule_id':source.get('rule',{}).get('id')})
    context=build_context(row,hit,history,coverage={'history_scan_truncated':truncated,'history_source':'wazuh_indexer'})
    context['coverage']['history_source']='wazuh_indexer'
    context['coverage']['history_snapshot_utc']=datetime.now(timezone.utc).isoformat()
    folder=ROOT/'evidence/local/ai/contexts';folder.mkdir(parents=True,exist_ok=True)
    path=folder/(iid+'.json');path.write_text(json.dumps(context,ensure_ascii=True,indent=2),encoding='utf-8')
    (folder/(iid+'-provenance.json')).write_text(json.dumps({'source':'wazuh_indexer_tls_verified',
        'primary':{'index':hit['_index'],'document_id':hit['_id']},'related_alerts':provenance,
        'no_direct_collector_read':True},indent=2))
    print(json.dumps({'context_file':str(path),'matched_alert':True,'activity_count':len(context['activity']),
        'source':'wazuh_indexer_only','truncated':truncated}));return context

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('incident');snapshot(p.parse_args().incident)
