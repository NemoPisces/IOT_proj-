"""Bounded live SIEM tools. Model parameters cannot select endpoints or raw queries."""
from datetime import datetime, timedelta
from collections import Counter
import re
from .context import safe_payload, ref, utc, EVENTS

KINDS = {'all':None, 'commands':['command_forward_enqueued','gateway_replay_rejected',
    'gateway_request_rejected','gateway_forward_failed','command_executed','command_duplicate','command_rejected'],
    'denials':['mqtt_publish_denied','mqtt_authentication_rejected']}


class WazuhInvestigator:
    def __init__(self, context, query):
        self.context, self.query = context, query

    def call(self, arguments):
        if (not isinstance(arguments,dict) or set(arguments) != {'kind','window_seconds'}
            or arguments['kind'] not in KINDS or type(arguments['window_seconds']) is not int
            or arguments['window_seconds'] not in (30,120,300)):
            raise ValueError('invalid_wazuh_tool_arguments')
        context=self.context
        device=context.get('target_device')
        stamp=datetime.fromisoformat(context['incident']['alert_time'])
        window=arguments['window_seconds']
        filters=[{'term':{'manager.name':'wazuh.manager'}},{'term':{'agent.id':'000'}},
            {'terms':{'location':['/iot/events.ndjson','/gateway/events.ndjson','/sensor/eve.json']}},
            {'range':{'timestamp':{'gte':(stamp-timedelta(seconds=window)).isoformat(),
                'lte':(stamp+timedelta(seconds=window)).isoformat()}}}]
        if device: filters.append({'term':{'data.device_id':device}})
        else:
            source=(context.get('network_metadata') or {}).get('src_ip')
            if not source: return {'source':'wazuh_indexer','status':'no_trusted_scope','events':[]}
            filters.append({'term':{'data.src_ip':source}})
        selected=KINDS[arguments['kind']]
        alert=context.get('alert') or {}
        transaction_link=(context['rule']['id']=='110190' or alert.get('correlation_id_origin')=='preserved')
        primary_cid=alert.get('correlation_id') if transaction_link else None
        if arguments['kind']=='commands' and isinstance(primary_cid,str) and re.fullmatch('[A-Za-z0-9_-]{1,80}',primary_cid):
            filters.append({'term':{'data.correlation_id':primary_cid}})
        if selected: filters.append({'terms':{'data.event_type':selected}})
        normal=['health','state','telemetry','motion_detected','motion_cleared']
        transaction_focus=context['rule']['id']=='110190' and primary_cid and arguments['kind']=='all'
        if transaction_focus:
            filters.append({'bool':{'should':[{'term':{'data.correlation_id':primary_cid}},
                {'terms':{'data.event_type':normal}}],'minimum_should_match':1}})
        result=self.query({'size':30,'track_total_hits':True,'sort':[{'timestamp':'desc'}],
            'query':{'bool':{'filter':filters,'must_not':[{'term':{'data.test_fixture':'true'}}]}}})
        events=[]
        for hit in result['hits']['hits']:
            s=hit.get('_source',{});d=s.get('data',{});location=s.get('location')
            if (not str(hit.get('_index','')).startswith('wazuh-alerts-') or
                s.get('manager',{}).get('name')!='wazuh.manager' or s.get('agent',{}).get('id')!='000'
                or d.get('test_fixture') in (True,'true') or d.get('historical_broker_event') in (True,'true')):continue
            when=utc(s.get('timestamp'))
            if not when or abs((datetime.fromisoformat(when)-stamp).total_seconds())>window:continue
            if device and d.get('device_id')!=device:continue
            if arguments['kind']=='commands' and primary_cid and d.get('correlation_id')!=primary_cid:continue
            if location=='/gateway/events.ndjson' and d.get('source')!='command_gateway':continue
            if not device and d.get('src_ip')!=source:continue
            if location not in ('/iot/events.ndjson','/gateway/events.ndjson','/sensor/eve.json'):continue
            et=d.get('event_type')
            if transaction_focus and d.get('correlation_id')!=primary_cid and et not in normal:continue
            if selected and et not in selected:continue
            if location!='/sensor/eve.json' and et not in EVENTS:continue
            event={'ref':ref('alert',hit['_id']),'index':hit['_index'],'document_id':hit['_id'],
                'timestamp':when,'event_type':et,'rule_id':str(s.get('rule',{}).get('id')),
                'payload':safe_payload(d.get('payload'))}
            event_id=d.get('event_id')
            if isinstance(event_id,str) and re.fullmatch('[A-Za-z0-9_.:-]{1,128}',event_id):
                event['source_event_id']=event_id
            cid=d.get('correlation_id')
            if isinstance(cid,str) and re.fullmatch('[A-Za-z0-9_-]{1,80}',cid):event['correlation_id']=cid
            if location=='/sensor/eve.json':
                event['event_type']='suricata_alert'
                event['signature_id']=d.get('alert',{}).get('signature_id')
            events.append(event)
        total=result['hits']['total']
        unique={e.get('source_event_id') or e['index']+':'+e['document_id']:e for e in events}
        groups={}
        for event in unique.values():
            cid=event.get('correlation_id')
            if cid:
                group=groups.setdefault(cid,Counter())
                group[event['event_type']]+=1
        samples=[]
        primary=(context.get('alert') or {}).get('ref')
        for event in events:
            if event['ref']==primary:samples.append(event);break
        kinds={e['event_type'] for e in samples}
        for event in events:
            if event['event_type'] not in kinds and len(samples)<8:
                samples.append(event);kinds.add(event['event_type'])
        for event in events:
            if len(samples)>=8:break
            if event not in samples:samples.append(event)
        group_keys=list(groups)
        if primary_cid in groups:group_keys=[primary_cid]+[key for key in group_keys if key!=primary_cid]
        return {'source':'wazuh_indexer_tls_verified','query':arguments,'events':samples,
            'analyzed_alerts_count':len(events),'event_details_sampled':len(samples)<len(events),
            'total_matches':total,'truncated':total['relation']!='eq' or total['value']>30,
            'counts_by_event':dict(Counter(e['event_type'] for e in events)),
            'unique_producer_counts_by_event':dict(Counter(e['event_type'] for e in unique.values())),
            'counts_by_correlation_id':{key:dict(groups[key]) for key in group_keys[:4]},
            'correlation_groups_total':len(groups),'correlation_groups_sampled':len(groups)>4,
            'primary_correlation_is_transaction_id':transaction_link,
            'transaction_focus':primary_cid if context['rule']['id']=='110190' else None,
            'scope_note':'Generated collector IDs are not on-wire MQTT request IDs; device/time context alone is not causal proof.',
            'absence_is_not_proof_of_no_execution':True}
