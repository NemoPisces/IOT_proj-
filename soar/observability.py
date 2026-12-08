"""Read-only, explicitly scoped SIEM/IDS/SOAR metrics for the existing console."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from soar.source import query_indexer

ROOT=Path(__file__).resolve().parents[1]


def last_json(path):
    if not path.exists():return {}
    with path.open('rb') as f:
        f.seek(max(0,path.stat().st_size-512000))
        for line in reversed(f.read().splitlines()):
            try:return json.loads(line)
            except ValueError:continue
    return {}


def ids_metrics():
    inspect=json.loads(subprocess.check_output(['docker','--context','desktop-linux','inspect',
        'hybrid-iot-sensor-suricata-1'],timeout=8))[0]
    started=inspect['State']['StartedAt'];start=datetime.fromisoformat(started[:26]+'+00:00').timestamp()
    directory=ROOT/'evidence/local/phase5/live';stats=last_json(directory/'stats.json')
    counters=Counter();signatures=Counter();latest=[]
    path=directory/'eve.json'
    if path.exists():
        with path.open('rb') as stream:
            stream.seek(max(0,path.stat().st_size-4*1024*1024))
            for line in stream:
                try:
                    event=json.loads(line);t=datetime.fromisoformat(event['timestamp']).timestamp()
                except (ValueError,KeyError):continue
                if t<start:continue
                kind=event.get('event_type');counters[kind]+=1
                if kind=='alert':
                    alert=event.get('alert',{});sid=alert.get('signature_id');signatures[str(sid)]+=1
                    latest.append({'timestamp':event['timestamp'],'sid':sid,'signature':alert.get('signature'),
                        'classification':'visibility_validation_only' if sid==1000001 else 'network_rule_alert'})
    try:
        if datetime.fromisoformat(stats.get('timestamp','')).timestamp()<start:stats={}
    except ValueError:stats={}
    totals=stats.get('stats',{});capture=totals.get('capture',{})
    return {'running':inspect['State']['Running'],'window_start_utc':started,
        'stats_at':stats.get('timestamp'),'kernel_packets':capture.get('kernel_packets'),
        'kernel_drops':capture.get('kernel_drops'),'decoded_packets':totals.get('decoder',{}).get('pkts'),
        'eve_counts':dict(counters),'signature_counts':dict(signatures),'latest_alerts':latest[-8:],
        'eve_read_limit_bytes':4*1024*1024,'eve_counts_complete':not path.exists() or path.stat().st_size<=4*1024*1024,'tls_payload_decrypted':False,
        'usb_tampering_detection':False,'role':'passive_network_ids_not_inline_blocker'}


def overview():
    ids=[rule.attrib['id'] for rule in ET.parse(ROOT/'detections/wazuh/hybrid_iot_rules.xml').getroot().findall('rule')]
    result=query_indexer({'size':0,'track_total_hits':True,'query':{'range':{'timestamp':{'gte':'now-24h'}}},
        'aggs':{'project':{'filter':{'terms':{'rule.id':ids}},'aggs':{'rules':{'terms':{'field':'rule.id','size':100}}}},
                'network':{'filter':{'term':{'rule.groups':'suricata'}}}}})
    project=result['aggregations']['project'];by_rule={v['key']:v['doc_count'] for v in project['rules']['buckets']}
    latest=query_indexer({'size':12,'sort':[{'timestamp':'desc'}],
        'query':{'bool':{'filter':[{'range':{'timestamp':{'gte':'now-24h'}}},{'terms':{'rule.id':ids}}]}}})['hits']['hits']
    findings=query_indexer({'size':8,'sort':[{'timestamp':'desc'}],
        'query':{'bool':{'filter':[{'range':{'timestamp':{'gte':'now-24h'}}},{'terms':{'rule.id':['110200','110160','110140','110150','110101','110104','110107','110130','110170','110171','110190']}}]}}})['hits']['hits']
    siem={'window':'last_24_hours','all_wazuh_alerts':result['hits']['total']['value'],
        'project_alerts':project['doc_count'],'by_rule':by_rule,
        'network_findings':by_rule.get('110170',0)+by_rule.get('110171',0),
        'blocked_replay_findings':by_rule.get('110190',0),'acl_denial_findings':by_rule.get('110101',0),
        'tamper_findings':by_rule.get('110160',0),'recovery_records':by_rule.get('110161',0),
        'soar_audit_records':by_rule.get('110120',0),'ids_validation_markers':by_rule.get('110110',0),
        'finding_alerts':[{'timestamp':h['_source']['timestamp'],'rule':h['_source']['rule']['id'],'description':h['_source']['rule']['description'],'location':h['_source'].get('location'),'document_id':h['_id']} for h in findings],
        'recent_alerts':[{'timestamp':h['_source']['timestamp'],'rule':h['_source']['rule']['id'],
            'description':h['_source']['rule']['description'],'event_type':h['_source'].get('data',{}).get('event_type'),
            'location':h['_source'].get('location'),'document_id':h['_id']} for h in latest],
        'source':'TLS-verified Wazuh Indexer aggregation; audit/validation/recovery are not attack counts'}
    db=ROOT/'evidence/local/soar/incidents.sqlite3'
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as c:
        c.row_factory=sqlite3.Row
        statuses={row['status']:row['n'] for row in c.execute('SELECT status,COUNT(*) n FROM incidents GROUP BY status')}
        audit=[dict(row) for row in c.execute('SELECT timestamp,incident,event_type,details FROM audit ORDER BY seq DESC LIMIT 16')]
        cases=[dict(row) for row in c.execute("SELECT id,status,container,before_acl,after_acl,evidence FROM incidents WHERE rule_id='110160' ORDER BY alert_time DESC LIMIT 1")]
    for row in audit:
        details=json.loads(row.pop('details'));row['details']={k:details[k] for k in
            ('action','target','before_sha256','after_sha256','verification','status') if k in details}
    policy={}
    mqtt_probe={}
    if cases:
        case=cases[0]
        try:
            run_id=json.loads(case['evidence']).get('correlation_id','')
            if len(run_id)==32 and all(c in '0123456789abcdef' for c in run_id):
                path=ROOT/'evidence/local/tamper'/run_id/'mqtt-containment-verification.json'
                if path.exists():
                    proof=json.loads(path.read_text());mqtt_probe={k:proof[k] for k in ('device_publish_reason','command_marker_received','verified','probe_source') if k in proof}
        except (ValueError,TypeError,OSError):pass
        try:
            from soar.broker_policy import DockerBroker,digest
            container,current=DockerBroker().read();actual=digest(current)
            policy={'incident':case['id'],'status':case['status'],'current_sha256':actual,
                'before_sha256':digest(case['before_acl'] or ''),'contained_sha256':digest(case['after_acl'] or ''),
                'matches_pre_containment':actual==digest(case['before_acl'] or ''),
                'matches_contained':actual==digest(case['after_acl'] or ''),'same_broker_container':container==case['container']}
        except (ValueError,RuntimeError,subprocess.SubprocessError):policy={'error':'live_policy_read_failed'}
    try:ids=ids_metrics()
    except (ValueError,OSError,subprocess.SubprocessError):ids={'error':'sensor_metrics_unavailable'}
    return {'status':'ready','checked_at':datetime.now(timezone.utc).isoformat(),'siem':siem,
        'suricata':ids,'soar':{'status_counts':statuses,'recent_audit':audit,'policy':policy,'saved_quarantine_probe':mqtt_probe,'journal_scope':'all_stored_history_including_imported_FULL_records'}}
