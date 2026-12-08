"""Minimize incident data before exposing it to any language model."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import sqlite3

DEVICES = {'esp32-s3-01','temperature-01','door-01','motion-01','plug-01','smoke-01'}
ACTORS = DEVICES | {'lab-denied-test','lab-rate-test','node-red','command-gateway','collector','healthcheck',
          'physical01-tester','physical01-responder','physical01-gateway'}
EVENTS = {'gateway_forward_failed','gateway_replay_rejected','gateway_request_rejected','command_forward_enqueued','device_code_integrity_match','device_code_integrity_mismatch','device_code_integrity_restored','heartbeat','health','light_control','telemetry','state','availability','fan_control','motion_detected',
          'motion_cleared','command_executed','command_rejected','command_duplicate',
          'telemetry_integrity_anomaly','device_timeout','device_recovered','mqtt_publish_denied',
          'gesture_mapping_request_accepted','gesture_mapping_request_rejected','gesture_mapping_changed',
          'light_suppression_changed','light_suppressed','gesture_mapping_restored','gesture_mapping_recovery_failed',
          'gateway_privilege_escalation_forwarded','gateway_request_denied','gateway_request_forwarded',
          'light_command_executed','light_command_failed','fan_command_executed','fan_command_failed',
          'light_mode_changed','light_mode_change_failed','light_mode','replay_attempt_detected'}
REASONS = {'temperature_c_implausible','humidity_percent_implausible','off_with_power_for_3_samples'}
STATUSES = {'awaiting_approval','review_required','executing','contained_pending_verification',
            'restored_pending_verification','reconciliation_required','broker_recreated_manual_review',
            'policy_conflict_manual_review','action_failed','closed'}
RULES = {
    '110200':{'event_type':'light_policy_violation','level':9,'threshold':'Explicit 30-minute PIR-auto policy armed with fresh auto baseline; two distinct same-boot live device states at least 2 seconds apart report manual, motion=true, light=false. Software GPIO state, not physical lamp feedback. Intent and original remote caller unverified; direct HTTP remains reachable.','classification':'pir_light_policy_violation'},
    '110190':{'event_type':'gateway_replay_rejected','level':7,'threshold':'A previously accepted command_id was repeated and rejected by the production gateway','classification':'application_replay_blocked'},
    '110170':{'event_type':'network_connection_burst','level':7,'threshold':'Ngưỡng phát hiện: 20 TCP SYN/5 giây trên nguồn quan sát tới MQTT. Alert xác nhận đạt ngưỡng; không cung cấp tổng số gói chính xác.','classification':'network_rate_observation'},
    '110171':{'event_type':'plaintext_command_observed','level':6,'threshold':'MQTT PUBLISH to protected command namespace over plaintext listener','classification':'plaintext_command_policy_observation'},
    '110160': {'event_type':'device_code_integrity_mismatch','level':10,
        'threshold':'Hash file đọc lại qua USB từ host khác manifest được phê duyệt; chữ ký host được Collector xác minh.',
        'classification':'device_application_integrity_change'},
    '110101': {'event_type':'mqtt_publish_denied','level':7,'threshold':'Một publish bị broker từ chối',
              'classification':'blocked_publish_attempt'},
    '110103': {'event_type':'device_timeout','level':5,'threshold':'Không có live message quá 35 giây khi Collector connected',
              'classification':'availability_observation'},
    '110104': {'event_type':'telemetry_integrity_anomaly','level':6,
              'threshold':'Nhiệt ngoài [-40,85], humidity ngoài [0,100], hoặc OFF nhưng công suất >5W trong 3 mẫu',
              'classification':'telemetry_anomaly'},
    '110107': {'event_type':'gateway_request_rejected','level':8,'threshold':'Command Gateway ghi nhận reason=rate_limited cho plug-01; ngưỡng 20 request/10 giây đã bị vượt. Actor intent chưa được xác minh.',
              'classification':'command_flood_rate_limited'},
    '110108': {'event_type':'availability','level':3,'threshold':'Một event OFFLINE',
              'classification':'availability_observation'},
    '110130': {'event_type':'gesture_mapping_request_accepted','level':9,
              'threshold':'Một yêu cầu lab tới topic được bảo vệ được chấp nhận; định danh lấy từ ACL broker',
              'classification':'authorized_lab_request_accepted'},
    '110140': {'event_type':'gateway_privilege_escalation_forwarded','level':9,
              'threshold':'Gateway lab chuyển tiếp một yêu cầu đèn vượt quyền của caller (confused deputy)',
              'classification':'gateway_privilege_escalation'},
    '110150': {'event_type':'replay_attempt_detected','level':9,
              'threshold':'Gateway lab (cấu hình yếu) đúc lại nonce và chuyển tiếp một request bị phát lại; cần xác minh riêng thiết bị có thực thi lại không',
              'classification':'replay_attack_accepted'},
}


def valid_incident_id(value):
    if not isinstance(value,str) or not re.fullmatch('[0-9a-f]{32}',value):
        raise ValueError('invalid_incident_id')
    return value


def ref(kind, value):
    return kind+':'+hashlib.sha256(str(value).encode()).hexdigest()[:16]


def utc(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z','+00:00'))
        if stamp.tzinfo is None: return None
        return stamp.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return None


def load_incident(db_path, iid):
    valid_incident_id(iid)
    # Read only a narrow projection. Never query approvals or ACL snapshots.
    uri = Path(db_path).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.row_factory = sqlite3.Row
        row = conn.execute('SELECT id,rule_id,device,actor,status,alert_time,evidence FROM incidents WHERE id=?',(iid,)).fetchone()
        if row is None: raise ValueError('unknown_incident')
        result = dict(row)
        result['evidence'] = json.loads(result['evidence'])
        return result


def safe_payload(data):
    if not isinstance(data,dict): return {}
    # Wazuh's dynamic fields encode scalar booleans/numbers as strings.
    # Normalize only known typed fields; never interpret arbitrary log text.
    data=dict(data)
    for name in ('on','motion','light','sensor','mqtt_dup','requested_on','forwarded_as_fresh_nonce'):
        if isinstance(data.get(name),str) and data[name] in ('true','false'):
            data[name]=data[name]=='true'
    if data.get('fan') in ('1','2'):data['fan']=int(data['fan'])
    if isinstance(data.get('fans'),list):
        data['fans']=[v=='true' if isinstance(v,str) and v in ('true','false') else v for v in data['fans']]
    result = {}
    if data.get('finding')=='manual_mode_motion_present_light_output_off':
        result['finding']=data['finding']
        result['physical_effect_verified']=False
        result['actor_verified']=False
        result['http_isolated']=False
        result['policy_armed']=True
        span=data.get('observed_span_seconds')
        if type(span) in (int,float) and math.isfinite(span) and 2<=span<=30:
            result['observed_span_seconds']=round(span,3)
        observations=data.get('observations')
        if isinstance(observations,list) and len(observations)==2:
            try:
                span=float(observations[1]['observed'])-float(observations[0]['observed'])
                if math.isfinite(span) and 2<=span<=30:result['observed_span_seconds']=round(span,3)
            except (ValueError,TypeError,KeyError):pass
        for key in ('baseline','observations'):
            raw=data.get(key);items=raw if isinstance(raw,list) else [raw]
            clean=[]
            for item in items[:2]:
                if not isinstance(item,dict):continue
                value={k:item[k] for k in ('light_mode','motion','light') if k in item}
                for k in ('motion','light'):
                    if value.get(k) in ('true','false'):value[k]=value[k]=='true'
                if value.get('light_mode') in ('auto','manual') and all(type(value.get(k)) is bool for k in ('motion','light')):clean.append(value)
            result[key]=clean if isinstance(raw,list) else (clean[0] if clean else {})
    for name in ('temperature_c','humidity_percent','voltage_v','current_a','power_w','timeout_seconds'):
        value = data.get(name)
        if type(value) in (int,float) and math.isfinite(value) and abs(value)<=1e6:
            result[name] = value
    for name in ('on','motion','light','sensor'):
        if type(data.get(name)) is bool: result[name] = data[name]
    if data.get('light_mode') in ('auto','manual'):result['light_mode']=data['light_mode']
    if isinstance(data.get('fans'),list) and len(data['fans'])==2 and all(type(v) is bool for v in data['fans']):result['fans']=list(data['fans'])
    if data.get('fan') in (1,2): result['fan'] = data['fan']
    for name in ('status','state'):
        if data.get(name) in ('ONLINE','OFFLINE','ON','OFF','OPEN','CLOSED','NORMAL','ALARM'):
            result[name] = data[name]
    if isinstance(data.get('actor_id'),str) and data['actor_id'] in ACTORS: result['actor_id'] = data['actor_id']
    if data.get('reason') in ('graceful_shutdown','no_live_message_received','broker_authentication_rejected','duplicate','expired_request','rate_limited','no_fresh_board_heartbeat','mqtt_enqueue_failed'):
        result['reason'] = data['reason']
    if data.get('action') in ('suppress_light','invert_near_far','restore_baseline','set_light','set_light_mode','set_fan','set_all'):
        result['action'] = data['action']
    if isinstance(data.get('request_sha256'),str) and re.fullmatch('[0-9a-f]{64}',data['request_sha256']):
        result['request_sha256']=data['request_sha256']
    if type(data.get('mqtt_dup')) is bool: result['mqtt_dup']=data['mqtt_dup']
    if str(data.get('mqtt_rc','')).isdigit(): result['mqtt_rc']=int(data['mqtt_rc'])
    # Broker session fields (enriched Collector). Each is validated; none is free text.
    try:
        if isinstance(data.get('source_ip'),str):result['source_ip']=str(ipaddress.ip_address(data['source_ip']))
    except ValueError:pass
    for name,low,high in (('source_port',1,65535),('listener_port',1,65535),('keepalive',0,65535),('qos',0,2),('mid',0,65535),('payload_bytes',0,1<<30)):
        if str(data.get(name,'')).isdigit() and low<=int(data[name])<=high:result[name]=int(data[name])
    for name in ('clean_start','retain'):
        if data.get(name) in (True,False,'true','false') and name in data:result[name]=data[name] in (True,'true')
    if data.get('mqtt_protocol') in ('MQTT 3.1','MQTT 3.1.1','MQTT 5'):result['mqtt_protocol']=data['mqtt_protocol']
    if isinstance(data.get('client_id'),str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',data['client_id']):result['client_id']=data['client_id']
    if data.get('mqtt_action') in ('PUBLISH','CONNECT','SUBSCRIBE'):result['mqtt_action']=data['mqtt_action']
    if isinstance(data.get('session_started_at'),str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',data['session_started_at']):result['session_started_at']=data['session_started_at']
    # Gateway confused-deputy evidence (already redacted upstream); preserve the fields that
    # tie the original caller to the forwarded privileged action.
    if isinstance(data.get('actor_origin'),str) and data['actor_origin'] in ACTORS:
        result['actor_origin'] = data['actor_origin']
    if data.get('forwarded_service_identity') == 'physical01-gateway':
        result['forwarded_service_identity'] = data['forwarded_service_identity']
    if data.get('requested_action') in ('set_fan','set_light','set_light_mode','set_fan','set_all'):
        result['requested_action'] = data['requested_action']
    if data.get('requested_mode') in ('auto','manual'): result['requested_mode'] = data['requested_mode']
    if data.get('mode') in ('auto','manual'): result['mode'] = data['mode']
    # SC-REPLAY-01 replay evidence (no raw caller payload copied): original nonce + guard state.
    if isinstance(data.get('original_request_id'),str) and re.fullmatch(r'[A-Za-z0-9_-]{1,80}',data['original_request_id']):
        result['original_request_id'] = data['original_request_id']
    if data.get('gateway_replay_guard') in ('on','off'): result['gateway_replay_guard'] = data['gateway_replay_guard']
    if type(data.get('forwarded_as_fresh_nonce')) is bool: result['forwarded_as_fresh_nonce'] = data['forwarded_as_fresh_nonce']
    if data.get('gateway_mode') in ('safe','fixture'): result['gateway_mode'] = data['gateway_mode']
    if data.get('gateway_decision') in ('allow','deny'): result['gateway_decision'] = data['gateway_decision']
    if type(data.get('requested_on')) is bool: result['requested_on'] = data['requested_on']
    if data.get('requested') in ('ON','OFF'): result['requested'] = data['requested']
    if data.get('suppressed_output') in ('light',): result['suppressed_output'] = data['suppressed_output']
    if data.get('mapping_integrity_status') in ('BASELINE','DEVIATION'):
        result['mapping_integrity_status'] = data['mapping_integrity_status']
    values = data.get('reasons',[])
    if isinstance(values,list): result['reasons'] = [v for v in values[:10] if isinstance(v,str) and v in REASONS]
    topic = data.get('topic')
    if isinstance(topic,str) and re.fullmatch(r'lab/devices/[A-Za-z0-9-]+/(commands|events|telemetry|state|status)',topic):
        if topic.split('/')[2] in DEVICES: result['topic'] = topic
    if isinstance(topic,str) and re.fullmatch(r'lab/requests/(node-red|physical01-tester)/esp32-s3-01',topic):
        result['topic']=topic
    if data.get('verification_method') == 'usb_host_readback':
        result['verification_method'] = 'usb_host_readback'
        result['changed_files'] = [f for f in data.get('changed_files',[]) if f in {'main.py','mqtt_bridge.py','command_policy.py'}]
        for field in ('approved_release',):
            if isinstance(data.get(field),str) and re.fullmatch('[0-9a-f]{64}',data[field]):result[field]=data[field]
        for field in ('expected_hashes','observed_hashes'):
            if isinstance(data.get(field),dict):
                result[field]={k:v for k,v in data[field].items() if k in {'main.py','mqtt_bridge.py','command_policy.py'} and isinstance(v,str) and re.fullmatch('[0-9a-f]{64}',v)}
    return result


def broker_position(data):
    """Exact position of the source line in the Mosquitto log (validated, never free text)."""
    if not isinstance(data,dict):return None
    file_id,offset=data.get('file_id',data.get('broker_file_id')),data.get('offset',data.get('broker_offset'))
    if not (isinstance(file_id,str) and re.fullmatch(r'\d{1,12}:\d{1,12}',file_id) and str(offset).isdigit() and len(str(offset))<=12):return None
    out={'file_id':file_id,'offset':int(offset)}
    sha=data.get('raw_sha256')
    if isinstance(sha,str) and re.fullmatch('[0-9a-f]{64}',sha):out['raw_sha256']=sha
    stamp=data.get('broker_timestamp')
    if isinstance(stamp,str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',stamp):out['broker_timestamp']=stamp
    return out


CHAIN_LAYER={
    'device_code_integrity_mismatch':'integrity_change', 'device_code_integrity_restored':'recovery',
    'gesture_mapping_request_accepted':'broker_accepted','gesture_mapping_request_rejected':'broker_rejected',
    'gateway_privilege_escalation_forwarded':'gateway_escalation','gateway_request_denied':'broker_rejected',
    'gateway_request_forwarded':'broker_accepted',
    'light_suppression_changed':'integrity_change','gesture_mapping_changed':'integrity_change',
    'light_suppressed':'device_command','gesture_mapping_evaluated':'device_command','light_control':'device_command',
    'light_command_executed':'device_command','light_command_failed':'recovery',
    'fan_command_executed':'device_command','fan_command_failed':'recovery',
    'light_mode_changed':'integrity_change','light_mode_change_failed':'recovery',
    'replay_attempt_detected':'integrity_change',
    'gesture_mapping_restored':'recovery','motion_detected':'sensor','motion_cleared':'sensor'}


def derive_chain(activity):
    # Correlate the physical01 attack chain from already-redacted activity. Each entry is
    # labelled by layer; device/integrity layers are GPIO-command level, not physical proof.
    chain=[]
    for event in activity or []:
        layer=CHAIN_LAYER.get(event.get('event_type'))
        if not layer: continue
        chain.append({'ref':event['ref'],'event_type':event['event_type'],'collected_at':event['collected_at'],
            'layer':layer,'payload':event.get('payload',{}),
            'physical_verification':'PENDING_OPERATOR_OBSERVATION' if layer in ('device_command','integrity_change','recovery') else None})
    return chain


def derive_actor_context(actor):
    if not actor: return None
    if actor == 'esp32-s3-01':
        return {'actor':actor,'identity_basis':'host_usb_measurement','authorization':'containment_target_not_attacker_identity','note':'Thiết bị cần cách ly; chưa xác định người sửa mã.'}
    return {'actor':actor,'identity_basis':'broker_acl_protected_topic',
        'authorization':'authenticated_lab_identity',
        'note':'Định danh lấy từ ACL topic của broker, không từ payload tự khai.'}


CHAIN_WINDOW=900  # correlate the attack chain over a wider window than the 120s activity context


def _chain_entry(event_id,event_type,when,payload):
    layer=CHAIN_LAYER[event_type]
    return {'ref':ref('event',event_id),'event_type':event_type,'collected_at':when,'layer':layer,
        'payload':safe_payload(payload),
        'physical_verification':'PENDING_OPERATOR_OBSERVATION' if layer in ('device_command','integrity_change','recovery') else None}


def _cap_chain(chain):
    # Always keep the distinct state-change events (gateway escalation, integrity change,
    # broker accept/reject, recovery). Cap the repetitive layers - device commands
    # (e.g. light_suppressed) AND sensor events (motion firing per pass) - so a burst of
    # motion cannot push the critical escalation evidence out of the bounded chain.
    critical=[c for c in chain if c['layer'] not in ('device_command','sensor')]
    commands=sorted([c for c in chain if c['layer']=='device_command'],key=lambda c:c['collected_at'])[:5]
    sensors=sorted([c for c in chain if c['layer']=='sensor'],key=lambda c:c['collected_at'])[:5]
    return sorted(critical+commands+sensors,key=lambda c:c['collected_at'])[-24:]


def chain_from_history(history, device, timestamp):
    chain=[]
    for event in history or []:
        if not isinstance(event,dict) or device is None or event.get('device_id')!=device: continue
        if event.get('event_type') not in CHAIN_LAYER or event.get('validation_status')!='valid': continue
        when=utc(event.get('collected_at'))
        if not when: continue
        try:
            if abs(datetime.fromisoformat(when).timestamp()-timestamp)>CHAIN_WINDOW: continue
        except (ValueError,OverflowError): continue
        chain.append(_chain_entry(event.get('event_id','missing'),event['event_type'],when,event.get('payload')))
    return _cap_chain(chain)


def validate_chain(raw_chain, timestamp):
    chain=[]
    for item in raw_chain or []:
        if not isinstance(item,dict): continue
        et=item.get('event_type'); when=utc(item.get('collected_at'))
        if (et not in CHAIN_LAYER or not when or not re.fullmatch(r'event:[0-9a-f]{16}',str(item.get('ref','')))): continue
        try:
            if abs(datetime.fromisoformat(when).timestamp()-timestamp)>CHAIN_WINDOW: continue
        except (ValueError,OverflowError): continue
        layer=CHAIN_LAYER[et]
        chain.append({'ref':item['ref'],'event_type':et,'collected_at':when,'layer':layer,
            'payload':safe_payload(item.get('payload')),
            'physical_verification':'PENDING_OPERATOR_OBSERVATION' if layer in ('device_command','integrity_change','recovery') else None})
    return _cap_chain(chain)


def build_context(incident, alert=None, history=None, network=None, coverage=None):
    iid = valid_incident_id(incident['id'])
    rule_id = str(incident['rule_id'])
    if rule_id not in RULES: raise ValueError('unsupported_rule')
    timestamp = incident['alert_time']
    if type(timestamp) not in (int,float) or not math.isfinite(timestamp):
        raise ValueError('invalid_incident_time')
    device = incident.get('device') if isinstance(incident.get('device'),str) and incident['device'] in DEVICES else None
    actor = incident.get('actor') if isinstance(incident.get('actor'),str) and incident['actor'] in ACTORS else None
    status = incident.get('status') if isinstance(incident.get('status'),str) and incident['status'] in STATUSES else 'review_required'
    primary = {'ref':ref('incident',iid),'rule_id':rule_id,'actor':actor,'device':device,
               'status':status,'alert_time':datetime.fromtimestamp(timestamp,timezone.utc).isoformat()}
    alert_data = None
    if alert is not None:
        from .network import normalize_hit
        alert=normalize_hit(alert)
        source = alert.get('_source',{})
        evidence = incident.get('evidence',{})
        if (alert.get('_id') != evidence.get('document_id') or alert.get('_index') != evidence.get('index') or
            source.get('rule',{}).get('id') != rule_id or source.get('manager',{}).get('name')!='wazuh.manager' or
            source.get('agent',{}).get('id')!='000' or source.get('location')!=('/soar/audit.ndjson' if rule_id=='110200' else '/sensor/eve.json' if rule_id in ('110170','110171') else '/gateway/events.ndjson' if rule_id=='110190' else '/iot/events.ndjson')):
            raise ValueError('alert_does_not_match_validated_incident')
        data = source.get('data',{})
        if data.get('event_type') != RULES[rule_id]['event_type'] or data.get('test_fixture') in (True,'true'):
            raise ValueError('alert_event_mismatch')
        payload = safe_payload(data.get('payload'))
        alert_data = {'ref':ref('alert',alert['_id']),'event_type':data['event_type'],
                      'timestamp':utc(source.get('timestamp')),'payload':payload}
        cid=data.get('correlation_id')
        if isinstance(cid,str) and re.fullmatch('[A-Za-z0-9_-]{1,80}',cid):alert_data['correlation_id']=cid
        if data.get('correlation_id_origin') in ('generated','preserved'):alert_data['correlation_id_origin']=data['correlation_id_origin']
        position=broker_position(data)
        if position:alert_data['broker']=position
        if device is None and 'topic' in payload:
            device = payload['topic'].split('/')[-1] if payload['topic'].startswith('lab/requests/') else payload['topic'].split('/')[2]
    activity = []
    if not isinstance(history,(list,type(None))): raise ValueError('invalid_history')
    for event in (history or [])[:5000]:
        if not isinstance(event,dict) or event.get('device_id') != device or device is None: continue
        stamp = utc(event.get('collected_at'))
        if not stamp or abs(datetime.fromisoformat(stamp).timestamp()-timestamp)>120: continue
        if not isinstance(event.get('event_type'),str) or event['event_type'] not in EVENTS or event.get('validation_status')!='valid': continue
        activity.append({'ref':ref('event',event.get('event_id','missing')),'event_type':event['event_type'],
            'collected_at':stamp,'simulated':event.get('simulated') if type(event.get('simulated')) is bool else None,
            'payload':safe_payload(event.get('payload'))})
    operational={'health','state','telemetry','heartbeat','motion_detected','motion_cleared'}
    ordered=sorted(activity,key=lambda e:e['collected_at'],reverse=True)
    chosen=([e for e in ordered if e['event_type'] not in operational]+[e for e in ordered if e['event_type'] in operational])[:20]
    activity=sorted(chosen,key=lambda e:e['collected_at'])
    metadata = {}
    if network is None and alert is not None and rule_id in ('110170','110171'):
        network=alert['_source'].get('data',{})
    if isinstance(network,dict):
        for name in ('src_ip','dest_ip'):
            try:
                if isinstance(network[name],str): metadata[name] = str(ipaddress.ip_address(network[name]))
            except (KeyError,ValueError,TypeError): pass
        for name in ('src_port','dest_port'):
            if type(network.get(name)) is int and 1<=network[name]<=65535: metadata[name]=network[name]
        if network.get('proto') in ('TCP','UDP'): metadata['proto']=network['proto']
        if metadata: metadata['verification']='provided_metadata_not_independently_captured_by_agent'
    return {'schema_version':1,'incident_id':iid,'incident':primary,'rule':dict(RULES[rule_id],id=rule_id,ref='rule:'+rule_id),
            'alert':alert_data,'activity':activity,'attack_chain':chain_from_history(history,device,timestamp),
            'actor_context':derive_actor_context(actor),'network_metadata':metadata,
            'coverage':{'history_window_seconds':120,'history_limit':20,
                'history_scan_truncated':bool((coverage or {}).get('history_scan_truncated',False)),
                'history_from_cached_snapshot':False,
                'history_source':'wazuh_indexer' if (coverage or {}).get('history_source')=='wazuh_indexer' else 'provided_snapshot',
                'history_is_time_context_not_causal_proof':True},
            'target_device':device,'privacy':'allowlisted_fields_only_identifiers_hashed_no_raw_logs_or_secrets'}


def canonical_context(raw):
    """Revalidate saved snapshots too; a file is never trusted prompt text."""
    if not isinstance(raw,dict): raise ValueError('invalid_context')
    iid = valid_incident_id(raw.get('incident_id'))
    incident = raw.get('incident',{})
    rule_id = incident.get('rule_id')
    if not isinstance(rule_id,str) or rule_id not in RULES: raise ValueError('invalid_rule')
    stamp = utc(incident.get('alert_time'))
    if stamp is None: raise ValueError('invalid_alert_time')
    row = {'id':iid,'rule_id':rule_id,'alert_time':datetime.fromisoformat(stamp).timestamp(),
           'device':incident.get('device'),'actor':incident.get('actor'),'status':incident.get('status')}
    clean = build_context(row)
    target = raw.get('target_device')
    if isinstance(target,str) and target in DEVICES: clean['target_device']=target
    alert = raw.get('alert')
    if isinstance(alert,dict):
        if (not re.fullmatch(r'alert:[0-9a-f]{16}',str(alert.get('ref',''))) or
            alert.get('event_type') != RULES[rule_id]['event_type']):
            raise ValueError('invalid_alert_snapshot')
        clean['alert']={'ref':alert['ref'],'event_type':alert['event_type'],
                        'timestamp':utc(alert.get('timestamp')),'payload':safe_payload(alert.get('payload'))}
        cid=alert.get('correlation_id')
        if isinstance(cid,str) and re.fullmatch('[A-Za-z0-9_-]{1,80}',cid):clean['alert']['correlation_id']=cid
        if alert.get('correlation_id_origin') in ('generated','preserved'):clean['alert']['correlation_id_origin']=alert['correlation_id_origin']
        position=broker_position(alert.get('broker'))
        if position:clean['alert']['broker']=position
    activity = raw.get('activity',[])
    if not isinstance(activity,list): raise ValueError('invalid_activity')
    for event in activity[:20]:
        if not isinstance(event,dict): continue
        when = utc(event.get('collected_at'))
        if (not when or abs(datetime.fromisoformat(when).timestamp()-row['alert_time'])>120 or
            not isinstance(event.get('event_type'),str) or event['event_type'] not in EVENTS or
            not re.fullmatch(r'event:[0-9a-f]{16}',str(event.get('ref','')))):
            continue
        clean['activity'].append({'ref':event['ref'],'event_type':event['event_type'],'collected_at':when,
            'simulated':event.get('simulated') if type(event.get('simulated')) is bool else None,
            'payload':safe_payload(event.get('payload'))})
    clean['activity']=sorted(clean['activity'],key=lambda e:e['collected_at'])
    network = raw.get('network_metadata')
    clean['network_metadata']=build_context(row,network=network)['network_metadata']
    if isinstance(raw.get('coverage'),dict):
        clean['coverage']['history_scan_truncated']=raw['coverage'].get('history_scan_truncated') is True
        clean['coverage']['history_from_cached_snapshot']=raw['coverage'].get('history_from_cached_snapshot') is True
        if raw['coverage'].get('history_source')=='wazuh_indexer':clean['coverage']['history_source']='wazuh_indexer'
        captured=utc(raw['coverage'].get('history_snapshot_utc'))
        if captured: clean['coverage']['history_snapshot_utc']=captured
    clean['attack_chain']=validate_chain(raw.get('attack_chain'),row['alert_time'])
    return clean
