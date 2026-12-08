"""Extract broker security evidence without storing arbitrary raw log lines."""
import hashlib
import re
from datetime import datetime,timezone
from collector.schema import base_event

DENIED = re.compile(r"Denied PUBLISH from ([A-Za-z0-9_.:-]{1,128}) .*?'([^']{1,256})'")


def session_fields(line, tracker):
    """Connection context for a denied publish, from the broker's own log. Nothing here is guessed."""
    from collector.brokerlog import classify_address, parse_line
    event = parse_line(line)
    if event is None or event['kind'] != 'denied_publish':
        return {}
    fields = {'mqtt_action': 'PUBLISH', 'client_id': event['client_id'], 'mid': event['mid'], 'qos': event['qos'],
              'retain': event['retain'], 'payload_bytes': event['bytes']}
    session = tracker.session_for(event['client_id']) if tracker is not None else None
    if session:
        fields.update(source_ip=session['ip'], source_port=session['port'], listener_port=session['listener_port'],
                      mqtt_protocol=session['protocol'], keepalive=session['keepalive'], clean_start=session['clean_start'],
                      session_started_at=session['connected_at'], source_ip_basis='broker_log_peer_address',
                      source_ip_kind=classify_address(session['ip']))
    else:
        fields['session_context'] = 'connection_line_not_seen_by_collector'
    return fields


def normalize_broker(line, file_id, offset, tracker=None, parsed=None):
    parsed = parsed or __import__('collector.brokerlog', fromlist=['parse_line']).parse_line(line, offset)
    if parsed and parsed.get('connection_burst'):
        from collector.brokerlog import classify_address
        burst = parsed['connection_burst']
        payload = {
            **burst,
            'source_ip_kind': classify_address(burst['source_ip']),
            'identity_basis': 'broker_log_peer_address',
            'conclusion': 'connection_rate_anomaly_service_disruption_unproven',
        }
        event = base_event('mosquitto', 'mqtt_connection_burst', payload, result='observed')
        event.update(broker_timestamp=parsed['ts'], broker_file_id=file_id,
                     broker_offset=offset,
                     raw_sha256=hashlib.sha256(line.encode()).hexdigest(),
                     identity_basis='local_broker_log')
        return event
    match = DENIED.search(line)
    if match:
        kind, result = "mqtt_publish_denied", "denied"
        payload = {"actor_id": match[1], "topic": match[2], "identity_basis": "broker_username_as_clientid"}
        payload.update(session_fields(line, tracker))
    elif "not authorised" in line.lower() or "not authorized" in line.lower():
        kind, result = "mqtt_authentication_rejected", "denied"
        payload = {"actor_id": None, "reason": "broker_authentication_rejected"}
    else:
        return None
    device = None
    topic = payload.get('topic', '')
    match_target = re.fullmatch(r'lab/(?:devices/([A-Za-z0-9-]+)/(?:commands|events|state|status|telemetry)|requests/[A-Za-z0-9_-]+/([A-Za-z0-9-]+))', topic)
    if match_target:
        from collector.schema import DEVICES
        candidate = match_target[1] or match_target[2]
        if candidate in DEVICES: device = candidate
    event = base_event("mosquitto", kind, payload, device_id=device, result=result)
    event.update(broker_timestamp=line.split(": ", 1)[0][:80],
                 broker_file_id=file_id, broker_offset=offset,
                 raw_sha256=hashlib.sha256(line.encode()).hexdigest(), identity_basis="local_broker_log")
    try:
        stamp=datetime.fromisoformat(event['broker_timestamp'].replace('Z','+00:00'))
        age=(datetime.now(timezone.utc)-stamp).total_seconds()
        event['historical_broker_event']=age>120 or age < -5
    except (ValueError,TypeError):
        event['historical_broker_event']=True
    return event
