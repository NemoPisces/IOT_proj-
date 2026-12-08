"""Validate known Suricata detections without inventing MQTT actor identities."""
import copy

SIGNATURES={'110170':2000001,'110171':2000002}


def normalize_hit(hit):
    source=hit.get('_source',{});rule=str(source.get('rule',{}).get('id'))
    if rule not in SIGNATURES:return hit
    data=source.get('data',{})
    if (source.get('location')!='/sensor/eve.json' or data.get('event_type')!='alert'
        or str(data.get('alert',{}).get('signature_id'))!=str(SIGNATURES[rule])):
        raise ValueError('suricata_signature_provenance_mismatch')
    result=copy.deepcopy(hit);data=result['_source']['data']
    data['event_type']='network_connection_burst' if rule=='110170' else 'plaintext_command_observed'
    data['payload']={'signature_id':SIGNATURES[rule]}
    # IP metadata remains network evidence, not broker-authenticated identity.
    data.pop('device_id',None)
    return result
