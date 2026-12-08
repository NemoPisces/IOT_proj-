"""Offline checks for native saved objects and local session configuration."""
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
import yaml
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'scripts'))
from setup_wazuh_soc_dashboard import build_objects


def test_native_panels_resolve_owned_objects_and_live_index():
    objects=build_objects();ids={o['id'] for o in objects}
    assert len(ids)==len(objects)==14
    assert all(o['id'].startswith('hybrid-iot-') for o in objects)
    dashboard=next(o for o in objects if o['type']=='dashboard')
    panels=json.loads(dashboard['attributes']['panelsJSON'])
    references={r['name']:r for r in dashboard['references']}
    assert len(panels)==13
    for p in panels:assert references[p['panelRefName']]['id'] in ids
    for o in objects:
        if o['type'] in ('visualization','search'):
            s=json.loads(o['attributes']['kibanaSavedObjectMeta']['searchSourceJSON'])
            assert s['indexRefName']==o['references'][0]['name']
            assert o['references'][0]['id']=='wazuh-alerts-*'
    assert dashboard['attributes']['timeFrom']=='now-24h'
    assert dashboard['attributes']['refreshInterval']['value']==30000


def test_attack_feed_does_not_mix_telemetry_audit_or_recovery():
    objects=build_objects();feed=next(o for o in objects if o['id']=='hybrid-iot-findings')
    q=json.loads(feed['attributes']['kibanaSavedObjectMeta']['searchSourceJSON'])['query']['query']
    assert q=='rule.id:(110101 OR 110190 OR 110200)'
    assert '110180' not in q and '110120' not in q and '110201' not in q
    assert 'data.correlation_id' in feed['attributes']['columns']


def test_session_is_eight_hours_without_disabling_tls_or_auth():
    p=ROOT/'infrastructure/wazuh/local/config/wazuh_dashboard/opensearch_dashboards.yml'
    c=yaml.safe_load(p.read_text())
    assert c['opensearch_security.session.ttl']==28800000
    assert c['opensearch_security.cookie.ttl']==28800000
    assert c['opensearch_security.session.keepalive'] is True
    assert c['opensearch_security.cookie.secure'] is True
    assert c['server.ssl.enabled'] is True
    assert c['opensearch.ssl.verificationMode']!='none'


def test_outcome_rules_are_not_classified_as_attacks():
    rules={r.attrib['id']:r for r in ET.parse(ROOT/'detections/wazuh/hybrid_iot_rules.xml').getroot()}
    for rid in ('110101','110190','110200'):assert 'iot_security_detection' in rules[rid].findtext('group')
    for rid in ('110201','110202','110203','110204','110205'):
        assert rules[rid].findtext('if_sid')=='110120'
        assert 'iot_security_detection' not in rules[rid].findtext('group')
