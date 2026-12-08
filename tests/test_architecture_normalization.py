"""Contracts for unchanged firmware, network attribution and model-owned synthesis."""
import copy
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import sys

import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.agent import investigate
from ai_agent.context import build_context
from ai_agent.reasoning import response_proposals,metrics
from soar.engine import Engine
from soar.network import normalize_hit
from ai_agent.network import normalize_hit as agent_normalize


def network_hit():
    return {'_index':'wazuh-alerts-test','_id':'offline-unit-fixture',
        '_source':{'rule':{'id':'110170'},'timestamp':'2026-11-11T10:00:00Z',
        'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/sensor/eve.json',
        'data':{'event_type':'alert','src_ip':'172.18.0.1','dest_ip':'172.18.0.4',
        'dest_port':'8883','device_id':'esp32-s3-01','alert':{'signature_id':'2000001'}}}}


def test_network_alert_cannot_become_broker_actor_or_device_quarantine(tmp_path):
    stamp=datetime(2026,11,11,10,0,1,tzinfo=timezone.utc).timestamp()
    engine=Engine(tmp_path,object(),clock=lambda:stamp)
    hit=network_hit();iid=engine.ingest(hit);row=engine.get(iid)
    assert row['actor'] is None and row['device'] is None and not row['eligible']
    assert row['status']=='review_required'
    row['evidence']=json.loads(row['evidence']);context=build_context(row,hit)
    assert context['network_metadata']['src_ip']=='172.18.0.1'
    assert context['target_device'] is None
    assert agent_normalize(hit)==normalize_hit(hit)
    with pytest.raises(ValueError):engine.plan(iid,'restrict')


def test_wrong_signature_or_source_is_rejected():
    for field,value in [('location','/iot/events.ndjson')]:
        hit=network_hit();hit['_source'][field]=value
        with pytest.raises(ValueError):normalize_hit(hit)
    hit=network_hit();hit['_source']['data']['alert']['signature_id']='1000001'
    with pytest.raises(ValueError):normalize_hit(hit)


def test_thonny_bundle_contains_only_runtime_and_preserves_bytes():
    folder=ROOT/'deployment/thonny';manifest=json.loads((folder/'MANIFEST.json').read_text())
    assert set(manifest)=={'main.py','web_ui.py','mqtt_bridge.py','command_policy.py','config.py','ca.der','mqtt_as/__init__.py'}
    for name,digest in manifest.items():
        assert (folder/name).read_bytes()==(ROOT/'esp32'/name).read_bytes()
        assert hashlib.sha256((folder/name).read_bytes()).hexdigest()==digest
    assert not (folder/'lab_physical01.py').exists()


def test_agent_synthesizes_different_summary_and_chooses_response_without_rule_flow():
    from test_ai_agent import context,Model,tool
    ctx=context();text='Các bằng chứng hiện có chỉ xác nhận yêu cầu bị từ chối; cần đối chiếu cấu hình client.'
    final={'summary':text,'suspected_causes':['Cấu hình topic của client có thể sai.'],
        'evidence_refs':[ctx['alert']['ref']],'uncertainty':['Không có bằng chứng thiết bị nhận lệnh.'],
        'recommendation_codes':['monitor','review_acl'],'confidence':'low'}
    model=Model([tool('get_recent_activity'),tool('get_incident'),tool('get_rule'),
        {'message':{'role':'assistant','content':json.dumps(final)}}])
    report=investigate(ctx,model)
    assert report['backend']=='ollama_agent' and report['summary']==text
    assert report['summary']!=report['observed_rule_summary']
    assert [x['code'] for x in report['recommended_actions']]==['monitor','review_acl']
    assert [x['soar_action'] for x in report['response_proposals']]==[None,'review_acl']
    assert all(not x['requires_operator_approval'] for x in report['response_proposals'])
    assert 'enum' not in model.last_schema['properties']['summary']


def test_model_cannot_override_soar_freshness_or_identity_gate():
    from test_ai_agent import context
    ctx=context();assessment={'recommendation_codes':['contain_identity']}
    now=datetime(1970,1,1,0,16,41,tzinfo=timezone.utc)
    assert response_proposals(assessment,ctx,now)[0]['executable_after_approval']
    ctx['incident']['actor']=None
    assert not response_proposals(assessment,ctx,now)[0]['executable_after_approval']
    ctx=context()
    assert not response_proposals(assessment,ctx,datetime.now(timezone.utc))[0]['executable_after_approval']


def test_soar_network_collection_writes_evidence_and_audit_without_blocking(tmp_path):
    from soar.network_response import collect
    hit=network_hit();stamp=datetime(2026,11,11,10,0,1,tzinfo=timezone.utc).timestamp()
    engine=Engine(tmp_path,object(),clock=lambda:stamp);iid=engine.ingest(hit);calls=[]
    def query(body):
        calls.append(body)
        return {'hits':{'total':{'value':1,'relation':'eq'},'hits':[hit]}}
    path=collect(engine,iid,query);report=json.loads(path.read_text())
    assert len(calls)==2 and report['source']=='wazuh_indexer'
    assert report['ip_block_executed'] is False and not report['actor_identity_verified']
    assert engine.get(iid)['status']=='review_required'
    events={r[0] for r in engine.db.execute('SELECT event_type FROM audit')}
    assert 'network_collection_completed' in events and 'action_started' not in events


def test_monitor_deduplicates_alerts_and_never_auto_approves(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from soar import monitor
    hit=network_hit();hit['_source']['timestamp']=datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(monitor,'fetch_alerts',lambda since:[hit])
    controller=SimpleNamespace(ai_job={'active':True})
    service=monitor.Monitor(tmp_path,controller)
    service.sync_once();service.sync_once()
    assert len(service.queue)==1 and service.state['automatic_containment'] is False
    engine=Engine(tmp_path/'evidence/local/soar',object())
    assert engine.db.execute('SELECT COUNT(*) FROM approvals').fetchone()[0]==0
    assert engine.db.execute('SELECT COUNT(*) FROM incidents').fetchone()[0]==1
