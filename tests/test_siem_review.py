"""Regression checks for SIEM provenance, truthful counters and console isolation."""
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import runpy
import sqlite3
import sys
from types import SimpleNamespace
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'scripts'),str(ROOT/'ai-agent'),str(ROOT/'scenario-runner')]
from demo import server
from soar import observability
from ai_agent.context import build_context,canonical_context
from ai_agent.analysis import fallback
import snapshot_ai_context


def case(rule='110160'):
    now=datetime.now(timezone.utc)
    kind='device_code_integrity_mismatch' if rule=='110160' else 'replay_attempt_detected'
    row={'id':'a'*32,'rule_id':rule,'device':'esp32-s3-01','actor':'esp32-s3-01' if rule=='110160' else 'physical01-tester',
        'status':'closed','alert_time':now.timestamp(),'evidence':{'index':'wazuh-alerts-test','document_id':'primary'}}
    alert={'_id':'primary','_index':'wazuh-alerts-test','_source':{'timestamp':now.isoformat(),
        'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/iot/events.ndjson','rule':{'id':rule},
        'data':{'device_id':'esp32-s3-01','event_type':kind,'payload':{'verification_method':'usb_host_readback','changed_files':['main.py']}}}}
    return row,alert


def test_agent_snapshot_uses_only_siem_alerts_and_records_provenance(tmp_path,monkeypatch):
    row,alert=case();calls=[]
    def query(body):
        calls.append(body)
        return {'hits':{'hits':[alert],'total':{'value':1,'relation':'eq'}}}
    monkeypatch.setattr(snapshot_ai_context,'ROOT',tmp_path)
    monkeypatch.setattr(snapshot_ai_context,'load_incident',lambda *a:row)
    monkeypatch.setattr(snapshot_ai_context,'query_indexer',query)
    context=snapshot_ai_context.snapshot(row['id'])
    assert len(calls)==2 and context['coverage']['history_source']=='wazuh_indexer'
    assert canonical_context(context)['coverage']['history_source']=='wazuh_indexer'
    proof=json.loads((tmp_path/'evidence/local/ai/contexts'/(row['id']+'-provenance.json')).read_text())
    assert proof['no_direct_collector_read'] is True and proof['primary']['document_id']=='primary'


def test_selected_incident_never_displays_other_incident_report(tmp_path,monkeypatch):
    monkeypatch.setattr(server,'PHYS_REPORTS',tmp_path)
    (tmp_path/('a'*32+'-old.json')).write_text(json.dumps({'incident_id':'a'*32}))
    (tmp_path/('b'*32+'-new.json')).write_text(json.dumps({'incident_id':'b'*32}))
    controller=server.Controller()
    assert controller.phys_report('a'*32)['incident_id']=='a'*32
    assert controller.phys_report('c'*32) is None
    assert controller.phys_report('../escape') is None


def test_normal_firmware_health_populates_state_and_tamper_is_in_timeline(monkeypatch):
    events=[{'device_id':'esp32-s3-01','event_type':'health','collected_at':'2026-11-11T10:00:00Z',
        'payload':{'light_mode':'auto','light':False,'motion':False,'sensor':False}},
        {'device_id':'esp32-s3-01','event_type':'device_code_integrity_mismatch','payload':{},'collected_at':'2026-11-11T10:00:01Z'}]
    monkeypatch.setattr(server.subprocess,'run',lambda *a,**k:SimpleNamespace(stdout='\n'.join(map(json.dumps,events))))
    state,timeline=server.Controller().phys_device()
    assert state['light_mode']=='auto' and state['state_observed_at']=='2026-11-11T10:00:00Z'
    assert timeline[-1]['event_type']=='device_code_integrity_mismatch'


def test_exact_siem_aggregation_is_not_recent_sample_count(tmp_path,monkeypatch):
    rules=tmp_path/'detections/wazuh';rules.mkdir(parents=True)
    (rules/'hybrid_iot_rules.xml').write_text('<group><rule id="110160"/></group>')
    db=tmp_path/'evidence/local/soar';db.mkdir(parents=True)
    with sqlite3.connect(db/'incidents.sqlite3') as c:
        c.execute('CREATE TABLE incidents(id,status,container,before_acl,after_acl,rule_id,alert_time,evidence)')
        c.execute('CREATE TABLE audit(seq,timestamp,incident,event_type,details)')
    monkeypatch.setattr(observability,'ROOT',tmp_path)
    monkeypatch.setattr(observability,'ids_metrics',lambda:{'running':True})
    def query(body):
        if body['size']==0:return {'hits':{'total':{'value':12345}},'aggregations':{
            'project':{'doc_count':10000,'rules':{'buckets':[{'key':'110160','doc_count':1},{'key':'110120','doc_count':9999}]}}}}
        return {'hits':{'hits':[]}}
    monkeypatch.setattr(observability,'query_indexer',query)
    output=observability.overview()
    assert output['siem']['project_alerts']==10000 and output['siem']['tamper_findings']==1


def test_ids_counts_exclude_old_full_zip_evidence(tmp_path,monkeypatch):
    folder=tmp_path/'evidence/local/phase5/live';folder.mkdir(parents=True)
    events=[{'timestamp':'2026-10-31T00:00:00+0000','event_type':'alert','alert':{'signature_id':1000001}},
        {'timestamp':'2026-11-11T10:01:00+0000','event_type':'tls'}]
    (folder/'eve.json').write_text('\n'.join(map(json.dumps,events)))
    (folder/'stats.json').write_text(json.dumps({'timestamp':'2026-11-11T10:02:00+0000','stats':{'capture':{'kernel_packets':10,'kernel_drops':0}}}))
    monkeypatch.setattr(observability,'ROOT',tmp_path)
    monkeypatch.setattr(observability.subprocess,'check_output',lambda *a,**k:json.dumps([{'State':{'Running':True,'StartedAt':'2026-11-11T10:00:00.000000000Z'}}]).encode())
    result=observability.ids_metrics()
    assert result['eve_counts']=={'tls':1} and result['signature_counts']=={}


def test_gateway_replay_alert_alone_does_not_prove_device_execution():
    row,alert=case('110150');report=fallback(build_context(row,alert,[]))
    assert report['impact']['device_executed_command'] is False
    assert report['impact']['physical_effect_verified'] is False


def test_short_attack_changes_only_pir_call_offline(tmp_path,monkeypatch):
    fixtures=tmp_path/'lab-fixtures';fixtures.mkdir()
    script=fixtures/'attack_tamper.py';script.write_bytes((ROOT/'lab-fixtures/attack_tamper.py').read_bytes())
    original=(ROOT/'esp32/main.py').read_text();uploads=[]
    def fake_command(args,**kw):
        if args[-4:-2]==['fs','cp']:
            if args[-2]==':/main.py':Path(args[-1]).write_text(original)
            elif args[-1]==':/main.py':uploads.append(Path(args[-2]).read_text())
    import subprocess
    monkeypatch.setattr(subprocess,'run',fake_command)
    monkeypatch.setattr(sys,'argv',[str(script),'COM7','--execute'])
    runpy.run_path(str(script),run_name='__main__')
    assert uploads==[original.replace('            set_light(True, source="pir")','            set_light(False, source="pir")')]


def test_expired_incident_cannot_be_presented_as_actionable():
    row={'eligible':True,'actor':'esp32-s3-01','status':'awaiting_approval','alert_time':1000}
    assert server.response_eligible(row,1001)
    assert not server.response_eligible(row,2000)

def test_readonly_ai_does_not_block_response_job():
    import threading
    controller=server.Controller(); release=threading.Event(); responded=threading.Event()
    try:
        controller.launch('phys_analyze',lambda:release.wait(3))
        controller.launch('phys_contain',responded.set)
        assert responded.wait(1) and controller.ai_job['active']
    finally:
        release.set()
