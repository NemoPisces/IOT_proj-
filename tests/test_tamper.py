"""Trust boundary, control logic and SOAR scope tests; no real board or broker."""
import ast
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
import sys
from unittest.mock import Mock
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'scripts'));sys.path.insert(0,str(ROOT/'ai-agent'))
from collector.integrity import canonical, verify_record, IntegrityTail, FILES
from tamper_lab import build_variant
from soar.engine import Engine
from ai_agent.context import build_context
from ai_agent.analysis import fallback


def observation(mismatch=True):
    expected={f:'a'*64 for f in FILES};actual=dict(expected)
    if mismatch:actual['main.py']='b'*64
    return {'event_id':'1'*32,'run_id':'2'*32,'approved_release':'3'*64,
        'observed_at':datetime.now(timezone.utc).isoformat(),'device_id':'esp32-s3-01',
        'event_type':'device_code_integrity_mismatch' if mismatch else 'device_code_integrity_match',
        'expected_hashes':expected,'observed_hashes':actual}


def signed(value,key=b'host-key'):
    return {'observation':value,'signature':hmac.new(key,canonical(value),hashlib.sha256).hexdigest()}


def test_verified_hash_mismatch_is_independent_of_device_claims():
    event=verify_record(signed(observation()),b'host-key')
    assert event['source']=='host_integrity' and event['payload']['changed_files']==['main.py']
    assert event['identity_basis']=='verified_host_hmac' and event['simulated'] is False


def test_modified_or_forged_host_signature_rejected():
    record=signed(observation());record['observation']['device_id']='plug-01'
    with pytest.raises(ValueError):verify_record(record,b'host-key')
    with pytest.raises(ValueError):verify_record(signed(observation(),b'attacker-key'),b'host-key')


def test_signed_inconsistent_verdict_rejected():
    value=observation(False);value['event_type']='device_code_integrity_mismatch'
    with pytest.raises(ValueError):verify_record(signed(value),b'host-key')


def test_collector_restart_does_not_reemit_observation(tmp_path):
    queue=tmp_path/'queue';queue.mkdir();key=tmp_path/'key';key.write_bytes(b'host-key')
    (queue/'event.json').write_text(json.dumps(signed(observation())))
    checkpoint=tmp_path/'seen.json';events=[]
    IntegrityTail(queue,key,checkpoint).poll(events.append)
    IntegrityTail(queue,key,checkpoint).poll(events.append)
    assert len(events)==1


def test_lab_variant_only_suppresses_pir_on():
    source=(ROOT/'esp32/main.py').read_text();variant=build_variant(source)
    tree=ast.parse(variant);fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='set_light')
    ns={'light_state':False,'light_last_off_ms':None,'LIGHT_ACTIVE':1,'light_pin':Mock(),
        '_lab_tamper_notice':False,'event':Mock(),'time':Mock(),'print':Mock()}
    exec(compile(ast.Module(body=[fn],type_ignores=[]),'variant','exec'),ns)
    assert ns['set_light'](True,'pir') is False
    ns['light_pin'].value.assert_called_with(0)
    assert ns['set_light'](True,'web') is True
    assert ns['set_light'](False,'shutdown') is False


def hit(event):
    return {'_index':'wazuh-alerts-test','_id':'tamper-1','_source':{
        'timestamp':datetime.now(timezone.utc).isoformat(),'id':'tamper-alert',
        'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/iot/events.ndjson',
        'rule':{'id':'110160'},'data':event}}


def test_tamper_target_is_device_not_attributed_attacker(tmp_path):
    e=Engine(tmp_path,Mock());event=verify_record(signed(observation()),b'host-key');alert=hit(event)
    iid=e.ingest(alert);row=e.get(iid)
    assert row['eligible'] and row['actor']=='esp32-s3-01'
    row['evidence']=json.loads(row['evidence'])
    context=build_context(row,alert,[]);report=fallback(context)
    assert report['human_report']['muc_nguy_hiem']=='MEDIUM'
    assert report['can_execute'] is False and report['impact']['physical_effect_verified'] is False
    assert context['actor_context']['authorization']=='containment_target_not_attacker_identity'
    assert context['alert']['payload']['changed_files']==['main.py']
    e.db.close()


def test_device_self_claim_cannot_authorize_containment(tmp_path):
    e=Engine(tmp_path,Mock());event=verify_record(signed(observation()),b'host-key');event['source']='device'
    row=e.get(e.ingest(hit(event)))
    assert not row['eligible'] and row['actor'] is None
    e.db.close()


def test_acl_restore_requires_usb_recovery_attestation(tmp_path):
    backend=Mock();backend.read.return_value=('broker','acl')
    e=Engine(tmp_path,backend);event=verify_record(signed(observation()),b'host-key');iid=e.ingest(hit(event))
    e.db.execute("UPDATE incidents SET status='contained_pending_verification',container='broker',after_acl='acl' WHERE id=?",(iid,))
    with pytest.raises(ValueError,match='usb_recovery_verification_required'):
        e.plan(iid,'restore')
    e.db.close()
