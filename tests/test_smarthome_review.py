"""Offline regression tests; fixtures never enter the live SIEM or ESP32."""
import ast
from datetime import datetime,timezone,timedelta
import http.client
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scenario-runner'))
from demo import server


@pytest.mark.parametrize('age,current',[(0,True),(20,True),(3600,False),(-100,False)])
def test_dashboard_marks_old_or_future_telemetry_as_unconfirmed(monkeypatch,age,current):
    stamp=(datetime.now(timezone.utc)-timedelta(seconds=age)).isoformat()
    event={'device_id':'esp32-s3-01','event_type':'health','collected_at':stamp,
        'payload':{'light':True,'light_mode':'auto'}}
    monkeypatch.setattr(server.subprocess,'run',lambda *a,**k:SimpleNamespace(stdout=json.dumps(event)))
    state,_=server.Controller().phys_device()
    assert state['state_is_current'] is current
    assert state['state_observed_at']==stamp


def test_deployed_ui_matches_readable_source_and_has_no_sample_data():
    tree=ast.parse((ROOT/'esp32/web_ui.py').read_text(encoding='utf-8'))
    html=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign)))
    assert html.strip()==(ROOT/'deployment/ui/smarthome.html').read_text(encoding='utf-8').strip()
    assert 'let state=null,online=false' in html
    assert 'Math.random' not in html and 'localStorage' not in html
    assert 'http://' not in html and 'https://' not in html


def test_preview_rejects_commands_without_contacting_device(monkeypatch):
    spec=importlib.util.spec_from_file_location('smarthome_preview',ROOT/'scripts/smarthome_preview.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    monkeypatch.setattr(module,'build_opener',lambda *a:pytest.fail('Must not contact board for a preview command'))
    app=module.ThreadingHTTPServer(('127.0.0.1',0),module.Handler)
    app.device='http://192.168.1.35';worker=threading.Thread(target=app.serve_forever,daemon=True);worker.start()
    try:
        conn=http.client.HTTPConnection('127.0.0.1',app.server_port,timeout=3)
        conn.request('POST','/fan/1/on');response=conn.getresponse()
        assert response.status==405 and b'no_commands_forwarded' in response.read()
        conn.close()
    finally:app.shutdown();app.server_close();worker.join(2)


def test_ui_locks_manual_light_and_clears_state_when_offline(tmp_path):
    html=(ROOT/'deployment/ui/smarthome.html').read_text(encoding='utf-8')
    code=html.split('<script>')[1].split('</script>')[0]
    harness=r'''
const vm=require('node:vm'),assert=require('node:assert/strict');
const ids=new Map();function element(id){if(!ids.has(id))ids.set(id,{textContent:'',disabled:true,attrs:{},classList:{add(){},remove(){},toggle(){}},setAttribute(k,v){this.attrs[k]=v;}});return ids.get(id);}
const controls=['fan-1','fan-2','light-toggle','mode-auto','mode-manual','fans-on','fans-off'].map(element);
const context={document:{body:{dataset:{}},getElementById:element,querySelectorAll:()=>controls},Date,AbortSignal,console,setInterval:()=>{},fetch:async()=>{throw Error('offline unit fixture');}};
vm.createContext(context);vm.runInContext(SOURCE,context);
vm.runInContext("state={light_mode:'auto'};online=true;polling=false;controls();",context);
assert.equal(element('light-toggle').disabled,true);assert.equal(element('fan-1').disabled,false);
vm.runInContext('polling=true;controls();',context);assert.ok(controls.every(c=>c.disabled));vm.runInContext('polling=false;',context);
vm.runInContext("state={light_mode:'manual'};controls();",context);assert.equal(element('light-toggle').disabled,false);
vm.runInContext("offline('offline unit fixture');",context);assert.ok(controls.every(c=>c.disabled));
assert.equal(element('received').textContent,'Không có dữ liệu hiện tại');assert.equal(element('light-state').textContent,'—');
'''.replace('SOURCE',json.dumps(code,ensure_ascii=True))
    path=tmp_path/'ui-contract.cjs';path.write_text(harness,encoding='utf-8')
    result=subprocess.run(['node',str(path)],capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr


def test_broker_cursor_survives_replaced_inode_without_replaying_old_lines(tmp_path):
    from collector.storage import BrokerTail
    folder=tmp_path/'logs';folder.mkdir();log=folder/'broker.log';cursor=tmp_path/'cursor.json'
    log.write_bytes(b'first line\nsecond line\n');seen=[]
    BrokerTail(folder,cursor).poll(lambda line,*args:seen.append(line))
    replacement=folder/'replacement';replacement.write_bytes(log.read_bytes()+b'new line\n')
    replacement.replace(log)
    BrokerTail(folder,cursor).poll(lambda line,*args:seen.append(line))
    assert seen==['first line\n','second line\n','new line\n']


def test_recovered_old_broker_denial_cannot_open_a_fresh_response_case(tmp_path):
    from collector.broker import normalize_broker
    from soar.engine import Engine
    line='2026-11-11T09:58:26Z: Denied PUBLISH from lab-denied-test (d0, q1, r0, m1, \'lab/devices/esp32-s3-01/commands\', ... (2 bytes))'
    event=normalize_broker(line,'changed-inode',100)
    assert event['historical_broker_event'] is True
    hit={'_index':'wazuh-alerts-unit-test','_id':'offline-fixture','_source':{
        'timestamp':datetime.now(timezone.utc).isoformat(),'rule':{'id':'110101'},
        'manager':{'name':'wazuh.manager'},'agent':{'id':'000'},'location':'/iot/events.ndjson','data':event}}
    engine=Engine(tmp_path/'journal',object())
    assert engine.ingest(hit) is None
    assert engine.db.execute('SELECT COUNT(*) FROM incidents').fetchone()[0]==0
