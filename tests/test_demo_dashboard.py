"""Dashboard HTTP and pacing tests; no real simulation, approval or broker change."""
import http.client
import io
import json
from pathlib import Path
import sys
import threading
import time
import zipfile

import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scenario-runner'))
from scenarios import core
from demo import server


@pytest.fixture
def web():
    app=server.ThreadingHTTPServer(('127.0.0.1',0),server.Handler)
    app.controller=server.Controller()
    worker=threading.Thread(target=app.serve_forever,daemon=True); worker.start()
    yield app
    app.shutdown(); app.server_close(); worker.join(2)


def request(web,path='/',method='GET',payload=None,headers=None):
    connection=http.client.HTTPConnection('127.0.0.1',web.server_port,timeout=3)
    connection.request(method,path,json.dumps(payload) if payload is not None else None,headers or {})
    response=connection.getresponse(); content=response.read(); result=(response.status,dict(response.headers),content)
    connection.close(); return result


def test_page_assets_and_no_automatic_start(web):
    for path in ('/','/style.css','/app.js','/api/state'):
        status,headers,content=request(web,path)
        assert status==200 and content
        assert headers['Cache-Control']=='no-store'
        assert "frame-ancestors 'none'" in headers['Content-Security-Policy']
    page=request(web)[2].decode()
    assert '__CSRF_TOKEN__' not in page and web.controller.token in page
    assert web.controller.job['active'] is False and web.controller.selected is None


def test_operations_pages_share_assets_and_keep_details_collapsed(web):
    for path, page_name in (('/', 'overview'), ('/defender', 'defender'), ('/console', 'defender')):
        status, headers, content = request(web, path)
        page = content.decode()
        assert status == 200 and '__CSRF_TOKEN__' not in page
        assert 'data-page="' + page_name + '"' in page
        assert 'src="/console.js"' in page and 'href="/console.css"' in page
        assert 'class="main-nav"' in page
        assert '<details class="tech' in page and '<details open' not in page
        assert 'href="/soar"' not in page
        if page_name == 'defender': assert 'id="wf-steps"' in page
    for asset in ('/console.js', '/console.css', '/overview.js'):
        assert request(web, asset)[0] == 200
    assert web.controller.job['active'] is False and web.controller.ai_job['active'] is False


@pytest.mark.parametrize('origin,token',[('http://evil.invalid','correct'),('correct','wrong'),(None,'correct')])
def test_mutation_rejects_wrong_origin_or_token(web,origin,token):
    headers={'Content-Type':'application/json','X-Demo-Token':web.controller.token if token=='correct' else token}
    if origin: headers['Origin']='http://127.0.0.1:'+str(web.server_port) if origin=='correct' else origin
    assert request(web,'/api/action/check','POST',{},headers)[0]==403


def test_same_origin_action_accepted_without_subprocess(web,monkeypatch):
    seen=[];monkeypatch.setattr(web.controller,'action',lambda *args:seen.append(args))
    headers={'Content-Type':'application/json','X-Demo-Token':web.controller.token,
        'Origin':'http://127.0.0.1:'+str(web.server_port)}
    assert request(web,'/api/action/check','POST',{},headers)[0]==202
    assert seen==[('check',{})]


def test_rebinding_host_and_traversal_rejected(web):
    assert request(web,headers={'Host':'evil.invalid'})[0]==403
    assert request(web,'/../../infrastructure/secrets/credentials.json')[0]==404
    assert request(web,'/api/export?run=../../secrets')[0]==404


def test_start_needs_fresh_readiness(monkeypatch):
    app=server.Controller()
    monkeypatch.setattr(app,'subprocess',lambda *a,**k:pytest.fail('Unexpected simulation'))
    with pytest.raises(ValueError,match='fresh_ready'): app.action('start',{})
    app.health={'status':'READY'};app.checked_monotonic=time.monotonic()-100
    with pytest.raises(ValueError,match='fresh_ready'): app.action('start',{})


def test_response_requires_explicit_consent(tmp_path,monkeypatch):
    monkeypatch.setattr(core,'ROOT',tmp_path)
    run=core.Run(directory=tmp_path/'runs')
    run.data['state']='AWAITING_APPROVAL';run.data['steps']['ai']['result']='PASS';run.save()
    monkeypatch.setattr(server,'Run',lambda identifier:core.Run(identifier,directory=tmp_path/'runs'))
    app=server.Controller();app.selected=run.id
    monkeypatch.setattr(app,'launch',lambda *a,**k:pytest.fail('Unexpected action'))
    with pytest.raises(ValueError,match='explicit_containment'):app.action('respond',{'run_id':run.id,'operator':'test'})


def test_gate_waits_for_real_operator_marker(tmp_path,monkeypatch):
    monkeypatch.setattr(core,'ROOT',tmp_path)
    run=core.Run(directory=tmp_path/'runs');run.data['step_mode']=True
    thread=threading.Thread(target=run.gate,args=('publish',));thread.start()
    deadline=time.monotonic()+2
    while run.data.get('presentation',{}).get('status')!='WAITING_OPERATOR' and time.monotonic()<deadline: time.sleep(.01)
    assert thread.is_alive() and run.data['presentation']['gate']=='publish'
    (run.folder/'ADVANCE_publish').touch();thread.join(2)
    assert not thread.is_alive() and run.data['presentation']['status']=='RUNNING'


def test_export_only_evidence_no_credentials(tmp_path,monkeypatch):
    monkeypatch.setattr(core,'ROOT',tmp_path)
    run=core.Run(directory=tmp_path/'runs')
    (run.folder/'credentials.json').write_text('{"secret":"excluded"}')
    with zipfile.ZipFile(io.BytesIO(server.evidence_zip(run))) as archive:
        assert 'credentials.json' not in archive.namelist()
        assert 'run.json' in archive.namelist() and 'checksums.json' in archive.namelist()


def test_physical01_page_and_state_no_autostart(web):
    for path in ('/physical01','/physical01.js','/api/phys/state'):
        status,headers,content=request(web,path)
        assert status==200 and content
        assert headers['Cache-Control']=='no-store'
        assert "frame-ancestors 'none'" in headers['Content-Security-Policy']
    page=request(web,'/physical01')[2].decode()
    assert '__CSRF_TOKEN__' not in page and web.controller.token in page
    assert web.controller.job['active'] is False


@pytest.mark.parametrize('origin,token',[('http://evil.invalid','correct'),('correct','wrong'),(None,'correct')])
def test_physical01_mutation_rejects_wrong_origin_or_token(web,origin,token):
    headers={'Content-Type':'application/json','X-Demo-Token':web.controller.token if token=='correct' else token}
    if origin: headers['Origin']='http://127.0.0.1:'+str(web.server_port) if origin=='correct' else origin
    assert request(web,'/api/action/phys/contain','POST',{},headers)[0]==403


def test_physical01_contain_validates_before_any_action(monkeypatch):
    app=server.Controller()
    monkeypatch.setattr(app,'run_fixed',lambda *a,**k:pytest.fail('No command should run'))
    monkeypatch.setattr(app,'launch',lambda *a,**k:pytest.fail('No job should launch'))
    monkeypatch.setattr(app,'phys_incidents',lambda:[{'id':'a'*32}])
    with pytest.raises(ValueError,match='invalid_incident_id'):
        app.phys_action('contain',{'incident':'nope','consent':True,'operator':'x'})
    with pytest.raises(ValueError,match='unknown_physical01_incident'):
        app.phys_action('contain',{'incident':'b'*32,'consent':True,'operator':'x'})
    with pytest.raises(ValueError,match='explicit_consent_required'):
        app.phys_action('contain',{'incident':'a'*32,'operator':'x'})
    with pytest.raises(ValueError,match='invalid_operator'):
        app.phys_action('contain',{'incident':'a'*32,'consent':True,'operator':''})


def test_physical01_sync_and_analyze_launch_fixed_commands(monkeypatch):
    app=server.Controller()
    seen=[]
    monkeypatch.setattr(app,'phys_incidents',lambda:[{'id':'a'*32}])
    monkeypatch.setattr(app,'launch',lambda kind,task:task())
    monkeypatch.setattr(app,'run_fixed',lambda args,capture=False:seen.append(list(args)))
    app.phys_action('sync',{})
    assert seen[-1]==['-m','soar','sync']
    app.phys_action('analyze',{'incident':'a'*32})
    assert 'analyze_incident.py' in seen[-2][0] and seen[-2][1]=='a'*32
    assert 'collect_defense_evidence.py' in seen[-1][0] and seen[-1][1:]==['a'*32,'--from-agent']
