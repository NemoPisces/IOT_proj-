"""Offline attacker-script checks: fake MQTT only, never real sockets or actuators."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import pytest
import paho.mqtt.client as mqtt

ROOT=Path(__file__).resolve().parents[1]


def module():
    spec=importlib.util.spec_from_file_location('kali_attack',ROOT/'attacker/kali/attack.py')
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value


@pytest.mark.parametrize('case,count,ack',[('acl',3,135),('replay',2,0),('light',2,0)])
def test_bounded_publish_uses_expected_identity_and_preserves_request(tmp_path,monkeypatch,capsys,case,count,ack):
    app=module()
    (tmp_path/'config.private.json').write_text(json.dumps({'host_ip':'192.168.1.21',
        'passwords':{'lab-denied-test':'offline-secret','node-red':'offline-secret'}}))
    sent=[]
    class Client:
        def username_pw_set(self,user,password):self.user=user
        def tls_set_context(self,context):pass
        def connect(self,host,port,keepalive):assert (host,port)==('iot-broker.lab',8883)
        def loop_start(self):self.on_connect(self,None,None,SimpleNamespace(value=0),None)
        def publish(self,topic,raw,qos,retain):
            sent.append((topic,raw,qos,retain));mid=len(sent)
            self.on_publish(self,None,mid,SimpleNamespace(value=ack),None)
            return SimpleNamespace(mid=mid,rc=0)
        def disconnect(self):pass
        def loop_stop(self):pass
    client=Client()
    monkeypatch.setattr(app,'HERE',tmp_path)
    monkeypatch.setattr(app.sys,'platform','linux')
    monkeypatch.setattr(app.sys,'argv',['attack.py',case,'--execute'])
    monkeypatch.setattr(app.socket,'gethostbyname',lambda _: '192.168.1.21')
    monkeypatch.setattr(app.ssl,'create_default_context',lambda **_:object())
    monkeypatch.setattr(app.time,'sleep',lambda _:None)
    monkeypatch.setattr(mqtt,'Client',lambda *a,**k:client)
    app.main()
    assert len(sent)==count
    if case=='light':
        commands=[json.loads(s[1]) for s in sent]
        assert [c['action'] for c in commands]==['set_light_mode','set_light']
        assert commands[0]['mode']=='manual' and commands[1]['on'] is False
        assert len({c['command_id'] for c in commands})==2
        assert all(s[0]==app.TOPIC for s in sent)
    else:assert len({s[1] for s in sent})==1
    assert client.user==('lab-denied-test' if case=='acl' else 'node-red')
    assert all(s[2:]==(1,False) for s in sent)
    if case!='light':assert json.loads(sent[0][1])['on'] is False
    assert 'offline-secret' not in capsys.readouterr().out


def test_windows_is_rejected_before_any_network_access(monkeypatch):
    app=module();network=Mock()
    monkeypatch.setattr(app.sys,'platform','win32')
    monkeypatch.setattr(app.sys,'argv',['attack.py','light','--execute'])
    monkeypatch.setattr(app.socket,'create_connection',network)
    with pytest.raises(SystemExit):app.main()
    network.assert_not_called()
