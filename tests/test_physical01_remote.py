"""Offline remote-policy and bridge tests. No real MQTT, GPIO or broker configuration."""
import importlib.util
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"archive/legacy-esp32"))
import asyncio
from types import SimpleNamespace
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'esp32'))
import physical01_policy as policy
import lab_physical01 as lab


def setup():
    now=[0]
    mapping=lab.Mapping(lambda:now[0],lambda a,b:a-b)
    gate=policy.Gate(mapping,'a'*32,lambda:now[0],lambda a,b:a-b)
    message={'scenario_id':'SC-PHYSICAL-01','session_id':'a'*32,'boot_id':'board-boot',
        'request_id':'request1','issued_at_epoch':1000,'ttl_seconds':30,
        'action':'invert_near_far','lease_seconds':60}
    return now,mapping,gate,message


def apply(gate,message,topic=policy.REQUEST,**kwargs):
    return gate.apply(json.dumps(message),topic,kwargs.get('retained',False),kwargs.get('epoch',1000),
        'board-boot',kwargs.get('connected',True))


def test_local_admin_arm_is_required_before_kali_request():
    _,mapping,gate,message=setup()
    with pytest.raises(ValueError,match='local_arm_required'):apply(gate,message)
    assert mapping.state=='BASELINE'
    gate.arm_local()
    assert mapping.state=='BASELINE'
    result=apply(gate,message)
    assert result['actor_id']=='physical01-tester' and result['run_id']=='a'*32
    assert mapping.resolve('FAR')['executed_action']=='ALL_ON'
    assert mapping.resolve('NEAR')['executed_action']=='ALL_OFF'


@pytest.mark.parametrize('change,reason',[
    ({'session_id':'wrong'},'wrong_scenario_or_session'),({'boot_id':'old-boot'},'wrong_boot'),
    ({'issued_at_epoch':900},'clock_or_expiry'),({'ttl_seconds':999},'clock_or_expiry'),
    ({'lease_seconds':61},'invalid_lease'),({'actor_id':'physical01-responder'},'unknown_fields'),
    ({'action':'set_fan'},'role_action_mismatch'),({'request_id':'../escape'},'invalid_request_id')])
def test_bad_request_cannot_change_mapping(change,reason):
    _,mapping,gate,message=setup();gate.arm_local();message.update(change)
    with pytest.raises(ValueError,match=reason):apply(gate,message)
    assert mapping.state=='BASELINE' and not gate.used


def test_replay_and_second_inversion_cannot_extend_lease():
    _,mapping,gate,message=setup();gate.arm_local();apply(gate,message)
    with pytest.raises(ValueError,match='duplicate_request'):apply(gate,message)
    message['request_id']='new-id'
    with pytest.raises(ValueError,match='inversion_already_used'):apply(gate,message)
    assert mapping.started==0 and mapping.actions==0


def test_restore_requires_separate_responder_topic():
    _,mapping,gate,message=setup();gate.arm_local();apply(gate,message)
    message.update(action='restore_baseline',request_id='restore1');del message['lease_seconds']
    with pytest.raises(ValueError,match='role_action_mismatch'):apply(gate,message)
    result=apply(gate,message,policy.RESTORE)
    assert result['actor_id']=='physical01-responder' and mapping.state=='RESTORED'
    assert mapping.resolve('FAR')['executed_action']=='ALL_OFF'


def test_arm_timeout_and_disconnect():
    now,_,gate,message=setup();gate.arm_local();now[0]=180000
    with pytest.raises(ValueError,match='local_arm_required'):apply(gate,message)
    now,_,gate,message=setup();gate.arm_local();gate.watch(True)
    assert gate.watch(False)=='mqtt_disconnected' and not gate.armed


@pytest.mark.parametrize('retained,connected',[(True,True),(False,False)])
def test_retained_or_disconnected_request_is_rejected(retained,connected):
    _,mapping,gate,message=setup();gate.arm_local()
    with pytest.raises(ValueError):apply(gate,message,retained=retained,connected=connected)
    assert mapping.state=='BASELINE'


def test_acl_candidate_preserves_existing_blocks_and_adds_only_lab_scope():
    spec=importlib.util.spec_from_file_location('acl_plan',ROOT/'scripts/prepare_physical01_acl.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    # Independent of whether the optional live deployment has already happened.
    original='user esp32-s3-01\ntopic write lab/devices/esp32-s3-01/events\n\nuser collector\ntopic read lab/devices/+/events\n'
    proposed=module.candidate(original)
    assert proposed.count('user esp32-s3-01\n')==1
    assert 'topic read lab/physical01/esp32-s3-01/request' in proposed
    assert proposed.count('user physical01-tester\n')==1
    tester=proposed.split('user physical01-tester\n')[1].split('user physical01-responder')[0]
    assert '/commands' not in tester and 'topic write #' not in proposed
    for line in original.splitlines():assert line in proposed.splitlines()
    with pytest.raises(ValueError):module.candidate(proposed)


def test_remote_bridge_processes_a_real_shape_request_without_physical_actuation(monkeypatch):
    class Base:
        def __init__(self,cfg,snapshot,execute):
            self.boot_id='board-boot';self.prefix='lab/devices/esp32-s3-01';self.snapshot=snapshot
            self.execute=execute;self.events=[];self.published=[]
        def emit(self,*args,**kwargs):self.events.append((args,kwargs))
        async def publish(self,*args):self.published.append(args)
    monkeypatch.setitem(sys.modules,'mqtt_bridge',SimpleNamespace(Bridge=Base,unix_time=lambda:1000))
    spec=importlib.util.spec_from_file_location('physical01_bridge_test',ROOT/'archive/legacy-esp32/physical01_bridge.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    _,mapping,gate,message=setup();gate.arm_local()
    class Queue:
        def __aiter__(self):return self
        async def __anext__(self):
            if hasattr(self,'done'):raise StopAsyncIteration
            self.done=True;return policy.REQUEST.encode(),json.dumps(message).encode(),False
    bridge=module.LabBridge(None,lambda:{'fans':[False,False]},lambda *a:pytest.fail('No GPIO command expected'),
        gate,lambda *a:pytest.fail('Restore not requested'))
    bridge.client=SimpleNamespace(queue=Queue(),isconnected=lambda:True)
    asyncio.run(bridge.messages())
    assert mapping.state=='INVERTED'
    assert bridge.events[-1][0][0]=='gesture_mapping_changed'
    assert bridge.published and bridge.published[0][0]=='state'


def test_single_request_builder_has_no_network_side_effects():
    spec=importlib.util.spec_from_file_location('request_builder',ROOT/'scripts/physical01_request.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    state={'device_id':'esp32-s3-01','simulated':False,'event_type':'state','boot_id':'boot1',
        'device_timestamp':'2026-11-01T00:00:00Z','payload':{'physical01':{'lab_armed':True,
        'session_id':'a'*32,'mapping_state':'BASELINE','inversion_used':False}}}
    epoch=1793491200
    result=module.build(state,'invert_near_far',60,now=epoch)
    assert result['lease_seconds']==60 and result['ttl_seconds']==30 and result['boot_id']=='boot1'
    with pytest.raises(ValueError,match='fresh_device'):module.build(state,'invert_near_far',now=epoch+31)
    state['payload']['physical01']['lab_armed']=False
    with pytest.raises(ValueError,match='local_admin'):module.build(state,'invert_near_far',now=epoch)


def test_recovery_failure_is_not_reported_as_success_and_stops_gesture_processing():
    mapping=lab.Mapping(lambda:0,lambda a,b:a-b)
    events=[];polls=[];off_attempts=[]
    def failed_off(*args):raise OSError('fake_gpio_failure')
    app=SimpleNamespace(set_all=failed_off,set_fan=lambda *args:off_attempts.append(args),
        set_light=lambda on,source:None,
        poll_gesture=lambda:polls.append(True),event=lambda *a,**k:None,gesture_armed=True,
        bridge=SimpleNamespace(emit=lambda *a:events.append(a),client=SimpleNamespace(isconnected=lambda:True)))
    restore=lab.install(app,mapping)
    assert restore('test_failure') is False
    app.poll_gesture()
    assert not polls and len(off_attempts)==2 and app._physical01_fault
    assert events[-1][0]=='gesture_mapping_recovery_failed'
