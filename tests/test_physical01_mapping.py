"""No GPIO or MQTT access; validate the lab mapping before any board upload."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import pytest

spec=importlib.util.spec_from_file_location('physical01_mapping',Path(__file__).resolve().parents[1]/'archive/legacy-esp32/lab_physical01.py')
lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)


def session():
    now=[0]
    mapping=lab.Mapping(lambda:now[0],lambda a,b:a-b,duration=10)
    return mapping,now


def test_baseline_and_opt_in_inversion():
    mapping,now=session()
    assert mapping.resolve('NEAR')['executed_action']=='ALL_ON'
    assert mapping.resolve('FAR')['executed_action']=='ALL_OFF'
    mapping.arm_local()
    assert mapping.resolve('FAR')['executed_action']=='ALL_OFF'
    assert mapping.tick(True)=='activated'
    near=mapping.resolve('NEAR');far=mapping.resolve('FAR')
    assert near['expected_action']=='ALL_ON' and near['executed_action']=='ALL_OFF'
    assert far['expected_action']=='ALL_OFF' and far['executed_action']=='ALL_ON'
    assert far['mapping_checksum']!=far['baseline_checksum']
    assert far['physical_verification']=='PENDING_OPERATOR_OBSERVATION'


@pytest.mark.parametrize('reason',['timeout','disconnect'])
def test_lease_and_connection_loss_restore_baseline(reason):
    mapping,now=session();mapping.arm_local();mapping.tick(True)
    if reason=='timeout':now[0]=10000
    assert mapping.tick(reason!='disconnect')=='restored'
    assert mapping.resolve('FAR')['executed_action']=='ALL_OFF'
    assert mapping.resolve('NEAR')['executed_action']=='ALL_ON'


def test_budget_and_reboot():
    mapping,now=session();mapping.arm_local();mapping.tick(True)
    for _ in range(4):mapping.resolve('FAR')
    with pytest.raises(ValueError):mapping.resolve('FAR')
    assert mapping.state=='RESTORED'
    fresh,_=session()
    assert fresh.state=='BASELINE' and fresh.resolve('FAR')['executed_action']=='ALL_OFF'


def test_no_transient_wrong_gpio_write_and_linked_evidence():
    mapping,now=session();mapping.arm_local()
    calls=[];events=[]
    bridge=SimpleNamespace(boot_id='boot1',client=SimpleNamespace(isconnected=lambda:True),
        emit=lambda *args:events.append(args))
    app=SimpleNamespace(bridge=bridge,last_gesture='FAR',gesture_armed=True,
        set_all=lambda on,source:calls.append((on,source)),
        set_fan=lambda index,on,source:None,
        set_light=lambda on,source:None,
        event=lambda *args,**kwargs:None)
    def poll():app.set_all(False,'gesture')
    app.poll_gesture=poll
    lab.install(app,mapping);app.poll_gesture()
    assert calls==[(True,'gesture')]
    assert events[-1][0]=='gesture_mapping_evaluated'
    assert events[-1][1]['executed_action']=='ALL_ON'
    now[0]=10000;app.poll_gesture()
    assert calls==[(True,'gesture'),(False,'lab_recovery')]
    assert app.gesture_armed is False


def test_never_connecting_does_not_activate():
    mapping,now=session();mapping.arm_local();now[0]=30000
    assert mapping.tick(False)=='restored' and mapping.actions==0


@pytest.mark.parametrize('seconds,actions',[(0,4),(121,4),(60,5),(60,0)])
def test_rejects_unbounded_parameters(seconds,actions):
    with pytest.raises(ValueError):lab.Mapping(lambda:0,lambda a,b:a-b,seconds,actions)
