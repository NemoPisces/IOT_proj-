"""Regression for the bank-1 ID mismatch observed on the real PAJ7620U2."""
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT=Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('present,chip_ok,expected',[(True,True,True),(False,True,False),(True,False,False)])
def test_init_selects_bank0_before_id_check(present,chip_ok,expected):
    tree=ast.parse((ROOT/'esp32/main.py').read_text(encoding='utf-8'))
    fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='gesture_init')
    registers=ast.literal_eval(next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(getattr(t,'id','')=='PAJ_INIT' for t in n.targets)))
    class Bus:
        bank=1
        def scan(self):return [0x73] if present else []
        def writeto_mem(self,address,register,data):
            assert address==0x73
            if register==0xEF:self.bank=data[0]
        def readfrom_mem(self,address,register,count):
            assert self.bank==0,'ID must be read from bank zero'
            return bytes([({0:0x20,1:0x76}[register]) if chip_ok else 0])
    bus=Bus();namespace={'I2C':lambda *a,**k:bus,'Pin':lambda n:n,'GESTURE_SCL':9,
        'GESTURE_SDA':8,'GESTURE_ADDR':0x73,'time':SimpleNamespace(sleep_ms=lambda ms:None),
        'PAJ_INIT':registers,'sensor_ok':False}
    exec(compile(ast.Module(body=[fn],type_ignores=[]),'main.py','exec'),namespace)
    namespace['gesture_init']()
    assert namespace['sensor_ok'] is expected
    if expected:assert bus.bank==0
