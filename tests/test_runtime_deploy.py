"""Firmware deployment safety contracts, isolated fake USB transport only."""
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT=Path(__file__).resolve().parents[1]


def setup(tmp_path,monkeypatch):
    spec=importlib.util.spec_from_file_location('runtime_deploy',ROOT/'scripts/deploy_esp32_runtime.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    bundle=tmp_path/'deployment/thonny';bundle.mkdir(parents=True)
    manifest={}
    for name in module.FILES:
        p=bundle/name;p.parent.mkdir(parents=True,exist_ok=True)
        content=b'# isolated unit fixture\n' if name.endswith('.py') else b'unit fixture'
        p.write_bytes(content);manifest[name]=hashlib.sha256(content).hexdigest()
    (bundle/'MANIFEST.json').write_text(json.dumps(manifest))
    monkeypatch.setattr(module,'ROOT',tmp_path)
    return module


def test_validation_does_not_open_usb(tmp_path,monkeypatch):
    module=setup(tmp_path,monkeypatch)
    monkeypatch.setattr(module,'SerialTransport',lambda *a,**k:pytest.fail('Unexpected real USB operation'))
    assert module.deploy('OFFLINE-TEST')['status']=='validated_not_uploaded'


def test_staging_checksum_failure_never_commits_or_resets(tmp_path,monkeypatch):
    module=setup(tmp_path,monkeypatch);calls=[]
    class FakeUSB:
        def __init__(self,*a,**k):pass
        def enter_raw_repl(self,**k):pass
        def fs_exists(self,path):return True
        def fs_readfile(self,path):return b'original offline fixture'
        def fs_mkdir(self,path):pass
        def fs_writefile(self,path,data):calls.append(('stage',path))
        def fs_hashfile(self,*a):return bytes(32)
        def exec(self,*a):pytest.fail('Must not commit after a checksum failure')
        def exec_raw_no_follow(self,*a):pytest.fail('Must not reset an unverified install')
        def close(self):calls.append(('closed',))
    monkeypatch.setattr(module,'SerialTransport',FakeUSB)
    with pytest.raises(ValueError,match='staged_device_checksum_mismatch'):
        module.deploy('OFFLINE-TEST',True)
    run=next((tmp_path/'.local-deploy/device-backups').iterdir())
    report=json.loads((run/'deployment.json').read_text())
    assert report['uploaded'] is False
    assert len(report['original_sha256'])==7
    assert all((run/'before'/name).read_bytes()==b'original offline fixture' for name in module.FILES)
    assert calls[-1]==('closed',)
