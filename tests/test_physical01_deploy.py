"""Pure deployment-data guards; no Docker calls or filesystem changes outside tmp."""
import importlib.util
from pathlib import Path
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
spec=importlib.util.spec_from_file_location('physical01_deploy',ROOT/'scripts/deploy_physical01_access.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


def test_append_preserves_old_password_hashes_exactly():
    original=b'esp32-s3-01:$7$unchanged\ncollector:$7$unchanged2\n'
    extra=b'physical01-tester:$7$fixture1\nphysical01-responder:$7$fixture2\n'
    assert module.append_hashes(original,extra)==original+extra


@pytest.mark.parametrize('extra',[
    b'physical01-tester:plaintext\nphysical01-responder:plaintext\n',
    b'esp32-s3-01:$7$replacement\n',
    b'physical01-tester:$7$a\nphysical01-tester:$7$b\n',
])
def test_refuses_unexpected_or_unhashed_credentials(extra):
    with pytest.raises(ValueError):module.append_hashes(b'collector:$7$old\n',extra)


def test_canonical_cas_refuses_concurrent_edits(tmp_path):
    path=tmp_path/'acl';path.write_bytes(b'changed-by-other-operator')
    with pytest.raises(RuntimeError,match='concurrently'):
        module.write_canonical(path,module.sha(b'original'),b'candidate')
    assert path.read_bytes()==b'changed-by-other-operator'
