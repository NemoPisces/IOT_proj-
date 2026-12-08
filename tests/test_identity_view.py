"""Offline tests for reading one MQTT account's permissions from an ACL text (no broker, no Docker)."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from soar.broker_policy import identity_directives, restricted_acl

ACL = """# Deny by default.
user esp32-s3-01
topic write lab/devices/esp32-s3-01/state

user physical01-tester
topic write lab/requests/physical01-tester/esp32-s3-01
topic write lab/physical01/esp32-s3-01/request
topic read lab/devices/esp32-s3-01/state

user physical01-responder
topic write lab/physical01/esp32-s3-01/restore
"""


def test_reads_only_the_named_account_block():
    assert identity_directives(ACL, 'physical01-tester') == [
        'topic write lab/requests/physical01-tester/esp32-s3-01',
        'topic write lab/physical01/esp32-s3-01/request',
        'topic read lab/devices/esp32-s3-01/state']


def test_missing_or_duplicated_identity_is_not_guessed():
    assert identity_directives(ACL, 'no-such-user') is None
    assert identity_directives(ACL + '\nuser physical01-tester\ntopic read x\n', 'physical01-tester') is None


def test_restriction_is_recognised_only_inside_the_account_block():
    restricted = restricted_acl(ACL, 'physical01-tester')
    rules = identity_directives(restricted, 'physical01-tester')
    assert 'topic deny #' in rules
    # The other accounts keep their rights unchanged.
    assert identity_directives(restricted, 'physical01-responder') == ['topic write lab/physical01/esp32-s3-01/restore']
    assert 'topic deny #' not in identity_directives(ACL, 'physical01-tester')
