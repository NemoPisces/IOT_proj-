"""Offline: a confirmed replay (110150) always yields a containment proposal for the original caller."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'ai-agent'))
from ai_agent.reasoning import response_proposals

NOW = datetime(2026, 11, 13, 19, 0, tzinfo=timezone.utc)


def ctx(rule='110150', actor='physical01-tester', status='awaiting_approval', age=60):
    return {'incident': {'rule_id': rule, 'actor': actor, 'status': status,
                         'alert_time': (NOW - timedelta(seconds=age)).isoformat()}}


BASIS = {'response_basis': {'contain_identity_justified': True}}


def test_confirmed_replay_proposes_restrict_for_the_caller():
    plans = response_proposals({'recommendation_codes': ['monitor']}, ctx(), NOW, investigation=BASIS)
    restrict = [p for p in plans if p['soar_action'] == 'restrict']
    assert len(restrict) == 1
    assert restrict[0]['target'] == 'physical01-tester' and restrict[0]['requires_operator_approval'] is True
    assert restrict[0]['executable_after_approval'] is True


def test_no_duplicate_when_model_already_chose_containment():
    plans = response_proposals({'recommendation_codes': ['contain_identity']}, ctx(), NOW, investigation=BASIS)
    assert sum(1 for p in plans if p['recommendation'] == 'contain_identity') == 1


def test_not_proposed_without_justified_basis_or_for_other_rules():
    assert not any(p['soar_action'] == 'restrict' for p in
                   response_proposals({'recommendation_codes': ['monitor']}, ctx(), NOW, investigation={'response_basis': {}}))
    assert not any(p['soar_action'] == 'restrict' for p in
                   response_proposals({'recommendation_codes': ['monitor']}, ctx(rule='110130'), NOW, investigation=BASIS))


def test_stale_alert_is_proposed_but_not_executable():
    plans = response_proposals({'recommendation_codes': ['monitor']}, ctx(age=900), NOW, investigation=BASIS)
    restrict = [p for p in plans if p['soar_action'] == 'restrict'][0]
    assert restrict['executable_after_approval'] is False
