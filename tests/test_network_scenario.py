"""SC-NET-01 (rule 110170): MQTT connection burst seen by Suricata. Offline; no Docker/Wazuh/device."""
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'ai-agent'))
from ai_agent import providers
from ai_agent.context import build_context
from ai_agent.facts import build_facts
from ai_agent.fast import analyze_fast
from ai_agent.investigation import build_investigation, CONFIRMED, INFERRED, UNKNOWN
from ai_agent.providers import ProviderResult
from soar.monitor import ANALYZE_RULES

SETTINGS = {'timeout_seconds': 5, 'max_output_tokens': 500, 'daily_token_limit': 0,
            'fallback_to_local': False, 'report_detail': 'compact'}
EVIDENCE = {'index': 'wazuh-alerts-test', 'document_id': 'net-1'}


@pytest.fixture(autouse=True)
def isolated_usage(tmp_path, monkeypatch):
    monkeypatch.setattr(providers, 'USAGE_FILE', tmp_path / 'usage.json')


def ctx(rule='110170', src='172.18.0.1', sid=2000001):
    row = {'id': 'b' * 32, 'rule_id': rule, 'device': None, 'actor': None, 'status': 'review_required',
           'alert_time': 1000, 'evidence': EVIDENCE}
    data = {'event_type': 'alert', 'src_ip': src, 'dest_ip': '172.18.0.2', 'dest_port': 8883, 'proto': 'TCP',
            'alert': {'signature_id': sid}}
    hit = {'_index': EVIDENCE['index'], '_id': EVIDENCE['document_id'], '_source': {
        'rule': {'id': rule}, 'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'}, 'location': '/sensor/eve.json',
        'timestamp': '1970-01-01T00:16:40Z', 'data': data}}
    return build_context(row, hit, [])


def rows_of(inv):
    return {r['label']: r for r in inv['display_rows']}


def test_investigation_reports_only_what_suricata_proved():
    inv = build_investigation(ctx(), [], None, None, EVIDENCE)
    by = rows_of(inv)
    assert 'lưu lượng kết nối bất thường' in inv['scenario']
    assert by['Chữ ký Suricata']['status'] == CONFIRMED and '2000001' in by['Chữ ký Suricata']['value']
    assert by['IP nguồn (Suricata thấy)']['value'] == '172.18.0.1' and 'NAT' in by['IP nguồn (Suricata thấy)']['note']
    assert 'Docker' in by['Loại địa chỉ nguồn']['value']
    # No topology was read here, so a gateway-shaped address is only a hint and is labelled as such.
    assert by['Loại địa chỉ nguồn']['status'] == INFERRED and 'chưa đối chiếu' in by['Loại địa chỉ nguồn']['value']
    # What an IDS alert cannot prove must stay UNKNOWN, never be filled in.
    for label in ('Số kết nối Suricata ghi nhận', 'Máy gửi thật', 'Tài khoản / client ID MQTT', 'Broker bị gián đoạn?'):
        assert by[label]['status'] == UNKNOWN and by[label]['cause']
    assert 'Tác động vật lý (đèn/quạt thật)' not in by, 'a TCP alert must not raise a physical-impact question'
    assert inv['response_basis']['contain_identity_justified'] is False
    assert 'Không chặn IP' in inv['response_basis']['note']


def test_device_timeout_is_inferred_not_confirmed_as_caused_by_the_burst():
    timeout = [{'event_type': 'device_timeout', 'timestamp': '1970-01-01T00:16:45Z', 'ref': 'alert:t1'}]
    by = rows_of(build_investigation(ctx(), timeout, None, None, EVIDENCE))
    assert by['Thiết bị mất kết nối?']['status'] == INFERRED and 'timeout' in by['Thiết bị mất kết nối?']['value']
    assert 'không phải bằng chứng nhân quả' in by['Thiết bị mất kết nối?']['note']


def test_unknown_when_alert_has_no_network_metadata():
    context = ctx()
    context['network_metadata'] = {}
    by = rows_of(build_investigation(context, [], None, None, EVIDENCE))
    assert by['IP nguồn (Suricata thấy)']['status'] == UNKNOWN and by['IP nguồn (Suricata thấy)']['cause'] == 'network_metadata_missing'


def test_plaintext_variant_uses_its_own_signature():
    inv = build_investigation(ctx('110171', sid=2000002), [], None, None, EVIDENCE)
    assert '2000002' in rows_of(inv)['Chữ ký Suricata']['value'] and 'không mã hóa' in inv['scenario']


def test_soar_monitor_now_analyzes_network_alerts():
    assert {'110170', '110171'} <= ANALYZE_RULES


def test_field_guide_does_not_prescribe_acl_outside_rule_110101():
    # Regression: FIELD_GUIDE used to be one fixed template telling the model to narrate
    # "đăng nhập ... PUBLISH" and "ACL đã chặn" for every rule. Caught live on a real 110170
    # incident (pure network IDS, no MQTT session at all) where the model dutifully invented
    # an ACL-denial story because the prompt told it to.
    from ai_agent.soc_report import field_guide
    for rule in ('110170', '110171', '110190', '110200', '110140', '110150'):
        guide = field_guide(rule)
        assert 'ACL đã chặn' not in guide['ket_luan'] and 'theo ACL' not in guide['phat_hien']
    assert 'ACL đã chặn' in field_guide('110101')['ket_luan']


def test_validator_rejects_a_fabricated_acl_narrative_on_a_network_incident():
    from ai_agent.soc_report import validate_fields
    facts = build_facts(ctx(), {}, None, build_investigation(ctx(), [], None, None, EVIDENCE))
    raw = {'phat_hien': 'Tài khoản đăng nhập và gửi PUBLISH tới topic chưa rõ.',
           'nguyen_nhan': 'Giả thuyết: client thử nghiệm.',
           'ket_luan': 'ACL đã chặn các lệnh từ địa chỉ này; chưa có log tới ESP32.',
           'muc_chac_chan': 'medium', 'chua_xac_minh': ['Danh tính người gửi chưa xác minh.'],
           'khuyen_nghi': ['collect_network_evidence'], 'evidence_refs': []}
    clean, errors = validate_fields(raw, facts, '110170', active=('phat_hien', 'nguyen_nhan', 'ket_luan'))
    assert errors.get('ket_luan') == 'acl_narrative_outside_scope'
    assert errors.get('phat_hien') == 'acl_narrative_outside_scope'
    assert 'ket_luan' not in clean and 'phat_hien' not in clean


class Fake(providers.Provider):
    name = 'ollama'; model = 'fake:1b'

    def __init__(self):
        self.calls = 0

    def generate(self, system, user, schema, max_output_tokens, timeout):
        self.calls += 1
        ref = json.loads(user.split('\n')[1])['ref_hop_le'][:1]
        reply = {'phat_hien': 'Suricata báo số gói SYN tới broker MQTT đạt ngưỡng trong thời gian ngắn.',
                 'nguyen_nhan': 'Giả thuyết: client lỗi hoặc thử nghiệm dồn kết nối; chưa xác minh.',
                 'ket_luan': 'Đây là quan sát thụ động của IDS; chưa chứng minh broker bị gián đoạn.',
                 'muc_chac_chan': 'medium', 'chua_xac_minh': ['Danh tính người gửi chưa được xác minh.'],
                 'khuyen_nghi': ['collect_network_evidence'], 'evidence_refs': ref}
        return ProviderResult(json.dumps(reply), self.name, self.model, 900, {'input_tokens': 800, 'output_tokens': 120})


def test_full_agent_report_has_investigation_and_readonly_proposal(tmp_path):
    query = lambda body: {'hits': {'total': {'value': 0, 'relation': 'eq'}, 'hits': []}}
    report = analyze_fast(ctx(), Fake(), query, SETTINGS, tmp_path / 'cache', incident_evidence=EVIDENCE)
    assert report['backend'] == 'ollama_agent' and report['fallback_reason'] is None, report.get('fallback_reason')
    assert report['investigation']['rule_id'] == '110170'
    assert report['can_execute'] is False and report['can_approve'] is False
    proposals = {p['recommendation']: p for p in report['response_proposals']}
    assert proposals['collect_network_evidence']['requires_operator_approval'] is False
    assert not any(p.get('soar_action') == 'restrict' for p in report['response_proposals'])
