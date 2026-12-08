"""AI reasoning limits for passive network alerts (rule 110170/110171).

Proves, offline, that the agent (a) verifies what a source address is instead of guessing,
(b) never turns a Docker NAT address into an attacker, (c) refuses intent / DoS / device-impact /
invented-number claims a TCP alert cannot support, and (d) only proposes advice that fits the
incident and the SOAR adapters that exist. No Docker, Wazuh, Ollama or device is contacted.
"""
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'ai-agent'))
from ai_agent import providers, soc_report
from ai_agent.context import build_context
from ai_agent.facts import build_facts
from ai_agent.fast import analyze_fast
from ai_agent.investigation import build_investigation, CONFIRMED, INFERRED, UNKNOWN, classify_source
from ai_agent.providers import ProviderResult
from ai_agent.soc_report import validate_fields, allowed_codes

SETTINGS = {'timeout_seconds': 5, 'max_output_tokens': 700, 'daily_token_limit': 0, 'fallback_to_local': False, 'report_detail': 'compact'}
EVIDENCE = {'index': 'wazuh-alerts-test', 'document_id': 'net-9'}
GATEWAY = '172.20.0.1'
TOPOLOGY = [{'network': 'iot_net', 'subnet': '172.20.0.0/16', 'gateway': GATEWAY, 'broker_address': '172.20.0.3'}]
FLOWS = {'available': True, 'flows': 24, 'dest_ports': [8883], 'distinct_source_ports': 24, 'span_seconds': 0.01, 'window_seconds': 20}
HEALTHY = [{'service': 'hybrid-iot-security-mosquitto-1', 'running': True, 'health': 'healthy', 'restart_count': 0}]
FIELDS = ('phat_hien', 'ai_thuc_hien', 'nguyen_nhan', 'anh_huong_esp32', 'ket_luan')


@pytest.fixture(autouse=True)
def isolated_usage(tmp_path, monkeypatch):
    monkeypatch.setattr(providers, 'USAGE_FILE', tmp_path / 'usage.json')


def ctx(src=GATEWAY, rule='110170'):
    row = {'id': 'c' * 32, 'rule_id': rule, 'device': None, 'actor': None, 'status': 'review_required', 'alert_time': 1000, 'evidence': EVIDENCE}
    data = {'event_type': 'alert', 'src_ip': src, 'dest_ip': '172.20.0.3', 'dest_port': 8883, 'proto': 'TCP',
            'alert': {'signature_id': 2000001 if rule == '110170' else 2000002}}
    hit = {'_index': EVIDENCE['index'], '_id': EVIDENCE['document_id'], '_source': {
        'rule': {'id': rule}, 'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'}, 'location': '/sensor/eve.json',
        'timestamp': '1970-01-01T00:16:40Z', 'data': data}}
    return build_context(row, hit, [])


def investigate(extras=None, events=None, **kw):
    return build_investigation(ctx(**kw), events or [], None, None, EVIDENCE, None, extras)


def facts_for(extras=None, events=None, **kw):
    context = ctx(**kw)
    return build_facts(context, {}, None, build_investigation(context, events or [], None, None, EVIDENCE, None, extras))


def by(inv):
    return {r['label']: r for r in inv['display_rows']}


# ---- (a) the source address is verified against the real topology, not guessed ----------------

def test_classification_needs_topology_to_be_verified():
    assert classify_source(GATEWAY, TOPOLOGY)[0::2] == ('docker_gateway', True)
    assert classify_source('172.20.0.9', TOPOLOGY)[0::2] == ('docker_member', True)
    assert classify_source('192.168.1.50', TOPOLOGY)[0::2] == ('outside_docker', True)
    # Without topology the same address is only gateway-shaped and explicitly unverified.
    assert classify_source(GATEWAY, None)[0::2] == ('docker_gateway', False)


def test_verified_gateway_is_nat_and_the_real_sender_stays_unknown():
    rows = by(investigate({'topology': TOPOLOGY, 'flows': FLOWS, 'health': HEALTHY}))
    assert rows['Loại địa chỉ nguồn']['status'] == CONFIRMED and 'đã đối chiếu docker network' in rows['Loại địa chỉ nguồn']['value']
    assert 'không phải máy gửi thật' in rows['IP nguồn (Suricata thấy)']['note']
    assert rows['Máy gửi thật']['status'] == UNKNOWN and rows['Máy gửi thật']['cause'] == 'docker_nat_hides_origin'


def test_a_non_gateway_address_is_not_called_nat_either():
    rows = by(investigate({'topology': TOPOLOGY}, src='192.168.1.50'))
    assert 'Ngoài mạng Docker' in rows['Loại địa chỉ nguồn']['value']
    assert rows['Máy gửi thật']['cause'] == 'network_layer_has_no_identity'


# ---- measured numbers only; SYN burst, port scan and DoS are three different statements ----

def test_connection_count_is_measured_and_is_not_a_packet_count():
    rows = by(investigate({'topology': TOPOLOGY, 'flows': FLOWS}))
    assert rows['Số kết nối Suricata ghi nhận']['status'] == CONFIRMED and '24 kết nối' in rows['Số kết nối Suricata ghi nhận']['value']
    assert 'không phải số gói SYN' in rows['Số kết nối Suricata ghi nhận']['note']
    assert 'SYN burst' in rows['Dạng lưu lượng']['value'] and rows['Dạng lưu lượng']['status'] == INFERRED
    assert 'chưa đủ để gọi là DoS' in rows['Dạng lưu lượng']['note']
    # no flow log -> UNKNOWN, no number invented
    assert by(investigate({'topology': TOPOLOGY}))['Số kết nối Suricata ghi nhận']['status'] == UNKNOWN


def test_many_destination_ports_look_like_a_port_scan_not_a_burst():
    scan = dict(FLOWS, dest_ports=list(range(1000, 1015)))
    assert 'quét cổng' in by(investigate({'topology': TOPOLOGY, 'flows': scan}))['Dạng lưu lượng']['value']


def test_few_connections_are_not_called_a_burst():
    weak = dict(FLOWS, flows=3, dest_ports=[8883])
    assert 'Chưa đủ dữ liệu' in by(investigate({'topology': TOPOLOGY, 'flows': weak}))['Dạng lưu lượng']['value']


def test_a_healthy_broker_after_the_fact_does_not_prove_or_disprove_disruption():
    rows = by(investigate({'topology': TOPOLOGY, 'flows': FLOWS, 'health': HEALTHY}))
    assert rows['Sức khỏe broker (lúc phân tích)']['status'] == CONFIRMED
    assert rows['Broker bị gián đoạn?']['status'] == UNKNOWN
    unhealthy = [dict(HEALTHY[0], restart_count=2)]
    assert by(investigate({'health': unhealthy}))['Broker bị gián đoạn?']['status'] == INFERRED


def test_network_incidents_carry_no_command_ladder_and_no_physical_row():
    facts = facts_for({'topology': TOPOLOGY, 'flows': FLOWS})
    assert facts['command_ladder'] == [], 'a TCP alert says nothing about commands reaching an ESP32'
    assert not any('ESP32' in r['label'] or 'vật lý' in r['label'] for r in facts['investigation']['display_rows'])
    assert facts['network'] == {'src_ip': GATEWAY, 'source_kind': 'docker_gateway', 'topology_verified': True, 'is_nat_gateway': True,
                                'maybe_nat': False, 'traffic_shape': 'syn_burst', 'broker_unhealthy': False, 'device_timeouts': False}


# ---- (b)(c) the validator refuses what a network alert cannot support ------------------------

def verdict(text, field='nguyen_nhan', extras=None, rule='110170'):
    facts = facts_for(extras if extras is not None else {'topology': TOPOLOGY, 'flows': FLOWS})
    raw = {name: 'Giả thuyết: chưa có bằng chứng.' for name in FIELDS}
    raw.update({field: text, 'muc_chac_chan': 'low', 'chua_xac_minh': ['Máy gửi thật chưa xác định.'], 'khuyen_nghi': ['collect_network_evidence'], 'evidence_refs': []})
    clean, errors = validate_fields(raw, facts, rule, active=FIELDS)
    return errors.get(field)


@pytest.mark.parametrize('text,code', [
    ('Địa chỉ 172.20.0.1 là máy tấn công vào broker.', 'unproven_accusation'),                       # banned wording
    ('172.20.0.1 là người gửi các gói SYN.', 'ip_presented_as_sender'),
    ('Địa chỉ 172.20.0.1 gửi nhiều gói SYN đến broker.', 'nat_ip_without_context'),                  # NAT IP with no NAT context
    ('Đây là tấn công DoS làm sập broker.', 'dos_without_evidence'),
    ('Kẻ lạ cố ý dồn kết nối để phá dịch vụ.', 'intent_inferred_from_traffic'),
    ('Nguồn này đang quét cổng của broker.', 'scan_claim_without_evidence'),
    ('ESP32 đã nhận lệnh bật đèn từ cảnh báo này.', 'device_impact_from_network_alert'),
    ('Suricata thấy 500 gói SYN trong 2 giây.', 'invented_quantity'),
    ('Có 31 kết nối bất thường tới broker.', 'invented_quantity'),
    # found by running the real model on a live incident: each of these slipped through the first validators
    ('ESP32 đã nhận lệnh dồn kết nối nhưng chưa thấy đèn/quạt đổi trạng thái.', 'device_impact_from_network_alert'),
    ('Không phải DoS vì dịch vụ chưa gián đoạn.', 'negative_claim_without_evidence'),
    ('Chưa xác minh thiết bị IoT gửi lệnh nào và có ảnh hưởng vật lý không.', 'irrelevant_to_network_alert'),
    ('Chưa có bằng chứng thiết bị hay ESP32 nhận lệnh từ cảnh báo này.', 'irrelevant_to_network_alert'),   # off-topic even when negated
])
def test_unsupported_claims_are_rejected(text, code):
    assert verdict(text) == code


@pytest.mark.parametrize('text', [
    'Suricata thấy nguồn 172.20.0.1, là cổng gateway Docker (NAT), không phải máy gửi thật.',
    'Suricata ghi 24 kết nối tới cổng MQTT; chưa có bằng chứng DoS hay ý đồ tấn công.',
    'Giả thuyết: client lỗi hoặc thử nghiệm dồn kết nối; chưa xác minh.',
    'Ngưỡng phát hiện là 20 gói SYN trong 5 giây; số gói thực tế chưa biết.',
])
def test_evidence_based_statements_are_accepted(text):
    assert verdict(text) is None


def test_gateway_wording_needs_the_topology_check():
    claim = 'Nguồn 172.20.0.1 là gateway Docker (NAT), không phải máy gửi thật.'
    assert verdict(claim, extras={'topology': TOPOLOGY, 'flows': FLOWS}) is None
    assert verdict(claim, extras={'flows': FLOWS}) == 'gateway_claim_without_topology'          # nothing verified it
    assert verdict('Nguồn 172.20.0.1 có dạng gateway Docker, chưa đối chiếu topology.', extras={'flows': FLOWS}) is None


# ---- (d) advice fits the incident and the adapters that exist ---------------------------------

def test_advice_for_a_tcp_alert_is_evidence_collection_only():
    codes = allowed_codes(facts_for({'topology': TOPOLOGY, 'flows': FLOWS, 'health': HEALTHY}), '110170')
    assert codes == {'collect_network_evidence', 'request_analyst_review'}
    for forbidden in ('contain_identity', 'review_acl', 'check_connectivity', 'monitor', 'restore_light_auto', 'review_light_policy'):
        assert forbidden not in codes


def test_connectivity_advice_returns_only_when_a_device_or_broker_problem_is_in_the_evidence():
    timeout = [{'event_type': 'device_timeout', 'timestamp': '1970-01-01T00:16:45Z', 'ref': 'alert:t1'}]
    with_timeout = facts_for({'topology': TOPOLOGY, 'flows': FLOWS, 'health': HEALTHY}, events=timeout)
    assert 'check_connectivity' in allowed_codes(with_timeout, '110170')
    with_restart = facts_for({'health': [dict(HEALTHY[0], restart_count=1)]})
    assert 'check_connectivity' in allowed_codes(with_restart, '110170')


def test_plaintext_alert_may_review_acl_but_never_connectivity_or_blocking():
    codes = allowed_codes(facts_for({'topology': TOPOLOGY}, rule='110171'), '110171')
    assert 'review_acl' in codes and 'contain_identity' not in codes and 'check_connectivity' not in codes


# ---- end to end: a model that tries to blame the NAT address cannot get that into the report ----

class Accuser(providers.Provider):
    name = 'ollama'; model = 'fake:1b'

    def __init__(self):
        self.calls = 0

    def generate(self, system, user, schema, max_output_tokens, timeout):
        self.calls += 1
        ref = json.loads(user.split('\n')[1])['ref_hop_le'][:1]
        reply = {'phat_hien': 'Máy tấn công 172.20.0.1 đã làm sập broker bằng DoS.',
                 'ai_thuc_hien': 'Kẻ tấn công dùng địa chỉ 172.20.0.1 và ESP32 đã nhận lệnh.',
                 'nguyen_nhan': 'Kẻ tấn công cố ý dồn 500 gói SYN để từ chối dịch vụ.',
                 'anh_huong_esp32': 'ESP32 đã nhận lệnh và bật đèn.',
                 'ket_luan': 'Địa chỉ 172.20.0.1 là kẻ tấn công thật.',
                 'muc_chac_chan': 'high', 'chua_xac_minh': ['Không còn gì chưa biết.'],
                 'khuyen_nghi': ['collect_network_evidence'], 'evidence_refs': ref}
        return ProviderResult(json.dumps(reply), self.name, self.model, 900, {'input_tokens': 800, 'output_tokens': 200})


def test_a_model_that_blames_the_nat_address_is_overruled_field_by_field(tmp_path):
    query = lambda body: {'hits': {'total': {'value': 0, 'relation': 'eq'}, 'hits': []}}
    report = analyze_fast(ctx(), Accuser(), query, SETTINGS, tmp_path / 'cache', incident_evidence=EVIDENCE,
                          topology_reader=lambda: TOPOLOGY, flow_reader=lambda ip, t: FLOWS, health_reader=lambda: HEALTHY)
    prose = ' '.join(s.get('content') or '' for s in report['sections'])       # the sentences a person reads
    full = json.dumps(report['sections'], ensure_ascii=False)
    # The accusation can never reach any narrative section...
    for banned in ('Máy tấn công', 'Kẻ tấn công', 'kẻ tấn công', 'làm sập', 'DoS', '500 gói', 'ESP32 đã nhận lệnh', 'cố ý', 'bật đèn'):
        assert banned not in prose, banned
    assert prose.strip(), 'rejected fields are replaced by evidence templates, never left blank'
    # ...and what is shown instead comes from verified evidence.
    assert 'đã đối chiếu docker network' in full and '24 kết nối' in full
    assert not any(p['soar_action'] == 'restrict' for p in report.get('response_proposals', []))
    rejected = report.get('field_validation_errors') or {}
    assert rejected, 'every accusing field must be listed as rejected, with its code'
    assert set(rejected.values()) <= {'unproven_accusation', 'ip_presented_as_sender', 'nat_ip_without_context', 'dos_without_evidence',
                                      'intent_inferred_from_traffic', 'device_impact_from_network_alert', 'invented_quantity',
                                      'unsure', 'unknown_or_missing_reference', 'recommendation_not_allowed', 'unproven_or_invented',
                                      'declares_normal_without_evidence', 'physical_effect_not_verified', 'invented_ip', 'rule_id_is_not_evidence'}
