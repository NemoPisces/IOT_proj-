"""Offline tests for the provider layer, Layer A facts and the fast two-layer pipeline.

No Wazuh, Ollama, OpenAI, MQTT or device is contacted. The OpenAI provider is exercised
against a loopback HTTP server that records the real request it receives.
"""
import json
from pathlib import Path
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'ai-agent')); sys.path.insert(0, str(ROOT))
from ai_agent import providers, soc_report
from ai_agent.agent import validate_assessment
from ai_agent.context import build_context
from ai_agent.facts import build_facts
from ai_agent.fast import analyze_fast
from ai_agent.providers import OpenAIProvider, ProviderError, ProviderResult, provider_from_env

SETTINGS = {'timeout_seconds': 5, 'max_output_tokens': 500, 'daily_token_limit': 0,
            'fallback_to_local': False, 'report_detail': 'compact'}
TOPIC = 'lab/requests/node-red/esp32-s3-01'


@pytest.fixture(autouse=True)
def isolated_usage(tmp_path, monkeypatch):
    monkeypatch.setattr(providers, 'USAGE_FILE', tmp_path / 'usage.json')


def ctx(rule='110101'):
    row = {'id': 'a' * 32, 'rule_id': rule, 'device': 'esp32-s3-01', 'actor': 'lab-denied-test' if rule == '110101' else None,
           'status': 'review_required', 'alert_time': 1000,
           'evidence': {'index': 'wazuh-alerts-test', 'document_id': 'doc-1'}}
    if rule == '110101':
        data = {'event_type': 'mqtt_publish_denied', 'payload': {'actor_id': 'lab-denied-test', 'topic': TOPIC}}
        location = '/iot/events.ndjson'
    else:
        data = {'event_type': 'gateway_replay_rejected', 'correlation_id': 'cmd-1', 'correlation_id_origin': 'preserved',
                'source': 'command_gateway', 'identity_basis': 'mqtt_acl_request_topic', 'payload': {'reason': 'duplicate'}}
        location = '/gateway/events.ndjson'
    hit = {'_index': 'wazuh-alerts-test', '_id': 'doc-1', '_source': {
        'rule': {'id': rule}, 'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'}, 'location': location,
        'timestamp': '1970-01-01T00:16:40Z', 'data': data}}
    return build_context(row, hit, [])


def wazuh_event(idx, event_type, location, source, cid='cmd-1', t='1970-01-01T00:16:35Z'):
    return {'_index': 'wazuh-alerts-test', '_id': 'ev-%d' % idx, '_source': {
        'rule': {'id': '110192'}, 'manager': {'name': 'wazuh.manager'}, 'agent': {'id': '000'}, 'location': location,
        'timestamp': t, 'data': {'event_type': event_type, 'device_id': 'esp32-s3-01', 'source': source,
                                 'correlation_id': cid, 'payload': {}}}}


def live(*events):
    def query(body):
        return {'hits': {'total': {'value': len(events), 'relation': 'eq'}, 'hits': list(events)}}
    return query


FORWARD = wazuh_event(1, 'command_forward_enqueued', '/gateway/events.ndjson', 'command_gateway')
EXECUTED = wazuh_event(2, 'command_executed', '/iot/events.ndjson', 'device', t='1970-01-01T00:16:36Z')


class FakeProvider(providers.Provider):
    name = 'ollama'; model = 'fake:1b'

    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.calls = reply, error, 0

    def generate(self, system, user, schema, max_output_tokens, timeout):
        self.calls += 1
        self.last = {'system': system, 'user': user, 'schema': schema}
        if self.error:
            raise self.error
        return ProviderResult(json.dumps(self.reply(user, schema) if callable(self.reply) else self.reply),
                              self.name, self.model, 1234, {'input_tokens': 900, 'output_tokens': 150})


def good_reply(user, schema):
    alert_ref = json.loads(user.split('\n')[1])['ref_hop_le']
    return {'phat_hien': 'Broker từ chối một lệnh publish vào topic điều khiển được bảo vệ.',
            'nguyen_nhan': 'Giả thuyết: tài khoản kiểm thử không có quyền ghi vào topic này theo ACL.',
            'ket_luan': 'Quyền truy cập đã được kiểm soát; chưa thấy bằng chứng lệnh tới ESP32.',
            'muc_chac_chan': 'medium', 'chua_xac_minh': ['Ý đồ của người gửi chưa được xác minh.'],
            'khuyen_nghi': ['review_acl'], 'evidence_refs': alert_ref[:1]}


# ---- providers ---------------------------------------------------------------------------

def test_default_provider_is_local_ollama():
    assert provider_from_env({}).public_info()['provider'] == 'ollama'


def test_openai_requires_model_and_key_and_https():
    with pytest.raises(ProviderError) as e:
        provider_from_env({'AI_PROVIDER': 'openai', 'OPENAI_API_KEY': 'sk-test'})
    assert e.value.code == 'openai_model_not_configured'
    with pytest.raises(ProviderError) as e:
        provider_from_env({'AI_PROVIDER': 'openai', 'OPENAI_MODEL': 'm', 'OPENAI_API_KEY_FILE': '/nonexistent'})
    assert e.value.code == 'openai_api_key_not_configured'
    with pytest.raises(ProviderError) as e:
        OpenAIProvider('m', 'sk-test', 'http://example.com/v1')
    assert e.value.code == 'openai_base_url_must_be_https'
    with pytest.raises(ProviderError):
        provider_from_env({'AI_PROVIDER': 'something-else'})


def test_secret_never_appears_in_public_info():
    provider = OpenAIProvider('m', 'sk-secret-value')
    assert 'sk-secret-value' not in json.dumps(provider.public_info())


class Recorder(BaseHTTPRequestHandler):
    seen = []; mode = 'ok'

    def log_message(self, *a): pass

    def _reply(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def do_GET(self):
        Recorder.seen.append(('GET', self.path, self.headers.get('Authorization')))
        self._reply(200, {'data': [{'id': 'model-b'}, {'id': 'model-a'}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        Recorder.seen.append(('POST', self.path, self.headers.get('Authorization'), body))
        if Recorder.mode == 'slow':
            time.sleep(2)
        if Recorder.mode == '401':
            return self._reply(401, {'error': {'type': 'invalid_request_error', 'code': 'invalid_api_key', 'message': 'echoes sk-test-key'}})
        self._reply(200, {'id': 'resp_1', 'status': 'completed', 'model': 'model-a', 'usage': {'input_tokens': 11, 'output_tokens': 7},
                          'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': '{"ok": true}'}]}]})


@pytest.fixture
def server():
    Recorder.seen, Recorder.mode = [], 'ok'
    httpd = HTTPServer(('127.0.0.1', 0), Recorder)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield 'http://127.0.0.1:%d/v1' % httpd.server_port
    httpd.shutdown()


def test_openai_request_shape_and_usage(server):
    result = OpenAIProvider('model-a', 'sk-test-key', server).generate('SYS', 'USER', {'type': 'object'}, 321, 5)
    assert result.text == '{"ok": true}' and result.usage == {'input_tokens': 11, 'output_tokens': 7}
    method, path, auth, body = Recorder.seen[-1]
    assert (method, path, auth) == ('POST', '/v1/responses', 'Bearer sk-test-key')
    assert body['model'] == 'model-a' and body['instructions'] == 'SYS' and body['input'] == 'USER'
    assert body['max_output_tokens'] == 321 and body['store'] is False
    fmt = body['text']['format']
    assert fmt['type'] == 'json_schema' and fmt['strict'] is True and fmt['schema'] == {'type': 'object'}


def test_openai_list_models_and_http_error_hides_secret(server):
    assert OpenAIProvider('model-a', 'sk-test-key', server).list_models() == ['model-a', 'model-b']
    Recorder.mode = '401'
    with pytest.raises(ProviderError) as e:
        OpenAIProvider('model-a', 'sk-test-key', server).generate('s', 'u', {}, 100, 5)
    assert e.value.code == 'openai_http_401:invalid_api_key' and 'sk-test-key' not in str(e.value)


def test_openai_timeout_is_a_controlled_error(server):
    Recorder.mode = 'slow'
    with pytest.raises(ProviderError) as e:
        OpenAIProvider('model-a', 'sk-test-key', server).generate('s', 'u', {}, 100, 1)
    assert e.value.code == 'openai_unreachable_or_timeout'


# ---- Layer A -----------------------------------------------------------------------------

def states(facts):
    return {s['key']: s['state'] for s in facts['command_ladder']}


def test_blocked_publish_is_not_reported_as_device_activity():
    facts = build_facts(ctx('110101'), {})
    state = states(facts)
    assert state['accepted'] == 'denied' and state['device_ack'] == 'not_applicable'
    assert state['physical_effect'] == 'not_verified' and facts['severity']['level'] == 'low'
    assert facts['components']['account'] == 'lab-denied-test' and facts['authorization_status'] == 'unknown'


def test_accepted_is_not_executed_and_executed_is_not_physical():
    from ai_agent.wazuh_tools import WazuhInvestigator
    context = ctx('110190')
    only_forward = {'get_live_commands': WazuhInvestigator(context, live(FORWARD)).call({'kind': 'commands', 'window_seconds': 120})}
    state = states(build_facts(context, only_forward))
    assert state['dispatched'] == 'confirmed' and state['device_ack'] == 'not_observed'
    both = {'get_live_commands': WazuhInvestigator(context, live(FORWARD, EXECUTED)).call({'kind': 'commands', 'window_seconds': 120})}
    facts = build_facts(context, both)
    assert states(facts)['device_ack'] == 'confirmed' and states(facts)['physical_effect'] == 'not_verified'
    confirmed = build_facts(context, both, ['light_physical_impact_operator_confirmed'])
    assert states(confirmed)['physical_effect'] == 'confirmed'


def test_facts_hash_is_stable_and_sensitive_to_evidence():
    from ai_agent.wazuh_tools import WazuhInvestigator
    context = ctx('110190')
    run = lambda *ev: build_facts(context, {'c': WazuhInvestigator(context, live(*ev)).call({'kind': 'commands', 'window_seconds': 120})})
    assert run(FORWARD)['facts_sha256'] == run(FORWARD)['facts_sha256']
    assert run(FORWARD)['facts_sha256'] != run(FORWARD, EXECUTED)['facts_sha256']


# ---- evidence-integrity filters ----------------------------------------------------------

def check(text, rule='110101', facts=None):
    facts = facts or build_facts(ctx(rule), {})
    raw = {'phat_hien': text, 'nguyen_nhan': 'Giả thuyết: cấu hình sai quyền.', 'ket_luan': 'Chưa thấy bằng chứng lệnh tới ESP32.',
           'muc_chac_chan': 'low', 'chua_xac_minh': ['Ý đồ chưa xác minh.'], 'khuyen_nghi': ['review_acl'],
           'evidence_refs': facts['known_refs'][:1]}
    return soc_report.validate_fields(raw, facts, rule, soc_report.ACTIVE['compact'])


@pytest.mark.parametrize('text,code', [
    ('Địa chỉ 10.9.8.7 đã gửi lệnh.', 'invented_ip'),
    ('Sự việc xảy ra lúc 23:59:59.', 'invented_timestamp'),
    ('Đây là truy cập trái phép.', 'unproven_accusation'),
    ('Kẻ tấn công đã bị chặn.', 'unproven_accusation'),
    ('Rule 110101 gây ra sự cố.', 'rule_id_is_not_evidence'),
    ('Mọi thứ hoạt động bình thường.', 'declares_normal_without_evidence'),
    ('Thiết bị đã thực thi lệnh.', 'accepted_treated_as_executed'),
    ('Đèn/quạt đã chạy theo lệnh.', 'physical_effect_not_verified'),
    ('Không có thay đổi nào trên thiết bị ESP32.', 'unverified_negative_claim'),
    ('Nguyên nhân không phải do lỗi phần cứng.', 'excludes_cause_without_evidence'),
    ('Tài khoản node-red đã gửi lệnh.', 'invented_account'),
])
def test_unsupported_statements_are_rejected(text, code):
    clean, errors = check(text)
    assert errors.get('phat_hien') == code and 'phat_hien' not in clean


def test_supported_statement_and_hedged_negative_pass():
    clean, errors = check('Broker từ chối lệnh; chưa thấy bằng chứng thay đổi nào trên thiết bị.')
    assert 'phat_hien' in clean and 'phat_hien' not in errors


def test_report_does_not_require_inventing_an_uncertainty():
    facts = build_facts(ctx('110101'), {})
    raw = {'chua_xac_minh': []}
    clean, errors = soc_report.validate_fields(raw, facts, '110101', ())
    assert clean['chua_xac_minh'] == [] and 'chua_xac_minh' not in errors


def test_blocked_outcome_is_not_hidden_by_missing_physical_observation():
    context = ctx('110101')
    fields = soc_report.template_fields(build_facts(context, {}), context)
    assert 'Broker ghi nhận từ chối publish theo ACL' in fields['anh_huong_esp32']
    assert 'Chưa có xác nhận' not in fields['anh_huong_esp32']


def test_unknown_reference_and_out_of_scope_advice_rejected():
    facts = build_facts(ctx('110101'), {})
    raw = dict(good_reply(json.dumps({'ref_hop_le': facts['known_refs']}) + '\n' + json.dumps({'ref_hop_le': facts['known_refs']}), None))
    raw['evidence_refs'] = ['alert:ffffffffffffffff']; raw['khuyen_nghi'] = ['restore_light_auto']
    _, errors = soc_report.validate_fields(raw, facts, '110101', soc_report.ACTIVE['compact'])
    assert errors['evidence_refs'] and errors['khuyen_nghi'] == 'recommendation_not_allowed'


# ---- pipeline ----------------------------------------------------------------------------

def run(provider, tmp_path, context=None, query=None, settings=None):
    return analyze_fast(context or ctx('110101'), provider, query if query is not None else live(), settings or SETTINGS, tmp_path / 'cache')


def test_single_model_call_ten_sections_and_gate_compatibility(tmp_path):
    provider = FakeProvider(good_reply)
    report = run(provider, tmp_path)
    assert provider.calls == 1 and report['backend'] == 'ollama_agent' and report['fallback_reason'] is None
    assert [s['n'] for s in report['sections']] == list(range(1, 11))
    assert report['can_execute'] is False and report['can_approve'] is False
    assert report['latency']['llm_ms'] == 1234 and 'live_queries_ms' in report['latency']
    refs = {r for t in report['investigation_trace'] for r in t['result_evidence_refs']}
    validate_assessment(report['model_assessment'], refs, None, rule_id='110101')
    assert report['response_proposals'] and all(p['soar_action'] != 'restrict' or not p['executable_after_approval'] for p in report['response_proposals'])
    origins = {s['key']: s['origin'] for s in report['sections']}
    assert origins['bang_chung'] == 'deterministic' and origins['phat_hien'] == 'ai_inference'
    # Compact mode now asks the model for the five short parts (detect, who, why, impact, conclusion).
    # This fake reply omits "who" and "impact", so those two fall back to labelled rule templates - never blank.
    assert origins['anh_huong_esp32'] == 'rule_template' and origins['lien_quan'] == 'deterministic'
    who = [s for s in report['sections'] if s['key'] == 'lien_quan'][0]
    assert who['content'] and who['content_origin'] == 'rule_template'


def test_default_readonly_adapter_listed_first(tmp_path):
    reply = lambda u, s: dict(good_reply(u, s), khuyen_nghi=['monitor'])
    report = run(FakeProvider(reply), tmp_path)
    items = [s for s in report['sections'] if s['key'] == 'khuyen_nghi'][0]['items']
    assert items[0] == {'code': 'review_acl', 'text': items[0]['text'], 'origin': 'rule_default'}
    assert items[1]['code'] == 'monitor' and items[1]['origin'] == 'ai_inference'


def test_identical_incident_is_served_from_cache(tmp_path):
    provider = FakeProvider(good_reply)
    first = run(provider, tmp_path); second = run(provider, tmp_path)
    assert provider.calls == 1 and first['cache_hit'] is False and second['cache_hit'] is True
    assert second['latency']['llm_ms'] == 0 and second['model_assessment'] == first['model_assessment']


def test_new_evidence_invalidates_cache(tmp_path):
    provider = FakeProvider(good_reply)
    context = ctx('110190')
    run(provider, tmp_path, context, live(FORWARD))
    run(provider, tmp_path, context, live(FORWARD, EXECUTED))
    assert provider.calls == 2


def test_bad_field_is_replaced_by_labelled_template_not_retried(tmp_path):
    reply = lambda u, s: dict(good_reply(u, s), ket_luan='Đây là truy cập trái phép.')
    provider = FakeProvider(reply)
    report = run(provider, tmp_path)
    assert provider.calls == 1 and report['backend'] == 'ollama_agent'
    origins = {s['key']: s['origin'] for s in report['sections']}
    assert origins['ket_luan'] == 'rule_template' and report['field_validation_errors']['ket_luan'] == 'unproven_accusation'
    assert 'trái phép' not in json.dumps(report['sections'], ensure_ascii=False)


def test_every_field_invalid_falls_back_once_and_says_why(tmp_path):
    bad = lambda u, s: dict(good_reply(u, s), phat_hien='Kẻ tấn công.', nguyen_nhan='Rule 110101.', ket_luan='Bình thường.')
    provider = FakeProvider(bad)
    report = run(provider, tmp_path)
    assert provider.calls == 1 and report['backend'] == 'deterministic_fallback'
    assert report['fallback_reason'] == 'local_model_output_or_tool_validation_failed'
    assert set(report['field_validation_errors']) >= {'phat_hien', 'nguyen_nhan', 'ket_luan'}
    assert [s['n'] for s in report['sections']] == list(range(1, 11))


@pytest.mark.parametrize('error,reason', [(ProviderError('openai_unreachable_or_timeout'), 'openai_unreachable_or_timeout'),
                                          (ProviderError('local_model_unavailable_or_timeout'), 'local_model_unavailable_or_timeout')])
def test_provider_failure_never_blocks_and_is_never_labelled_ai(tmp_path, error, reason):
    report = run(FakeProvider(error=error), tmp_path)
    assert report['backend'] == 'deterministic_fallback' and report['fallback_reason'] == reason
    assert 'model_assessment' not in report


def test_invalid_json_from_model_falls_back(tmp_path):
    provider = FakeProvider(); provider.generate = lambda *a, **k: ProviderResult('not json', 'ollama', 'fake', 5, {})
    assert run(provider, tmp_path)['backend'] == 'deterministic_fallback'


def test_daily_token_limit_blocks_the_call(tmp_path):
    (tmp_path / 'usage.json').write_text(json.dumps({'date': providers._today(), 'tokens': 999}))
    provider = FakeProvider(good_reply)
    report = run(provider, tmp_path, settings=dict(SETTINGS, daily_token_limit=500))
    assert provider.calls == 0 and report['fallback_reason'] == 'daily_token_limit_reached'


def test_usage_is_recorded_after_a_call(tmp_path):
    run(FakeProvider(good_reply), tmp_path)
    assert providers.tokens_used_today() == 1050


def test_wazuh_failure_is_visible_and_not_counted_as_live_evidence(tmp_path):
    def broken(body):
        raise RuntimeError('validated_indexer_read_failed')
    report = run(FakeProvider(good_reply), tmp_path, query=broken)
    assert report['live_wazuh_queries'] == 0
    assert any(t['source'].startswith('wazuh_query_failed') for t in report['investigation_trace'])


def test_openai_provider_name_maps_to_its_own_backend(tmp_path):
    provider = FakeProvider(good_reply); provider.name = 'openai'
    report = run(provider, tmp_path, settings=dict(SETTINGS, report_detail='full'))
    assert report['backend'] == 'openai_agent' and report['provider'] == 'openai'
