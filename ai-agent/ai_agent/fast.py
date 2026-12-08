"""Fast two-layer incident analysis.

Layer A (deterministic): read-only Wazuh queries chosen by code per rule, then facts.py.
Layer B (one model call): short Vietnamese narrative over the compact facts, validated
field by field. The model never calls tools, never executes anything, and is not retried.

Output keeps every key the existing evidence gate / dashboard reads (backend,
model_assessment, investigation_trace, response_proposals, ...), so downstream SOAR
checks behave exactly as before.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import time
from datetime import datetime

from .agent import ReadOnlyTools, evidence_refs, validate_assessment
from .analysis import ACTIONS, fallback
from .context import canonical_context
from .facts import build_facts, _events
from .investigation import build_investigation
from .providers import (OllamaProvider, ProviderError, check_budget, record_usage)
from .reasoning import metrics, response_proposals
from . import soc_report

LIVE_PLAN = {'110101': (('denials', 120), ('commands', 120)), '110190': (('commands', 120),),
             '110200': (('commands', 120),), '110170': (('all', 300),), '110171': (('all', 300),)}
TOOL_FOR = {'commands': 'get_live_commands', 'all': 'get_live_history', 'denials': 'get_live_denials'}
BACKEND_FOR = {'ollama': 'ollama_agent', 'openai': 'openai_agent'}


def _safe(reader, argument):
    """Run an injected read-only reader; a failure becomes an explicit 'unavailable', never an exception."""
    try:
        return reader(argument)
    except Exception as exc:  # noqa: BLE001 - reader failures must not stop the analysis
        return {'available': False, 'reason': 'reader_failed:' + type(exc).__name__} if isinstance(argument, dict) else None


def _call(reader, *arguments):
    """Run an injected read-only reader with any arguments; a failure is "unavailable" (None), never an exception."""
    try:
        return reader(*arguments)
    except Exception:  # noqa: BLE001 - reader failures must not stop the analysis
        return None


def _alert_epoch(context):
    try:
        return datetime.fromisoformat(str(context['incident']['alert_time']).replace('Z', '+00:00')).timestamp()
    except (KeyError, ValueError, TypeError):
        return None


def _ms(start):
    return round((time.monotonic() - start) * 1000)


def _cache_key(facts, provider, detail):
    material = '|'.join([soc_report.PROMPT_VERSION, provider.name, provider.model, detail, facts['facts_sha256']])
    return hashlib.sha256(material.encode()).hexdigest()


def _cache_read(directory, key):
    try:
        data = json.loads((Path(directory) / (key + '.json')).read_text(encoding='utf-8'))
        return data if data.get('key') == key and isinstance(data.get('fields'), dict) else None
    except (OSError, ValueError):
        return None


def _cache_write(directory, key, payload):
    try:
        Path(directory).mkdir(parents=True, exist_ok=True)
        (Path(directory) / (key + '.json')).write_text(json.dumps(dict(payload, key=key), ensure_ascii=False), encoding='utf-8')
    except OSError:
        pass


def prefetch_live(context, live_query):
    """Layer A evidence: fixed read-only Wazuh queries for this rule, run in parallel."""
    from .wazuh_tools import WazuhInvestigator
    plan = LIVE_PLAN.get(context['rule']['id'], (('all', 300),) if context.get('target_device') else ())
    if live_query is None or not plan:
        return {}, [], 0

    def run(item):
        kind, window = item
        started = time.monotonic()
        try:
            result = WazuhInvestigator(context, live_query).call({'kind': kind, 'window_seconds': window})
            return TOOL_FOR[kind], result, _ms(started), None
        except (RuntimeError, ValueError, KeyError, OSError) as exc:
            return TOOL_FOR[kind], None, _ms(started), type(exc).__name__

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=len(plan)) as pool:
        outcomes = list(pool.map(run, plan))
    live, trace = {}, []
    for turn, (name, result, duration, error) in enumerate(outcomes, start=2):
        if result is None:
            trace.append({'turn': turn, 'tool': name, 'arguments': {}, 'result_evidence_refs': [], 'duration_ms': duration,
                          'source': 'wazuh_query_failed:' + str(error), 'purpose': 'layer_a_prefetch'})
            continue
        live[name] = result
        trace.append({'turn': turn, 'tool': name, 'arguments': {}, 'result_evidence_refs': sorted(evidence_refs(result)),
                      'duration_ms': duration, 'source': result.get('source', 'validated_snapshot'), 'purpose': 'layer_a_prefetch'})
    return live, trace, _ms(started)


def _base_report(context, reason):
    report = fallback(context, reason)
    report['rule_id'] = context['rule']['id']
    report['computed_metrics'] = metrics(context)
    return report


def _finish(report, context, facts, fields, errors, from_model, provider_info, trace, live, latency, reason, cache_hit, active):
    merged, origin, sections = soc_report.assemble(facts, context, fields, errors, from_model, active)
    if facts.get('investigation'):
        report['investigation'] = facts['investigation']
    report.update({'schema_version': 2, 'report_kind': 'soc_incident_analysis', 'analysis_mode': 'fast_two_layer',
                   'prompt_version': soc_report.PROMPT_VERSION, 'facts': facts, 'sections': sections,
                   'field_origins': origin, 'field_validation_errors': errors,
                   'investigation_trace': trace, 'live_wazuh_queries': sum(t['source'] == 'wazuh_indexer_tls_verified' for t in trace),
                   'investigation_evidence': {'get_incident': 'see_trace', **{k: {kk: vv for kk, vv in v.items() if kk != 'events'} for k, v in live.items()}},
                   'latency': latency, 'cache_hit': cache_hit, 'advisory_only': True, 'can_execute': False, 'can_approve': False,
                   'assessment_revisions': [],
                   'analysis_duration_seconds': round(latency.get('total_ms', 0) / 1000, 3)})
    if from_model:
        assessment = soc_report.legacy_assessment(merged)
        report.update({'backend': BACKEND_FOR[provider_info['provider']], 'fallback_reason': None,
                       'model': provider_info['model'], 'provider': provider_info['provider'], 'tool_protocol': 'layer_a_prefetch',
                       'model_digest': provider_info.get('model_digest'), 'model_assessment': assessment,
                       'response_proposals': response_proposals(assessment, context, investigation=facts.get('investigation')),
                       'observed_rule_summary': report.get('summary'), 'summary': assessment['summary'],
                       'suspected_causes': assessment['suspected_causes'], 'uncertainty': assessment['uncertainty'],
                       'recommended_actions': [{'code': c, 'text': ACTIONS[c]} for c in assessment['recommendation_codes']],
                       'model_summary_policy': 'layer_a_facts_plus_one_validated_model_call',
                       'model_confidence_note': 'Tự đánh giá của mô hình, không phải xác suất đã hiệu chuẩn.',
                       'decision_control': 'code_selected_read_only_queries; single_model_call; field_validation; policy_validated_actions'})
        if 'human_report' in report:
            report['rule_reference_report'] = report.pop('human_report')
    else:
        report['fallback_reason'] = reason
        report['summary'] = merged['ket_luan']
        report['provider'] = provider_info.get('provider')
    return report


def analyze_fast(context, provider, live_query, settings, cache_dir, operator_confirmations=None, fallback_provider=None,
                 broker_reader=None, acl_reader=None, incident_evidence=None,
                 topology_reader=None, flow_reader=None, health_reader=None):
    total = time.monotonic()
    started = time.monotonic()
    context = canonical_context(context)
    latency = {'context_ms': _ms(started)}
    live, trace, latency['live_queries_ms'] = prefetch_live(context, live_query)
    # Same evidence-ref bookkeeping the model-directed agent produces for get_incident.
    incident_view = ReadOnlyTools(context, None).call('get_incident', {})
    trace.insert(0, {'turn': 1, 'tool': 'get_incident', 'arguments': {}, 'result_evidence_refs': sorted(evidence_refs(incident_view)),
                     'duration_ms': 0, 'source': 'validated_snapshot', 'purpose': 'layer_a_prefetch'})
    started = time.monotonic()
    investigation = None
    rule_now = context['rule']['id']
    if rule_now in ('110101', '110190', '110200', '110140', '110130', '110150', '110170', '110171'):
        broker, acl_lines = None, None
        if rule_now == '110101':
            # Read-only correlation with the raw Mosquitto log (exact position) and the identity's ACL.
            position = (context.get('alert') or {}).get('broker')
            username = ((context.get('alert') or {}).get('payload') or {}).get('actor_id')
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_broker = pool.submit(_safe, broker_reader, position) if (broker_reader and position) else None
                f_acl = pool.submit(_safe, acl_reader, username) if (acl_reader and username) else None
                broker = f_broker.result() if f_broker else {'available': False, 'reason': 'broker_position_not_in_alert' if not position else 'reader_not_configured'}
                acl_lines = f_acl.result() if f_acl else None
            trace.append({'turn': len(trace) + 1, 'tool': 'read_broker_log_session', 'arguments': {}, 'result_evidence_refs': [],
                          'duration_ms': _ms(started), 'source': 'mosquitto_log_readonly' if (broker or {}).get('available') else 'mosquitto_log_unavailable:' + str((broker or {}).get('reason')),
                          'purpose': 'evidence_correlation'})
        extras = None
        if rule_now in ('110170', '110171'):
            # Network alerts: verify what the source address is (Docker topology), how many connections
            # Suricata really logged, and the broker's state. All read-only; each failure is "unavailable".
            src = (context.get('network_metadata') or {}).get('src_ip')
            with ThreadPoolExecutor(max_workers=3) as pool:
                jobs = {'topology': pool.submit(_call, topology_reader) if topology_reader else None,
                        'flows': pool.submit(_call, flow_reader, src, _alert_epoch(context)) if flow_reader and src else None,
                        'health': pool.submit(_call, health_reader) if health_reader else None}
                extras = {name: (job.result() if job else None) for name, job in jobs.items()}
            for name, tool, source in (('topology', 'read_docker_topology', 'docker_inspect_readonly'),
                                       ('flows', 'read_suricata_flows', 'suricata_eve_readonly'),
                                       ('health', 'read_service_health', 'docker_inspect_readonly')):
                trace.append({'turn': len(trace) + 1, 'tool': tool, 'arguments': {}, 'result_evidence_refs': [], 'duration_ms': _ms(started),
                              'source': source if extras.get(name) else source + '_unavailable', 'purpose': 'evidence_correlation'})
        investigation = build_investigation(context, _events(live), broker, acl_lines, incident_evidence, operator_confirmations, extras)
        latency['investigation_ms'] = _ms(started)
    started = time.monotonic()
    facts = build_facts(context, live, operator_confirmations, investigation)
    latency['facts_ms'] = _ms(started)
    report = _base_report(context, None)
    info = dict(provider.public_info(), model_digest=getattr(getattr(provider, 'client', None), 'model_digest', None))
    rule_id = context['rule']['id']
    detail = soc_report.resolve_detail(settings.get('report_detail'), provider.name)
    active = soc_report.ACTIVE[detail]
    latency['report_detail'] = detail

    def failed(code, detail=None, rejected=None):
        latency['total_ms'] = _ms(total)
        reason = {'daily_token_limit_reached': 'daily_token_limit_reached'}.get(code, code)
        out = _finish(_base_report(context, reason), context, facts, {}, rejected or {}, False, info, trace, live, latency, reason, False, active)
        out['backend'] = 'deterministic_fallback'
        if detail:
            out['fallback_detail'] = detail
        return out

    key = _cache_key(facts, provider, detail)
    cached = _cache_read(cache_dir, key)
    if cached:
        latency.update(llm_ms=0, total_ms=_ms(total), cache_hit=True, provider=provider.name, model=provider.model,
                       original_llm_ms=cached.get('llm_ms'), input_tokens=0, output_tokens=0)
        out = _finish(report, context, facts, cached['fields'], cached.get('errors', {}), True, info, trace, live, latency, None, True, active)
        out['inference_calls'] = []
        out['ai_fields'] = {'accepted': [n for n in active if n in cached['fields']],
                            'rejected': {n: c for n, c in cached.get('errors', {}).items() if n in active}}
        return out

    schema = soc_report.llm_schema(facts, rule_id, active)
    prompt = soc_report.build_prompt(facts, active, rule_id)
    latency['prompt_chars'] = len(soc_report.SYSTEM) + len(prompt)
    runner = provider
    try:
        check_budget(settings['daily_token_limit'])
        try:
            result = runner.generate(soc_report.SYSTEM, prompt, schema, settings['max_output_tokens'], settings['timeout_seconds'])
        except ProviderError as exc:
            if not (settings['fallback_to_local'] and provider.name != 'ollama'):
                raise
            latency['primary_provider_error'] = exc.code
            runner = OllamaProvider()
            info = dict(runner.public_info(), model_digest=getattr(runner.client, 'model_digest', None),
                        fallback_from=provider.name)
            result = runner.generate(soc_report.SYSTEM, prompt, schema, settings['max_output_tokens'], 60)
    except ProviderError as exc:
        return failed(exc.code if exc.code.startswith(('local_', 'model_', 'daily_', 'openai_')) else 'provider_error')
    record_usage(result)
    latency.update(llm_ms=result.latency_ms, provider=runner.name, model=result.model, cache_hit=False,
                   input_tokens=result.usage.get('input_tokens'), output_tokens=result.usage.get('output_tokens'))
    started = time.monotonic()
    try:
        raw = json.loads(result.text)
        fields, errors = soc_report.validate_fields(raw, facts, rule_id, active)
        rejected_codes = dict(errors)
        if not any(name in fields for name in active):
            raise ValueError('all_model_fields_rejected')
        template = soc_report.template_fields(facts, context)
        seen = set(facts['known_refs']) | {r for t in trace for r in t['result_evidence_refs']}
        # The legacy policy validator may reject one sentence. Replace only that field with
        # its labelled template and re-check; this is not a model retry.
        for name in (None, 'ket_luan', 'nguyen_nhan', 'chua_xac_minh'):
            if name:
                fields.pop(name, None)
                errors[name] = 'legacy_policy_rejected'
            probe = {key: fields.get(key, template[key]) for key in template}
            try:
                validate_assessment(soc_report.legacy_assessment(probe), seen, None, rule_id=rule_id)
                break
            except ValueError as exc:
                last = str(exc)
        else:
            raise ValueError(last)
    except (ValueError, TypeError, KeyError) as exc:
        latency['validation_ms'] = _ms(started)
        text = str(exc)
        return failed('local_model_output_or_tool_validation_failed', text[:120] if re.fullmatch(r'[a-z_:,]+', text) else 'invalid_model_json',
                      locals().get('rejected_codes') or locals().get('errors'))
    latency['validation_ms'] = _ms(started)
    info['model_digest'] = getattr(getattr(runner, 'client', None), 'model_digest', None)
    _cache_write(cache_dir, key, {'fields': fields, 'errors': errors, 'llm_ms': result.latency_ms, 'provider': runner.name,
                                  'model': result.model, 'prompt_version': soc_report.PROMPT_VERSION})
    latency['total_ms'] = _ms(total)
    out = _finish(report, context, facts, fields, errors, True, info, trace, live, latency, None, False, active)
    out['inference_calls'] = [{'stage': 'assessment', 'wall_seconds': round(result.latency_ms / 1000, 3),
                               'input_characters': latency['prompt_chars'], 'prompt_eval_count': result.usage.get('input_tokens'),
                               'eval_count': result.usage.get('output_tokens'), **{k: v for k, v in result.meta.items() if k != 'response_id'}}]
    out['analysis_duration_seconds'] = round(latency['total_ms'] / 1000, 3)
    out['ai_fields'] = {'accepted': [n for n in active if n in fields], 'rejected': {n: errors[n] for n in active if n in errors}}
    return out
