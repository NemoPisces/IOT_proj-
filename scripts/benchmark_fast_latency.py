"""Read-only benchmark of the fast two-layer analysis. Never dispatches SOAR or touches a device.

Uses the same saved incident contexts as benchmark_agent_latency.py so before/after numbers
are comparable. Runs cold (empty cache) and then again to show the cache path.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'ai-agent'))
from ai_agent.context import load_incident, build_context, ref
from ai_agent.fast import analyze_fast
from ai_agent.providers import provider_from_env, settings_from_env
from soar.source import query_indexer


def run(iid, repeat=True):
    row = load_incident(ROOT / 'evidence/local/soar/incidents.sqlite3', iid)
    context = json.loads((ROOT / 'evidence/local/ai/contexts' / (iid + '.json')).read_text())
    if context.get('incident_id') != iid or context.get('alert', {}).get('ref') != ref('alert', row['evidence']['document_id']):
        raise ValueError('benchmark_context_mismatch')
    context['incident'] = build_context(row)['incident']
    provider, settings = provider_from_env(os.environ), settings_from_env(os.environ)
    out = []
    with tempfile.TemporaryDirectory() as cache:
        for label in (('cold', 'cached') if repeat else ('cold',)):
            report = analyze_fast(context, provider, query_indexer, settings, cache)
            folder = ROOT / 'evidence/local/ai/benchmarks'; folder.mkdir(exist_ok=True)
            report['benchmark_only'] = True; report['no_response_dispatched'] = True; report['benchmark_run'] = label
            path = folder / (iid + '-fast-' + label + '-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.json')
            path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
            summary = {'incident': iid[:8], 'run': label, 'backend': report['backend'], 'fallback': report.get('fallback_reason'),
                       'detail': report.get('fallback_detail'), 'latency': report['latency'],
                       'field_errors': report.get('field_validation_errors'), 'report': path.name}
            print(json.dumps(summary, ensure_ascii=False), flush=True)
            out.append(summary)
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('incident')
    parser.add_argument('--no-repeat', action='store_true'); args = parser.parse_args()
    run(args.incident, not args.no_repeat)
