"""Authenticated, TLS-verified Wazuh Indexer read access through Docker CLI."""
from datetime import datetime
import json
from pathlib import Path
import subprocess

from soar.engine import RULES

ROOT = Path(__file__).resolve().parents[1]


def query_indexer(body):
    """Read-only fixed Indexer endpoint. Credentials only travel over stdin."""
    if not isinstance(body, dict) or len(json.dumps(body)) > 131072:
        raise ValueError('invalid_read_query')
    credentials = json.loads((ROOT/'infrastructure/wazuh/local/credentials.json').read_text())
    config = '\n'.join(['silent', 'show-error', 'fail',
        'cacert = "/usr/share/wazuh-indexer/config/certs/root-ca.pem"',
        f'user = "admin:{credentials["admin"]}"',
        'url = "https://wazuh.indexer:9200/wazuh-alerts-*/_search"',
        'header = "Content-Type: application/json"', 'data = '+json.dumps(json.dumps(body))])+'\n'
    result = subprocess.run(['docker', 'compose', '-f',
        str(ROOT/'infrastructure/wazuh/local/compose.yml'), 'exec', '-T',
        'wazuh.indexer', 'curl', '--config', '-'], input=config.encode(),
        capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError('validated_indexer_read_failed')
    return json.loads(result.stdout)


def fetch_alerts(since, include_audit=False):
    parsed = datetime.fromisoformat(since.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('timezone_required')
    selected_rules = list(RULES)+(['110120', '110121'] if include_audit else [])
    body = {'size': 1000, 'track_total_hits': True, 'sort': [{'timestamp': 'asc'}],
            'query': {'bool': {'filter': [
                {'range': {'timestamp': {'gte': since}}}, {'terms': {'rule.id': selected_rules}}]}}}
    response = query_indexer(body)
    total = response['hits']['total']
    if total['relation'] != 'eq' or total['value'] > 1000:
        raise ValueError('query_window_too_large_narrow_since_timestamp')
    return response['hits']['hits']
