"""Verify real Wazuh -> incident -> dry-run -> Wazuh audit; no live ACL writes."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from soar.broker_policy import DockerBroker, digest
from soar.engine import Engine
from soar.source import fetch_alerts


def main():
    out = ROOT/'evidence/local/phase7'
    out.mkdir(parents=True, exist_ok=True)
    started = (datetime.now(timezone.utc)-timedelta(seconds=2)).isoformat()
    backend = DockerBroker()
    before_container, before = backend.read()
    result = subprocess.run([sys.executable, str(ROOT/'scripts/mqtt_client.py'), 'pub',
        '--user', 'lab-denied-test', '--topic', 'lab/devices/esp32-s3-01/commands',
        '--message', 'PHASE7_DENIED_MARKER'], capture_output=True, text=True, timeout=15)
    if result.returncode != 1 or '135' not in result.stdout:
        raise RuntimeError('expected_acl_denial_not_observed')
    (out/'live-denied-publish.txt').write_text(result.stdout)
    engine = Engine(ROOT/'evidence/local/soar', backend)
    deadline = time.monotonic()+45
    try:
        while True:
            hits = [hit for hit in fetch_alerts(started) if hit['_source']['rule']['id']=='110101']
            if hits: break
            if time.monotonic()>deadline: raise TimeoutError('Fresh Wazuh ACL denial not indexed')
            time.sleep(2)
        iid = engine.ingest(hits[-1])
        assert engine.get(iid)['eligible'] == 1
        count_before = engine.db.execute('SELECT count(*) FROM incidents').fetchone()[0]
        assert engine.ingest(hits[-1]) == iid
        assert engine.db.execute('SELECT count(*) FROM incidents').fetchone()[0] == count_before
        planned = engine.execute(iid)
        engine.flush_audit()
        deadline = time.monotonic()+45
        while True:
            audit_hits = [hit for hit in fetch_alerts(started, include_audit=True)
                if hit['_source']['rule']['id']=='110120' and
                   hit['_source'].get('data',{}).get('correlation_id')==iid]
            if any(hit['_source']['data'].get('event_type')=='action_dry_run' for hit in audit_hits):
                break
            if time.monotonic()>deadline:
                raise TimeoutError('SOAR audit not indexed yet')
            time.sleep(2)
        (out/'indexed-soar-audit.json').write_text(json.dumps(audit_hits,indent=2))
        after_container, after = backend.read()
        assert before_container==after_container and before==after
        summary = {'evidence_type':'real_wazuh_alert_to_incident_and_dry_run',
            'incident_id':iid,'wazuh_document_id':hits[-1]['_id'],
            'rule_id':'110101','dry_run':planned,'duplicate_alert_idempotent':True,
            'main_broker_acl_unchanged':True,'acl_sha256':digest(after),
            'approval_issued_for_main_broker':False,'live_action_executed':False,
            'soar_audit_indexed_rule':'110120','soar_audit_count':len(audit_hits)}
        (out/'live-results.json').write_text(json.dumps(summary,indent=2))
        print(json.dumps(summary,indent=2))
    finally:
        engine.flush_audit()
        engine.db.close()


if __name__ == '__main__':
    main()
