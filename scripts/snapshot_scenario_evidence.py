"""Read-only SC01 source-log, incident timeline and indexed audit snapshot."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scenario-runner'))
from scenarios.core import Run
from scenarios.services import command
from verify_wazuh_live import index_query


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',required=True)
    args=parser.parse_args(); run=Run(args.run)
    events=json.loads((run.folder/'collector.json').read_text(encoding='utf-8'))
    expected={event['raw_sha256'] for key in ('authentication','denial') for event in events[key]}
    # Export only lines already identified by the Collector's original hashes.
    text=command(['docker','exec','hybrid-iot-security-mosquitto-1','tail','-n','10000',
                  '/mosquitto/log/broker.log'])
    matches=[]
    for line in text.splitlines(keepends=True):
        value=hashlib.sha256(line.encode()).hexdigest()
        if value in expected: matches.append({'raw_line':line.rstrip('\n'),'raw_sha256':value})
    iid=run.data['incident_id']
    database=(ROOT/'evidence/local/soar/incidents.sqlite3').resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(database,uri=True) as connection:
        connection.row_factory=sqlite3.Row
        timeline=[dict(row) for row in connection.execute(
            'SELECT seq,event_id,timestamp,event_type,details FROM audit WHERE incident=? ORDER BY seq',(iid,))]
    credentials=json.loads((ROOT/'infrastructure/wazuh/local/credentials.json').read_text())
    indexed=index_query(credentials,run.data['timestamp'],rule_ids=['110120','110121'])
    hits=[hit for hit in indexed['hits']['hits'] if hit['_source'].get('data',{}).get('correlation_id')==iid]
    ref=run.artifact('source_logs.json',{'broker_hash_matches':matches,'expected_broker_hash_count':len(expected),
        'all_expected_broker_lines_found':{value['raw_sha256'] for value in matches}==expected,
        'shared_soar_timeline':timeline,'indexed_soar_audit_alerts':hits,
        'limitations':['Raw source snapshot is bounded to current broker log tail; rotations can remove older lines.',
            'Wazuh audit query limited to 100 hits; source SQLite timeline is authoritative.']})
    response=run.folder/'response_verification.json'
    if response.exists():
        response_ref={'path':str(response.relative_to(ROOT)).replace('\\','/'),
            'sha256':hashlib.sha256(response.read_bytes()).hexdigest()}
        run.data['steps']['containment']['evidence_refs']=[response_ref]
    run.data['evidence_refs']=[value for value in run.data['evidence_refs'] if value['path']!=ref['path']]+[ref]
    run.save(); run.report()
    print(json.dumps({'broker_lines_matched':len(matches),'expected':len(expected),
        'timeline_events':len(timeline),'indexed_soar_audit_alerts':len(hits),'artifact':ref},indent=2))


if __name__=='__main__': main()
