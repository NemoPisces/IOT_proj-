"""Export a minimized read-only investigation snapshot; never modify SOAR."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.context import build_context, load_incident, canonical_context, ref
from soar.source import fetch_alerts

COLLECTOR_QUERY = '''
import json,sys
from pathlib import Path
from collections import deque
from datetime import datetime
args=json.loads(sys.stdin.read())
events=deque(maxlen=400)
read=0
truncated=False
paths=sorted(Path('/data').glob('events.ndjson*'),key=lambda p:int(p.suffix[1:]) if p.suffix[1:].isdigit() else 0,reverse=True)
for path in paths[:6]:
    try:
        with path.open('rb') as stream:
            while True:
                line=stream.readline(65537)
                if not line: break
                read+=len(line)
                if read>32*1024*1024:
                    truncated=True
                    break
                if len(line)>65536: continue
                try:
                    event=json.loads(line)
                    stamp=datetime.fromisoformat(event['collected_at'].replace('Z','+00:00')).timestamp()
                except (ValueError,KeyError,TypeError): continue
                if event.get('device_id')==args['device'] and abs(stamp-args['timestamp'])<=900:
                    events.append(event)
    except FileNotFoundError: continue
    if truncated: break
print(json.dumps({'events':list(events),'truncated':truncated}))
'''


def snapshot(iid):
    row=load_incident(ROOT/'evidence/local/soar/incidents.sqlite3',iid)
    since=(datetime.fromtimestamp(row['alert_time'],timezone.utc)-timedelta(seconds=2)).isoformat()
    matches=[hit for hit in fetch_alerts(since) if hit['_id']==row['evidence'].get('document_id')
             and hit['_index']==row['evidence'].get('index')]
    hit=matches[0] if matches else None
    context=build_context(row,hit)
    history=[]
    truncated=False
    if context['target_device']:
        # Constant code and stdin data. Only a read command is available.
        result=subprocess.run(['docker','exec','-i','hybrid-iot-security-collector-1',
            'python','-c',COLLECTOR_QUERY],input=json.dumps({'device':context['target_device'],
            'timestamp':row['alert_time']}).encode(),capture_output=True,timeout=20)
        if result.returncode: raise RuntimeError('collector_history_read_failed')
        history_data=json.loads(result.stdout)
        history=history_data['events']
        truncated=history_data['truncated']
    context=build_context(row,hit,history,coverage={'history_scan_truncated':truncated})
    folder=ROOT/'evidence/local/ai/contexts'
    folder.mkdir(parents=True,exist_ok=True)
    path=folder/(iid+'.json')
    if not context['activity'] and path.exists():
        old=canonical_context(json.loads(path.read_text(encoding='utf-8')))
        if (old['incident_id']==iid and old['rule']['id']==row['rule_id'] and
            old['target_device']==context['target_device'] and old.get('alert') and
            old['alert']['ref']==ref('alert',row['evidence'].get('document_id'))):
            context['activity']=old['activity']
            context['coverage']['history_from_cached_snapshot']=bool(old['activity'])
            context['coverage']['history_snapshot_utc']=old['coverage'].get('history_snapshot_utc',
                datetime.fromtimestamp(path.stat().st_mtime,timezone.utc).isoformat())
    if not context['coverage'].get('history_from_cached_snapshot'):
        context['coverage']['history_snapshot_utc']=datetime.now(timezone.utc).isoformat()
    path.write_text(json.dumps(context,ensure_ascii=True,indent=2),encoding='utf-8')
    print(json.dumps({'context_file':str(path),'matched_alert':hit is not None,
                     'activity_count':len(context['activity']),'truncated':truncated}))
    return context


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('incident')
    snapshot(parser.parse_args().incident)
