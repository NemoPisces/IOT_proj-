"""Validate advisory analysis without creating approvals or changing broker ACL."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import sqlite3
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.agent import investigate
from ai_agent.ollama_client import OllamaClient
from soar.broker_policy import DockerBroker,digest
from soar.source import query_indexer
from snapshot_ai_context import snapshot
from analyze_incident import markdown


def state():
    with sqlite3.connect((ROOT/'evidence/local/soar/incidents.sqlite3').resolve().as_uri()+'?mode=ro',uri=True) as db:
        return {'incidents':db.execute('SELECT count(*) FROM incidents').fetchone()[0],
                'approvals':db.execute('SELECT count(*) FROM approvals').fetchone()[0],
                'actions_started':db.execute("SELECT count(*) FROM audit WHERE event_type='action_started'").fetchone()[0]}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--require-model',action='store_true')
    parser.add_argument('--incident')
    parser.add_argument('--model',default='qwen3:4b')
    args=parser.parse_args()
    with sqlite3.connect((ROOT/'evidence/local/soar/incidents.sqlite3').resolve().as_uri()+'?mode=ro',uri=True) as db:
        if args.incident:
            ids=[args.incident]
        else:
            ids=[]
            for rule in (['110101'] if args.require_model else ['110101','110104','110107','110108']):
                row=db.execute('SELECT id FROM incidents WHERE rule_id=? ORDER BY alert_time DESC LIMIT 1',(rule,)).fetchone()
                if row: ids.append(row[0])
    if not ids: raise RuntimeError('No incident available for verification')
    before=state()
    broker=DockerBroker()
    container,acl=broker.read()
    results=[]
    out=ROOT/'evidence/local/ai/validation'
    out.mkdir(parents=True,exist_ok=True)
    for iid in ids:
        context=snapshot(iid)
        report=investigate(context,OllamaClient(args.model) if args.require_model else None,live_query=query_indexer)
        assert report['can_execute'] is False and report['can_approve'] is False
        stem=iid+('-model' if args.require_model else '-fallback')
        report_path=out/(stem+'.json')
        markdown_path=out/(stem+'.md')
        report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
        markdown_path.write_text(markdown(report),encoding='utf-8')
        results.append({'incident_id':iid,'backend':report['backend'],
            'activity_count':len(context['activity']),
            'json_report':str(report_path),'markdown_report':str(markdown_path),
            'tools_called':[item['tool'] for item in report['investigation_trace']],
            'fallback_reason':report['fallback_reason']})
    after=state()
    after_container,after_acl=broker.read()
    assert before==after and container==after_container and acl==after_acl
    summary={'verified_utc':datetime.now(timezone.utc).isoformat(),'results':results,
        'soar_state_unchanged':True,'broker_acl_unchanged':True,'acl_sha256':digest(acl),
        'real_model_required':args.require_model,
        'real_model_passed':args.require_model and all(r['backend']=='ollama_agent' for r in results)}
    (out/('model-summary.json' if args.require_model else 'fallback-summary.json')).write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2))
    if args.require_model and not summary['real_model_passed']: raise SystemExit(1)


if __name__=='__main__':
    main()
