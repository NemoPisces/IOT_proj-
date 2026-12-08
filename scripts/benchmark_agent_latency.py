"""Real read-only model/SIEM benchmark. Never dispatches SOAR or changes a device."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.agent import investigate
from ai_agent.context import load_incident,build_context,ref
from ai_agent.ollama_client import OllamaClient
from soar.source import query_indexer


def run(iid,model,deadline=90):
    row=load_incident(ROOT/'evidence/local/soar/incidents.sqlite3',iid)
    path=ROOT/'evidence/local/ai/contexts'/(iid+'.json')
    context=json.loads(path.read_text())
    if context.get('incident_id')!=iid or context.get('alert',{}).get('ref')!=ref('alert',row['evidence']['document_id']):
        raise ValueError('benchmark_context_mismatch')
    context['incident']=build_context(row)['incident']
    client=OllamaClient(model,timeout=min(90,deadline))
    report=investigate(context,client,max_turns=6,max_tools=3,deadline_seconds=deadline,live_query=query_indexer)
    report['benchmark_only']=True;report['no_response_dispatched']=True
    folder=ROOT/'evidence/local/ai/benchmarks';folder.mkdir(exist_ok=True)
    output=folder/(iid+'-'+model.replace(':','_')+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json')
    output.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'incident':iid,'model':model,'backend':report['backend'],
        'duration_seconds':report.get('analysis_duration_seconds'),'fallback':report.get('fallback_reason'),
        'fallback_detail':report.get('fallback_detail'),'report':str(output),
        'tools':[t['tool'] for t in report.get('investigation_trace',[])],
        'inference_calls':report.get('inference_calls')},ensure_ascii=True),flush=True)
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('incident');parser.add_argument('--model',default='qwen3:4b')
    parser.add_argument('--deadline',type=int,default=90);args=parser.parse_args();run(args.incident,args.model,args.deadline)
