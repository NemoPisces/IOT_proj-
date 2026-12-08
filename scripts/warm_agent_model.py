"""Preload the local model without generating incidents, advice or device commands."""
import argparse
from datetime import datetime,timezone
import json
from pathlib import Path
import time
import urllib.request
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.ollama_client import RUNTIME_OPTIONS


def warm(model='qwen3:4b'):
    start=time.monotonic()
    for attempt in range(20):
        try:
            with urllib.request.urlopen('http://127.0.0.1:11434/api/tags',timeout=2):break
        except OSError:
            if attempt==19:raise RuntimeError('ollama_not_ready')
            time.sleep(1)
    body=json.dumps({'model':model,'prompt':'','stream':False,'keep_alive':-1,
                     'options':RUNTIME_OPTIONS}).encode()
    req=urllib.request.Request('http://127.0.0.1:11434/api/generate',data=body,headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=120) as response:loaded=json.load(response)
    # Exercise prompt evaluation too: loading weights alone leaves CUDA kernels cold.
    # This probe is deliberately not an incident and never enters the SIEM/journal.
    probe={'model':model,'messages':[
        {'role':'system','content':'Readiness test only. No security incident, device action or advice. Return ready=true.'},
        {'role':'user','content':'Startup readiness probe. '+('Read-only local inference startup check. '*150)}],
        'stream':False,'think':False,'keep_alive':-1,
        'format':{'type':'object','properties':{'ready':{'type':'boolean','const':True}},'required':['ready'],'additionalProperties':False},
        'options':{**RUNTIME_OPTIONS,'temperature':0,'num_predict':24}}
    req=urllib.request.Request('http://127.0.0.1:11434/api/chat',data=json.dumps(probe).encode(),headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=120) as response:checked=json.load(response)
    with urllib.request.urlopen('http://127.0.0.1:11434/api/ps',timeout=5) as response:models=json.load(response)['models']
    current=next((m for m in models if m['name']==model),None)
    result={'created_utc':datetime.now(timezone.utc).isoformat(),'model':model,
        'ready':bool(loaded.get('done') and checked.get('done') and json.loads(checked['message']['content']).get('ready') is True and current),'warmup_seconds':round(time.monotonic()-start,3),
        'gpu_bytes':current.get('size_vram',0) if current else 0,'total_model_runtime_bytes':current.get('size') if current else None,
        'no_incident_or_response_created':True}
    folder=ROOT/'.local-deploy/validation/agent-performance';folder.mkdir(parents=True,exist_ok=True)
    (folder/'warmup.json').write_text(json.dumps(result,indent=2));return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--model',default='qwen3:4b');a=parser.parse_args()
    result=warm(a.model);print(json.dumps(result))
    if not result['ready']:raise SystemExit(1)
