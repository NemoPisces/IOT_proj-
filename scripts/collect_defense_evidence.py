"""Execute a fixed SOAR read-only playbook, never an attack or an ACL mutation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'ai-agent'))
from soar.engine import Engine
from soar.broker_policy import DockerBroker
from soar.source import query_indexer
from soar.evidence_response import collect
from soar.replay_response import collect as collect_replay
from soar.network_response import collect as collect_network
from ai_agent.agent import validate_assessment
from ai_agent.context import build_context,ref
from ai_agent.reasoning import response_proposals

def run(iid,from_agent=False):
    if not re.fullmatch('[0-9a-f]{32}',iid): raise ValueError('invalid_incident_id')
    engine=Engine(ROOT/'evidence/local/soar',DockerBroker())
    try:
        if from_agent:
            files=sorted((ROOT/'evidence/local/ai/reports').glob(iid+'-*.json'))
            if not files:raise ValueError('agent_report_required')
            path=files[-1]
            if path.stat().st_size>300000:raise ValueError('agent_report_too_large')
            report=json.loads(path.read_text(encoding='utf-8'))
            if report.get('backend') not in ('ollama_agent','openai_agent') or report.get('incident_id')!=iid or report.get('fallback_reason'):
                engine.audit(iid,'agent_readonly_response_rejected',rejection_code='validated_model_report_required')
                engine.flush_audit()
                return {'status':'not_executed','reason':'validated_model_report_required'}
            traces=report.get('investigation_trace',[])
            if not any(t.get('source')=='wazuh_indexer_tls_verified' for t in traces):
                engine.audit(iid,'agent_readonly_response_rejected',rejection_code='live_wazuh_investigation_required')
                engine.flush_audit()
                return {'status':'not_executed','reason':'live_wazuh_investigation_required'}
            seen={r for t in traces for r in t.get('result_evidence_refs',[])}
            row=engine.get(iid);evidence=json.loads(row['evidence'])
            try:
                assessment=validate_assessment(report['model_assessment'],seen,{ref('alert',evidence['document_id'])},rule_id=row['rule_id'])
            except ValueError as exc:
                code=str(exc)
                engine.audit(iid,'agent_readonly_response_rejected',
                    rejection_code=code if re.fullmatch('[a-z_]{1,80}',code) else 'invalid_model_assessment')
                engine.flush_audit()
                raise
            plans=response_proposals(assessment,build_context(row))
            available={'collect_network_evidence','review_acl','verify_replay_protection','review_light_policy','restore_light_auto'}
            selected=[('review_light_policy' if p['soar_action']=='restore_light_auto' else p['soar_action'])
                for p in plans if p.get('soar_action') in available]
            if not selected:
                engine.audit(iid,'agent_advice_requires_analyst',reason='no_supported_readonly_adapter_selected')
                engine.flush_audit()
                return {'status':'not_executed','reason':'no_supported_readonly_adapter_selected'}
            engine.audit(iid,'agent_readonly_response_accepted',action=selected[0],
                report_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),report=path.name)
            engine.flush_audit()
        from soar.light_response import collect as collect_light
        rid=engine.get(iid)['rule_id']
        task=collect_light if rid=='110200' else collect_network if rid in ('110170','110171') else collect_replay if rid=='110150' else collect
        return task(engine,iid,query_indexer)
    finally:engine.db.close()

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('incident')
    parser.add_argument('--from-agent',action='store_true',help='Require an actual model-selected read-only recommendation')
    args=parser.parse_args();print(run(args.incident,args.from_agent))
