"""Run a local advisory agent over an existing, minimized incident snapshot."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'ai-agent'))
sys.path.insert(0,str(ROOT))
from soar.source import query_indexer
from ai_agent.agent import investigate
from ai_agent.analysis import ACTIONS
from ai_agent.context import build_context, load_incident, valid_incident_id, ref
from ai_agent.ollama_client import OllamaClient
from ai_agent.fast import analyze_fast
from ai_agent.providers import ProviderError, provider_from_env, settings_from_env
from ai_agent import soc_report
from soar.engine import Engine
from soar.broker_policy import DockerBroker, identity_directives
from soar.broker_log import session_for


def broker_reader(position):
    return session_for(DockerBroker(),position['file_id'],position['offset'])


def acl_reader(username):
    return identity_directives(DockerBroker().read()[1],username)


def topology_reader():
    """Read-only Docker topology of the broker (subnet/gateway), to verify what an address is."""
    return DockerBroker().network_topology()


def health_reader():
    return DockerBroker().health_snapshot()


EVE=ROOT/'evidence/local/phase5/live/eve.json'


def flow_reader(src_ip,alert_epoch,window=20,tail_bytes=6*1024*1024):
    """Count the Suricata flow records one source really produced around the alert (eve.json, read-only).
    These are connections, not SYN packets; the caller must not present them as a packet count."""
    if not src_ip or alert_epoch is None or not EVE.exists():
        return {'available':False,'reason':'eve_log_unavailable'}
    with EVE.open('rb') as handle:
        handle.seek(0,2);size=handle.tell();handle.seek(max(0,size-tail_bytes));data=handle.read()
    starts=[];ports=set();src_ports=set()
    for line in data.splitlines()[1:]:
        if b'"flow"' not in line or src_ip.encode() not in line:continue
        try:event=json.loads(line)
        except ValueError:continue
        if event.get('event_type')!='flow' or event.get('src_ip')!=src_ip or event.get('proto')!='TCP':continue
        try:begin=datetime.fromisoformat(event['flow']['start'].replace('+0000','+00:00')).timestamp()
        except (KeyError,ValueError,TypeError):continue
        if abs(begin-alert_epoch)>window:continue
        starts.append(begin);ports.add(event.get('dest_port'));src_ports.add(event.get('src_port'))
    if not starts:return {'available':False,'reason':'no_flow_records_in_window'}
    return {'available':True,'flows':len(starts),'dest_ports':sorted(p for p in ports if isinstance(p,int)),
        'distinct_source_ports':len(src_ports),'span_seconds':round(max(starts)-min(starts),2),'window_seconds':window,'source':'suricata_eve_flow'}


def _audit(iid,kind,**details):
    engine=Engine(ROOT/'evidence/local/soar',object())
    try:
        engine.audit(iid,kind,**details);engine.flush_audit()
    finally:engine.db.close()


def _operator_confirmations(iid):
    """Real operator observations already in the SOAR journal (never inferred)."""
    db=ROOT/'evidence/local/soar/incidents.sqlite3'
    kinds=('light_physical_impact_operator_confirmed','light_physical_recovery_operator_confirmed')
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as conn:
        return [r[0] for r in conn.execute('SELECT event_type FROM audit WHERE incident=? AND event_type IN (?,?)',(iid,)+kinds)]


def escape_markdown(value):
    return re.sub(r'([\\`*_{}\[\]()<>#])',r'\\\1',str(value))


def markdown(report):
    if report.get('schema_version')==2:return soc_report.markdown(report)
    lines=['# Phân tích incident '+report['incident_id'],'',
        'Chỉ tư vấn. Không có quyền phê duyệt hoặc thực thi.','',
        '**Chế độ:** '+report['backend'],'','## Kết luận phân tích (backend được ghi ở trên)','',report['summary'],'',
        '## Bằng chứng','']
    lines += ['- '+item['ref']+': '+escape_markdown(item['fact']) for item in report['supporting_evidence']]
    lines += ['','## Điểm chưa chắc chắn','']+[ '- '+escape_markdown(x) for x in report['uncertainty']]
    lines += ['','## Đề xuất cho analyst','']+['- '+escape_markdown(a['text']) for a in report['recommended_actions']]
    model=report.get('model_assessment')
    if model:
        lines += ['','## Giả thuyết và đề xuất của mô hình local','',
                  'Mô hình tổng hợp bằng chứng đã truy vấn; rule chỉ cung cấp điều kiện phát hiện, không khóa câu kết luận.',
                  '','Nguyên nhân nghi ngờ:']+['- '+escape_markdown(x) for x in model['suspected_causes']]
        lines += ['','Chưa chắc chắn:']+['- '+escape_markdown(x) for x in model['uncertainty']]
        lines += ['','Đề xuất của mô hình:']+['- '+escape_markdown(ACTIONS[code]) for code in model['recommendation_codes']]
        lines += ['','Tham chiếu: '+', '.join(model['evidence_refs']),
                  '','Độ tự tin tự đánh giá: '+model['confidence']+'; không phải xác suất đã hiệu chuẩn.']
    else:
        lines += ['','Lý do dùng fallback: '+str(report['fallback_reason'])]
    lines += ['','## Tính toán trên mẫu Wazuh','',json.dumps(report.get('computed_metrics',{}),ensure_ascii=False),'','## Đề xuất và kiểm tra chính sách SOAR','',json.dumps(report.get('response_proposals',[]),ensure_ascii=False),'','## Công cụ điều tra đã gọi','']+[
        '- Lượt '+str(item['turn'])+': '+item['tool'] for item in report['investigation_trace']]
    return '\n'.join(lines)+'\n'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('incident',nargs='?')
    parser.add_argument('--list',action='store_true')
    parser.add_argument('--backend',choices=['auto','ollama','openai','fallback'],default='auto',
        help='auto = AI_PROVIDER from the environment (default ollama)')
    parser.add_argument('--model',default='qwen3:4b')
    parser.add_argument('--mode',choices=['fast','agentic'],default=None,help='default: AI_ANALYSIS_MODE or fast')
    args=parser.parse_args()
    db=ROOT/'evidence/local/soar/incidents.sqlite3'
    if args.list:
        with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as conn:
            conn.row_factory=sqlite3.Row
            print(json.dumps([dict(row) for row in conn.execute('SELECT id,rule_id,status FROM incidents ORDER BY alert_time DESC')],indent=2))
        return
    if not args.incident: parser.error('Specify an incident ID or --list')
    iid=valid_incident_id(args.incident)
    context_path=ROOT/'evidence/local/ai/contexts'/(iid+'.json')
    row=load_incident(db,iid)
    if context_path.exists() and context_path.stat().st_size>131072:
        raise ValueError('context_snapshot_too_large')
    context=json.loads(context_path.read_text(encoding='utf-8')) if context_path.exists() else build_context(row)
    if context.get('incident_id')!=iid: raise ValueError('context_incident_mismatch')
    if context.get('incident',{}).get('rule_id')!=row['rule_id']: raise ValueError('context_rule_mismatch')
    if context.get('alert') and context['alert']['ref']!=ref('alert',row['evidence'].get('document_id')):
        raise ValueError('context_document_mismatch')
    # Refresh only incident metadata using a read-only DB query, never approvals.
    context['incident']=build_context(row)['incident']
    settings=settings_from_env(os.environ)
    mode=args.mode or settings['analysis_mode']
    audit=lambda kind,**details:_audit(iid,kind,**details)
    if args.backend=='fallback':
        report=investigate(context,None,max_turns=6,max_tools=3,deadline_seconds=90,live_query=query_indexer)
    elif mode=='agentic':
        # Legacy model-directed loop (several model calls). Ollama only.
        report=investigate(context,OllamaClient(args.model),max_turns=6,max_tools=3,deadline_seconds=90,live_query=query_indexer)
    else:
        env=dict(os.environ)
        if args.backend in ('ollama','openai'):env['AI_PROVIDER']=args.backend
        if args.backend=='ollama' and args.model:env['OLLAMA_MODEL']=args.model
        try:provider=provider_from_env(env)
        except ProviderError as exc:
            audit('analysis_failed',stage='provider_setup',code=exc.code);raise ValueError(exc.code)
        audit('analysis_started',mode='fast_two_layer',provider=provider.name,model=provider.model,
            report_detail=soc_report.resolve_detail(settings['report_detail'],provider.name),timeout_seconds=settings['timeout_seconds'])
        report=analyze_fast(context,provider,query_indexer,settings,ROOT/'evidence/local/ai/cache',
            operator_confirmations=_operator_confirmations(iid),
            broker_reader=broker_reader,acl_reader=acl_reader,incident_evidence=row['evidence'],
            topology_reader=topology_reader,flow_reader=flow_reader,health_reader=health_reader)
        lat=report.get('latency',{})
        done=report['backend']!='deterministic_fallback'
        audit('analysis_completed' if done else 'analysis_failed',backend=report['backend'],provider=report.get('provider'),
            model=report.get('model'),cache_hit=report.get('cache_hit'),fallback_reason=report.get('fallback_reason'),
            latency_ms={k:lat.get(k) for k in ('live_queries_ms','llm_ms','validation_ms','total_ms')},
            tokens={'input':lat.get('input_tokens'),'output':lat.get('output_tokens')},
            ai_fields=report.get('ai_fields'),live_wazuh_queries=report.get('live_wazuh_queries'))
    report['runtime_budget']={'deadline_seconds':90,'max_turns':6,'max_tools':3}
    report['evidence_source']=(context.get('coverage') or {}).get('history_source','provided_snapshot')
    report['analysis_created_utc']=datetime.now(timezone.utc).isoformat()
    report['context_snapshot_file_present']=context_path.exists()
    folder=ROOT/'evidence/local/ai/reports'
    folder.mkdir(parents=True,exist_ok=True)
    stem=iid+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    json_path=folder/(stem+'.json')
    md_path=folder/(stem+'.md')
    json_path.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    md_path.write_text(markdown(report),encoding='utf-8')
    print(json.dumps({'backend':report['backend'],'json_report':str(json_path),'markdown_report':str(md_path),
        'tools_called':[item['tool'] for item in report['investigation_trace']],
        'fallback_reason':report['fallback_reason'],'can_execute':False,'can_approve':False},indent=2))


if __name__=='__main__':
    main()
