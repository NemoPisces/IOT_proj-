"""Run a local advisory agent over an existing, minimized incident snapshot."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'ai-agent'))
from ai_agent.agent import investigate
from ai_agent.analysis import ACTIONS
from ai_agent.context import build_context, load_incident, valid_incident_id, ref
from ai_agent.ollama_client import OllamaClient


def escape_markdown(value):
    return re.sub(r'([\\`*_{}\[\]()<>#])',r'\\\1',str(value))


def markdown(report):
    lines=['# Phân tích incident '+report['incident_id'],'',
        'Chỉ tư vấn. Không có quyền phê duyệt hoặc thực thi.','',
        '**Chế độ:** '+report['backend'],'','## Nhận định xác định từ rule','',report['summary'],'',
        '## Bằng chứng','']
    lines += ['- '+item['ref']+': '+escape_markdown(item['fact']) for item in report['supporting_evidence']]
    lines += ['','## Điểm chưa chắc chắn','']+[ '- '+escape_markdown(x) for x in report['uncertainty']]
    lines += ['','## Đề xuất cho analyst','']+['- '+escape_markdown(a['text']) for a in report['recommended_actions']]
    model=report.get('model_assessment')
    if model:
        lines += ['','## Giả thuyết và đề xuất của mô hình local','',
                  'Tóm tắt sự kiện ở trên được giữ theo rule; mô hình không được viết lại sự kiện đã xác nhận.',
                  '','Nguyên nhân nghi ngờ:']+['- '+escape_markdown(x) for x in model['suspected_causes']]
        lines += ['','Chưa chắc chắn:']+['- '+escape_markdown(x) for x in model['uncertainty']]
        lines += ['','Đề xuất của mô hình:']+['- '+escape_markdown(ACTIONS[code]) for code in model['recommendation_codes']]
        lines += ['','Tham chiếu: '+', '.join(model['evidence_refs']),
                  '','Độ tự tin tự đánh giá: '+model['confidence']+'; không phải xác suất đã hiệu chuẩn.']
    else:
        lines += ['','Lý do dùng fallback: '+str(report['fallback_reason'])]
    lines += ['','## Công cụ điều tra đã gọi','']+[
        '- Lượt '+str(item['turn'])+': '+item['tool'] for item in report['investigation_trace']]
    return '\n'.join(lines)+'\n'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('incident',nargs='?')
    parser.add_argument('--list',action='store_true')
    parser.add_argument('--backend',choices=['auto','ollama','fallback'],default='auto')
    parser.add_argument('--model',default='qwen3:1.7b')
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
    client=None if args.backend=='fallback' else OllamaClient(args.model)
    report=investigate(context,client)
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
