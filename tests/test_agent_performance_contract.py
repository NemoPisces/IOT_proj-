"""Quality boundaries of the bounded GPU investigation profile (offline only)."""
import sys
from pathlib import Path
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ai-agent'))
from ai_agent.agent import validate_assessment,SCENARIO_ADVICE,compact_evidence,SYSTEM
from ai_agent.ollama_client import OllamaClient,RUNTIME_OPTIONS


def answer(summary='Broker từ chối publish vào topic bảo vệ.',advice='review_acl'):
    return dict(summary=summary,suspected_causes=['Có thể client cấu hình sai quyền.'],
        uncertainty=['Chưa xác minh ý đồ.'],evidence_refs=['alert:x'],
        recommendation_codes=[advice],confidence='medium')


@pytest.mark.parametrize('summary,rule,code',[
    ('Nỗ lực đăng nhập MQTT bị từ chối.','110101','publish_login_confusion'),
    ('Đèn vi phạm chính sách P2.','110200','invented_policy_identifier'),
    ('Node-RED kích hoạt chế độ manual và motion=true.','110200','sensor_command_confusion'),
    ('MQTT bị chặn, không phải tấn công.','110101','unproven_benign_intent'),
    ('Đèn được báo OFF, vật리 chưa xác minh.','110200','non_vietnamese_script'),
    ('Đèn tắt liên tục 3 giây.','110200','light_duration_requires_measured_metrics')])
def test_rejects_unsupported_model_narratives(summary,rule,code):
    value=answer(summary,'review_light_policy' if rule=='110200' else 'review_acl')
    with pytest.raises(ValueError,match=code):
        validate_assessment(value,{'alert:x'},{'alert:x'},rule_id=rule)


def test_supported_light_proposal_is_not_mandatory_or_executable():
    assert 'restore_light_auto' in SCENARIO_ADVICE['110200']
    assert 'restore_light_auto' in SYSTEM
    value=answer('Thiết bị báo MANUAL, có chuyển động và đèn OFF.','review_history')
    assert validate_assessment(value,{'alert:x'},{'alert:x'},rule_id='110200')==value
    value['recommendation_codes']=['contain_identity']
    with pytest.raises(ValueError,match='recommendation_outside_scenario_scope'):
        validate_assessment(value,{'alert:x'},{'alert:x'},rule_id='110200')


def test_compaction_keeps_different_control_actions_and_aggregate_counts():
    events=[{'event_type':'command_executed','payload':{'action':action}}
        for action in ('set_light','set_light_mode','set_light')]
    compact=compact_evidence({'get_live_commands':{'events':events,'counts_by_event':{'command_executed':3},'total_matches':3}})['get_live_commands']
    assert len(compact['representative_events'])==2
    assert compact['counts_by_event']=={'command_executed':3}
    assert compact['total_matches']==3


def test_gpu_profile_and_real_timing_metadata(monkeypatch):
    client=OllamaClient('test-local:tiny');captured={}
    def request(method,path,data,timeout):
        captured.update(data)
        return {'message':{'role':'assistant','content':'{}'},'eval_count':5,'load_duration':12,'done_reason':'stop'}
    monkeypatch.setattr(client,'_request',request)
    client.chat([],[],format_schema={'properties':{'summary':{}}})
    assert captured['think'] is False
    assert all(captured['options'][key]==value for key,value in RUNTIME_OPTIONS.items())
    assert captured['options']['num_ctx']>=4096
    assert captured['options']['num_gpu']==99
    assert client.inference_calls[0]['eval_count']==5
    assert client.inference_calls[0]['stage']=='assessment'
