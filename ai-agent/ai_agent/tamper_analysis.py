"""Evidence-grounded advisory for host-observed application integrity changes."""
import hashlib
import json


def report(context, reason=None):
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    changed = payload.get('changed_files', [])
    finding = 'Máy quản lý đọc lại file qua USB và phát hiện chương trình ESP32 khác bản được phê duyệt.'
    evidence = [{'ref':context['incident']['ref'], 'fact':'Incident toàn vẹn chương trình của esp32-s3-01.', 'source':'validated_soar_incident'},
        {'ref':context['rule']['ref'], 'fact':context['rule']['threshold'], 'source':'versioned_rule_catalog'}]
    if alert:
        evidence.append({'ref':alert['ref'], 'fact':'USB host readback: '+json.dumps(payload, ensure_ascii=False), 'source':'wazuh_snapshot'})
    uncertainty = ['Hash khác chứng minh file thay đổi, không tự xác định người sửa hoặc ý đồ.',
        'Đây là lab được cho phép; không phải bằng chứng một cuộc xâm nhập ngoài đời.',
        'Máy quản lý/USB là gốc tin cậy của phép thử; đây không phải Secure Boot hay chứng thực phần cứng.',
        'Tác động vật lý cần người vận hành quan sát; GPIO và log không phải cảm biến phản hồi độc lập.']
    actions = ['Kiểm tra thay đổi có thuộc bản phát hành được phê duyệt không.',
        'Sau phê duyệt, cách ly tài khoản MQTT esp32-s3-01; cách ly mạng không dừng mã cục bộ.',
        'Khôi phục chương trình từ bản golden qua USB và đọc lại hash trên máy quản lý.',
        'Kiểm tra PIR–đèn và dữ liệu MQTT trước khi khôi phục ACL, đóng incident.']
    human = {'tieu_de':'SC-TAMPER-01 · Toàn vẹn chương trình ESP32', 'muc_nguy_hiem':'MEDIUM',
        'incident_id':context['incident_id'], 'thoi_gian_vn':None, 'phat_hien':finding,
        'ai_thuc_hien':{'tai_khoan':'Chưa xác định người sửa; esp32-s3-01 là thiết bị cần cách ly, không phải danh tính attacker.',
            'hanh_vi_phat_hien':'File điều khiển thay đổi: '+', '.join(changed),
            'bang_chung_tan_cong':'Hash từ USB host readback khác manifest được phê duyệt.',
            'trang_thai_uy_quyen':'Thay đổi có kiểm soát trong lab, cần đối chiếu phê duyệt bản phát hành.'},
        'thiet_bi_anh_huong':[{'muc':'Tính toàn vẹn chương trình', 'trang_thai':'Sai khác đã đo từ host'},
            {'muc':'Hiệu ứng đèn thực tế', 'trang_thai':'Cần quan sát độc lập'}],
        'nhan_dinh_ai':finding, 'hanh_dong_de_xuat':actions, 'ghi_chu':'Agent chỉ tư vấn; không phê duyệt/thực thi.'}
    codes = ['review_history','validate_measurements','request_analyst_review']
    return {'schema_version':1, 'incident_id':context['incident_id'], 'backend':'deterministic_fallback',
        'human_report':human, 'advisory_only':True, 'can_approve':False, 'can_execute':False,
        'classification':'device_application_integrity_change', 'summary':finding,
        'suspected_causes':['Thay đổi lab được kiểm soát hoặc một thay đổi chương trình chưa được phê duyệt.'],
        'severity':{'level':'medium','reasoning':'Có sai khác chương trình điều khiển; chưa chứng minh tác động vật lý độc lập.'},
        'impact':{'code_integrity_mismatch':True,'physical_effect_verified':False},
        'timeline':[], 'hypotheses':[], 'actor_context':context.get('actor_context'),
        'verified_facts':evidence, 'supporting_evidence':evidence, 'missing_evidence':[],
        'recovery_verification':actions, 'confidence':{'observation':'high' if alert else 'medium','malicious_intent':'undetermined'},
        'uncertainty':uncertainty, 'recommended_actions':[{'code':c,'text':a} for c,a in zip(codes, actions)],
        'context_sha256':hashlib.sha256(json.dumps(context,sort_keys=True,ensure_ascii=True,allow_nan=False).encode()).hexdigest(),
        'fallback_reason':reason, 'investigation_trace':[]}
