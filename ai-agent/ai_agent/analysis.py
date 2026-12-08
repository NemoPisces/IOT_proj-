"""Deterministic advisory fallback and fixed recommendations."""
from datetime import datetime, timezone, timedelta
import hashlib
import json

ACTIONS = {
 'restore_light_auto':'Đề xuất SOAR giữ chế độ đèn auto: khóa lệnh MQTT đổi đèn và khôi phục auto sau phê duyệt; chưa khóa HTTP, cần xác nhận đèn vật lý.',
 'review_light_policy':'Kiểm chứng baseline, phiên bảo vệ và hai trạng thái PIR/đèn gốc qua Wazuh.',
 'verify_replay_protection':'SOAR đối chiếu cùng command_id trong Wazuh, phân biệt enqueue, thực thi và từ chối trùng.',
 'contain_identity':'Đề xuất SOAR hạn chế danh tính MQTT đã xác minh, sau phê duyệt và kiểm tra điều kiện.',
 'collect_network_evidence':'Đối chiếu alert Suricata trong Wazuh; kiểm tra phạm vi capture và NAT.',
 'monitor':'Tiếp tục theo dõi để kiểm chứng giả thuyết, chưa đổi chính sách.',
 'review_acl':'Đối chiếu quyền topic và danh tính do broker xác thực.',
 'review_history':'Đối chiếu lịch sử thiết bị và chuỗi thời gian quanh cảnh báo.',
 'check_connectivity':'Kiểm tra nguồn điện, Wi-Fi, broker và lịch bảo trì.',
 'validate_measurements':'Đối chiếu giá trị đo và quan hệ trạng thái với nguồn độc lập.',
 'investigate_actor':'Xác minh actor từ bằng chứng đáng tin trước khi đề xuất containment.',
 'request_analyst_review':'Chuyển analyst xem bằng chứng; mọi phản ứng cần đi qua SOAR và phê duyệt.',
}
TEXT = {
 '110200':('Trong phiên bảo vệ đèn auto đã bật, thiết bị báo manual, có chuyển động và đầu ra đèn OFF; chưa xác nhận hiệu ứng vật lý hoặc ý đồ.', ['Thao tác điều khiển từ xa hoặc cục bộ làm lệch chính sách; cần đối chiếu lịch sử và phê duyệt.'],['review_light_policy','request_analyst_review']),
 '110190':('Gateway vận hành đã từ chối command_id trùng; chưa xác minh số lần thiết bị thực thi.', ['Có thể do phát lại chủ động hoặc client gửi lặp ở tầng ứng dụng.'],['verify_replay_protection','review_history','request_analyst_review']),
 '110170':('Suricata ghi nhận lượng SYN tới MQTT vượt ngưỡng; chưa chứng minh dịch vụ bị gián đoạn.', ['Kết nối dồn dập có thể do client lỗi hoặc thử nghiệm chủ động.'],['collect_network_evidence','request_analyst_review']),
 '110171':('Suricata quan sát MQTT PUBLISH vào namespace điều khiển trên kênh không mã hóa; chưa chứng minh broker chấp nhận.', ['Client có thể dùng sai listener hoặc thử truy cập topic điều khiển.'],['review_acl','collect_network_evidence','request_analyst_review']),
 '110101':('Broker đã từ chối một lần publish vào topic được bảo vệ.',
           ['Client cấu hình sai topic hoặc quyền.','Một client có thể đang thử vượt quyền.'],
           ['review_acl','review_history','request_analyst_review']),
 '110103':('Collector ghi nhận thiết bị không gửi live message trong thời hạn heartbeat.',
           ['Mất kết nối, mất nguồn hoặc bảo trì.','Tác động có chủ ý chỉ là giả thuyết cần thêm bằng chứng.'],
           ['check_connectivity','review_history','request_analyst_review']),
 '110108':('Thiết bị được ghi nhận OFFLINE; đây là quan sát về khả năng sẵn sàng.',
           ['Dừng chương trình hợp lệ, mất nguồn hoặc mất kết nối.'],
           ['check_connectivity','review_history','request_analyst_review']),
 '110104':('Telemetry vi phạm phạm vi hoặc quan hệ hợp lý đã cấu hình.',
           ['Dữ liệu mô phỏng ở chế độ lỗi, lỗi cảm biến hoặc lỗi phần mềm.','Giả mạo dữ liệu cần được chứng minh bằng nguồn bổ sung.'],
           ['validate_measurements','review_history','request_analyst_review']),
 '110107':('Command Gateway đã từ chối yêu cầu điều khiển vì vượt ngưỡng rate limit của plug-01.',
           ['Một luồng điều khiển dồn dập đã chạm ngưỡng 20 request/10 giây.','Có thể là automation hoặc bài thử hợp lệ; actor intent chưa được quy kết.'],
           ['review_history','investigate_actor','request_analyst_review']),
 '110130':('Một yêu cầu lab tới topic được bảo vệ đã được broker chấp nhận; định danh lấy từ ACL.',
           ['Một định danh lab đang dùng quyền topic request để thay đổi hành vi thiết bị.','Có thể là thử nghiệm lab hợp lệ của chính actor đó.'],
           ['review_acl','investigate_actor','request_analyst_review']),
 '110140':('Gateway lab đã chuyển tiếp một yêu cầu điều khiển đèn vượt quyền của caller (confused deputy); định danh caller lấy từ ACL topic, không từ payload.',
           ['Gateway dùng danh tính dịch vụ quyền cao nhưng kiểm quyền caller sai, nên chuyển tiếp lệnh nằm ngoài quyền gốc của tester.','Có thể là bài thử nghiệm lab có kiểm soát mô phỏng chính lỗi phân quyền này.'],
           ['review_acl','investigate_actor','request_analyst_review']),
 '110150':('Gateway lab (cấu hình yếu) đã đúc một nonce mới rồi chuyển tiếp một yêu cầu bị PHÁT LẠI; cần log thực thi liên kết để xác minh thiết bị thực hiện lại.',
           ['Một gói yêu cầu hợp lệ bị bắt và gửi lại; gateway tái sinh request_id nên thiết bị không loại được bản phát lại.','Có thể là bài thử nghiệm lab mô phỏng chính lỗ hổng chống-phát-lại ở tầng gateway.'],
           ['review_history','investigate_actor','request_analyst_review']),
}


def fallback(context, reason=None):
    if context['rule']['id'] == '110160':
        from .tamper_analysis import report
        return report(context, reason)
    rule_id = context['rule']['id']
    summary,causes,codes = TEXT[rule_id]
    uncertainty = ['Chưa đủ bằng chứng để kết luận ý đồ tấn công.',
                   'Trạng thái incident là bản ghi tại lúc đọc, không xác nhận đầu ra cơ khí hoặc quyền hiện tại.']
    if not context['alert']: uncertainty.append('Chưa có snapshot chi tiết của cảnh báo khớp incident.')
    if not context['activity']: uncertainty.append('Không có lịch sử hợp lệ trong cửa sổ thời gian được thu thập.')
    if not context['network_metadata']: uncertainty.append('Không có metadata mạng gắn với incident; không suy đoán IP từ Docker NAT.')
    if context['coverage']['history_scan_truncated']: uncertainty.append('Quét lịch sử bị giới hạn dung lượng; bằng chứng có thể chưa đầy đủ.')
    if context['coverage'].get('history_from_cached_snapshot'):
        uncertainty.append('Lịch sử lấy từ snapshot đã thu thập trước, không phải truy vấn realtime mới.')
    evidence = [{'ref':context['incident']['ref'],'fact':'Incident ghi nhận rule '+rule_id,
                 'source':'validated_soar_incident'},
                {'ref':context['rule']['ref'],'fact':context['rule']['threshold'],'source':'versioned_rule_catalog'}]
    if context['alert']:
        evidence.append({'ref':context['alert']['ref'],'fact':'Snapshot Wazuh khớp document ID; dữ liệu tối thiểu: '+
                         json.dumps(context['alert']['payload'],ensure_ascii=False,sort_keys=True),'source':'wazuh_snapshot'})
    for event in context['activity']:
        evidence.append({'ref':event['ref'],'fact':event['event_type']+' tại '+event['collected_at']+'; '+
                         json.dumps(event['payload'],ensure_ascii=False,sort_keys=True),
                         'source':'wazuh_alert_time_window_context' if context['coverage'].get('history_source')=='wazuh_indexer' else 'provided_time_window_context'})
    # Evidence-driven SOC assembly (deterministic). Severity is derived from observed
    # device-behaviour change, never from authentication or ACL acceptance alone.
    chain=context.get('attack_chain') or []
    layers={c['layer'] for c in chain}
    # The incident's own matched alert is evidence too: fold its layer in so a 110140
    # escalation (or a device execution) is still recognised when a later burst of motion
    # pushed the correlated sub-events out of the bounded history window.
    from ai_agent.context import CHAIN_LAYER
    _alert=context.get('alert') or {}
    _alert_layer=CHAIN_LAYER.get(_alert.get('event_type'))
    # Only fold in layers that are themselves hard evidence of escalation or device
    # execution; a bare broker-accept/reject or sensor alert must not inflate severity.
    if _alert_layer in ('gateway_escalation','integrity_change','device_command','recovery'):
        layers=set(layers)|{_alert_layer}
    accepted='broker_accepted' in layers; rejected='broker_rejected' in layers
    integrity='integrity_change' in layers; device_cmd='device_command' in layers
    recovered='recovery' in layers; gw_escalation='gateway_escalation' in layers
    # SC-REPLAY-01: a replayed caller request the vulnerable gateway re-minted and relayed.
    replay=(_alert.get('event_type')=='replay_attempt_detected') or any(
        c.get('event_type')=='replay_attempt_detected' for c in chain)
    actual_device_execution=any(c.get('event_type') in ('fan_command_executed','light_command_executed','light_mode_changed','light_control') for c in chain)
    if integrity or device_cmd:
        severity={'level':'medium','reasoning':'Có sự kiện thay đổi hành vi thiết bị ở mức lệnh GPIO/định tuyến (ảnh hưởng toàn vẹn/sẵn sàng); chưa nâng cao vì hiệu ứng vật lý chưa được người vận hành xác minh.'}
    elif gw_escalation:
        severity={'level':'medium','reasoning':'Gateway đã chuyển tiếp một lệnh vượt quyền của caller (lỗi phân quyền confused-deputy) — vi phạm kiểm soát truy cập; chưa thấy thiết bị thực thi trong cửa sổ bằng chứng nên chưa nâng cao hơn.'}
    elif accepted:
        severity={'level':'low','reasoning':'Yêu cầu can thiệp được broker chấp nhận nhưng chưa quan sát thay đổi hành vi thiết bị trong cửa sổ bằng chứng.'}
    elif rejected:
        severity={'level':'low','reasoning':'Có nỗ lực yêu cầu nhưng bị từ chối; chưa thấy thay đổi thiết bị.'}
    else:
        severity={'level':'informational','reasoning':'Chưa đủ bằng chứng trong cửa sổ quan sát để kết luận mức nguy hiểm.'}
    impact={'broker_accepted':accepted,'gateway_privilege_escalation':gw_escalation,
        'device_executed_command':(device_cmd or integrity) and (not replay or actual_device_execution),
        'physical_effect_verified':False,'recovery_observed':recovered,
        'note':'Log chỉ chứng minh lệnh GPIO/định tuyến đã phát (và/hoặc gateway đã chuyển tiếp vượt quyền); hiệu ứng vật lý (đèn/quạt) cần người vận hành quan sát trực tiếp.'}
    timeline=[{'ref':c['ref'],'collected_at':c['collected_at'],'event_type':c['event_type'],
        'layer':c['layer'],'physical_verification':c['physical_verification']} for c in chain]
    hypotheses=[
      {'claim':'Một định danh lab hợp lệ đang lạm dụng quyền topic request để can thiệp hành vi thiết bị.',
       'supporting':[x for x in [('Yêu cầu can thiệp được chấp nhận' if accepted else None),
                     ('Có sự kiện thay đổi integrity/lệnh thiết bị' if (integrity or device_cmd) else None)] if x] or ['Chưa có bằng chứng trực tiếp'],
       'contradicting':['Có thể là thử nghiệm hợp lệ của chính actor.','Hiệu ứng vật lý chưa được xác minh độc lập.'],
       'likelihood':'cần analyst đánh giá; không suy từ việc xác thực/ACL chấp nhận đơn thuần.'},
      {'claim':'Thử nghiệm lab hợp lệ của chính actor được cấp quyền.',
       'supporting':['Định danh là tài khoản lab có quyền trên topic request (theo ACL broker).'],
       'contradicting':[x for x in [('Hành động thuộc loại can thiệp (suppress/invert), không chỉ đọc trạng thái.' if (integrity or device_cmd or accepted) else None)] if x] or ['—'],
       'likelihood':'cần analyst đánh giá.'}]
    missing_evidence=[u for u in uncertainty if ('Chưa có' in u or 'Không có' in u)]
    recovery_verification=[
      'Phát restore_baseline qua tài khoản responder; xác nhận state light_suppressed=false và mapping_state=BASELINE.',
      'Người vận hành quan sát trực tiếp đèn/quạt hoạt động lại (physical_verification).',
      'Sau containment: kiểm tra attacker bị từ chối publish (broker log "Denied PUBLISH").']
    # Human-readable 5-section report so a non-expert understands it in 15–30s.
    try:
        when_vn=datetime.fromisoformat(str(context['incident'].get('alert_time')).replace('Z','+00:00')) \
            .astimezone(timezone(timedelta(hours=7))).strftime('%d/%m/%Y %H:%M:%S')+' (giờ VN)'
    except (ValueError,TypeError,AttributeError): when_vn=None
    device=context.get('target_device')
    action_seen=next((c['payload'].get('action') for c in chain if (c.get('payload') or {}).get('action')),None)
    req_action=next((c['payload'].get('requested_action') for c in chain if (c.get('payload') or {}).get('requested_action')),None) or (_alert.get('payload') or {}).get('requested_action')
    if replay:
        phat_hien=('Hệ thống ghi nhận một YÊU CẦU bị PHÁT LẠI (replay) trên thiết bị '+(device or 'IoT')+
                   ': cùng một request_id của caller được gửi lại, và gateway lab (cấu hình yếu) đã ĐÚC một nonce mới '
                   'rồi chuyển tiếp. Đây là dấu hiệu phát lại ở gateway; cần bằng chứng thực thi liên kết để kết luận thiết bị làm lại lệnh. '
                   'Chưa thể suy ra tác động vật lý chỉ từ sự kiện gateway.')
    elif integrity or device_cmd:
        what_effect={'suppress_light':'vô hiệu hóa đèn','invert_near_far':'đảo ánh xạ cử chỉ','set_light':'điều khiển đèn (bật/tắt) GPIO5','set_light_mode':'bật lại chế độ tự động để chuyển động (PIR) kích đèn GPIO5'}.get(action_seen or req_action,'can thiệp output thiết bị')
        phat_hien=('Hệ thống ghi nhận thay đổi hành vi liên quan đến '+what_effect+' trên thiết bị '+(device or 'IoT')
                   +(' sau khi gateway lab chuyển tiếp một yêu cầu vượt quyền của caller (confused deputy).' if gw_escalation
                     else ' sau khi một yêu cầu lab qua MQTT được broker chấp nhận.' if accepted else ' từ một yêu cầu lab qua MQTT.')
                   +' Đáng chú ý vì đây là can thiệp trực tiếp tới hành vi thiết bị, không phải chỉ đọc trạng thái.')
    elif gw_escalation:
        phat_hien=('Gateway lab đã chuyển tiếp một lệnh điều khiển đèn vượt quyền gốc của caller (physical01-tester) bằng '
                   'danh tính dịch vụ quyền cao — lỗi phân quyền confused-deputy. Chưa quan sát thiết bị thực thi trong cửa sổ bằng chứng.')
    elif accepted:
        phat_hien='Một tài khoản lab gửi yêu cầu can thiệp qua MQTT và được broker chấp nhận, nhưng chưa thấy thay đổi hành vi thiết bị trong cửa sổ bằng chứng.'
    elif rejected:
        phat_hien='Một yêu cầu can thiệp đã bị thiết bị từ chối theo chính sách; chưa thấy thay đổi hành vi.'
    else:
        phat_hien='Chưa đủ bằng chứng trong cửa sổ quan sát để mô tả rõ sự kiện; cần thu thập thêm.'
    actor_ctx=context.get('actor_context') or {}
    actor_name=actor_ctx.get('actor') or 'Chưa xác định'
    # Section 2, derived per-incident (never hardcoded), separated into three distinct
    # questions: WHAT behaviour, WHICH account is linked, and authorization status. A valid
    # MQTT/ACL identity is never used to deny attack evidence that the system has recorded.
    _act=action_seen or req_action
    _act_phrase={'set_fan':'điều khiển quạt','set_light':'điều khiển đèn',
        'set_light_mode':'đổi chế độ đèn','suppress_light':'vô hiệu hóa đèn',
        'invert_near_far':'đảo ánh xạ cử chỉ'}.get(_act,'điều khiển thiết bị')
    if replay:
        _hanh_vi='Tài khoản này có liên quan đến yêu cầu '+_act_phrase+' bị phát lại qua Gateway.'
        _bang_chung=('Hệ thống ghi nhận dấu hiệu phát lại yêu cầu'
            +(' và có sự kiện thực thi thiết bị trong cửa sổ; cần đối chiếu liên kết yêu cầu.' if actual_device_execution
              else '; chưa ghi nhận thiết bị thực thi lại trong cửa sổ quan sát.'))
    elif gw_escalation:
        _hanh_vi='Tài khoản này là caller gốc của lệnh bị Gateway chuyển tiếp vượt quyền.'
        _bang_chung=('Hệ thống ghi nhận Gateway chuyển tiếp lệnh vượt quyền của caller (confused-deputy)'
            +(' và sự kiện ESP32 thực thi lệnh.' if (integrity or device_cmd) else '.'))
    elif integrity or device_cmd:
        _hanh_vi='Tài khoản này có liên quan đến yêu cầu '+_act_phrase+' làm thay đổi hành vi thiết bị.'
        _bang_chung='Hệ thống ghi nhận sự kiện thiết bị thực thi lệnh / thay đổi hành vi.'
    elif accepted:
        _hanh_vi='Tài khoản này gửi một yêu cầu '+_act_phrase+' được broker chấp nhận.'
        _bang_chung='Hệ thống ghi nhận yêu cầu được broker chấp nhận; chưa thấy thiết bị thực thi trong cửa sổ quan sát.'
    elif rejected:
        _hanh_vi='Tài khoản này gửi một yêu cầu đã bị thiết bị từ chối.'
        _bang_chung='Hệ thống ghi nhận yêu cầu bị thiết bị từ chối theo chính sách.'
    else:
        _hanh_vi='Chưa đủ bằng chứng liên kết tài khoản với một hành vi cụ thể.'
        _bang_chung='Chưa ghi nhận bằng chứng kỹ thuật rõ ràng trong cửa sổ quan sát.'
    ai_thuc_hien={'tai_khoan':actor_name,'hanh_vi_phat_hien':_hanh_vi,
        'bang_chung_tan_cong':_bang_chung,
        'trang_thai_uy_quyen':'Chưa xác định hành động có nằm ngoài phạm vi kiểm thử được cấp phép hay không.'}
    thiet_bi=[
        {'muc':'Broker chấp nhận yêu cầu','trang_thai':'Xác nhận' if accepted else 'Chưa ghi nhận'},
        {'muc':'Gateway chuyển tiếp/chấp nhận lệnh','trang_thai':'Vượt quyền — gateway forward lệnh đèn bằng danh tính dịch vụ' if gw_escalation else 'Không áp dụng'},
        {'muc':'ESP32 ghi nhận & thực thi lệnh (mức GPIO)','trang_thai':'Ghi nhận' if (integrity or device_cmd) else 'Chưa ghi nhận'},
        {'muc':'Thiết bị thực sự đổi trạng thái','trang_thai':'Ghi nhận ở mức lệnh — chưa tách khỏi hiệu ứng vật lý' if (integrity or device_cmd) else 'Chưa ghi nhận'},
        {'muc':'Hiệu ứng vật lý (đèn/quạt) được xác minh','trang_thai':'Chưa xác minh (cần người vận hành quan sát)'},
        {'muc':'Khôi phục trạng thái ban đầu','trang_thai':'Ghi nhận khôi phục baseline (mapping); chức năng đèn cần kiểm chứng riêng' if recovered else 'Chưa đủ bằng chứng'}]
    if replay:
        nhan_dinh=('Dấu hiệu tấn công PHÁT LẠI (replay): gateway cấu hình yếu đúc lại nonce nên thiết bị không phân biệt được '
                   'gói mới với gói phát lại và thực thi lặp. Lỗ hổng nằm ở GATEWAY (không giữ nonce gốc của caller), không ở '
                   'thiết bị. Vá: giữ nguyên request_id gốc để cơ chế chống trùng + TTL của thiết bị loại được bản phát lại.')
    elif integrity or device_cmd or accepted:
        nhan_dinh=('Có dấu hiệu một tài khoản có quyền đã dùng MQTT để can thiệp hành vi thiết bị. Cần phân biệt giữa một bài '
                   'thử nghiệm lab được cấp phép và hành vi lạm dụng quyền. Chưa đủ bằng chứng để kết luận tấn công có chủ đích; '
                   'hiệu ứng vật lý chưa được xác minh độc lập.')
    elif gw_escalation:
        nhan_dinh=('Gateway đã chuyển tiếp một lệnh vượt quyền gốc của caller (lỗi phân quyền confused-deputy) — vi phạm kiểm soát '
                   'truy cập. Cần đối chiếu event thực thi của ESP32 (ngoài cửa sổ bằng chứng hiện tại) và xác minh hiệu ứng vật lý '
                   'qua người vận hành; chưa kết luận là tấn công có chủ đích.')
    else:
        nhan_dinh='Chưa đủ bằng chứng trong cửa sổ quan sát để đưa ra nhận định chắc chắn; cần thu thập thêm bằng chứng trước khi kết luận.'
    if rule_id=='110140':
        hanh_dong=['Đối chiếu caller gốc (actor_origin) với quyền được cấp: xác nhận tester không có quyền điều khiển đèn.',
            'Kiểm tra gateway: vì sao lệnh đèn được chuyển tiếp bằng danh tính dịch vụ (lỗi kiểm quyền caller).',
            'Đối chiếu correlation_id giữa event gateway và event thực thi của ESP32; xác minh đèn thực tế (quan sát).',
            'Nếu xác định vượt quyền: đề xuất containment physical01-tester qua SOAR và yêu cầu phê duyệt.']
    elif rule_id=='110130':
        hanh_dong=['Kiểm tra yêu cầu có thuộc phiên lab được phê duyệt không.',
            'Đối chiếu lệnh với trạng thái thực tế trên ESP32 (log so với thiết bị).',
            'Xác minh thiết bị đã khôi phục chức năng (đặc biệt đèn), không chỉ dựa vào khôi phục mapping.',
            'Nếu xác định trái phép: đề xuất containment qua SOAR và yêu cầu phê duyệt.']
    elif rule_id=='110150':
        hanh_dong=['Đối chiếu số lần thiết bị thực thi (fan_command_executed) với số request gốc hợp lệ — phát hiện tái thực thi do replay.',
            'VÁ gateway: GIỮ NGUYÊN request_id của caller (không đúc nonce mới) để cơ chế chống trùng của thiết bị loại bản phát lại.',
            'Xác nhận thiết bị vẫn bật chống phát lại (dedup request_id + TTL ngắn + ràng boot/session).',
            'Nếu xác định lạm dụng: đề xuất containment physical01-tester qua SOAR và yêu cầu phê duyệt.']
    else:
        hanh_dong=[ACTIONS[code] for code in codes][:4]
    human_report={'tieu_de':'PHÂN TÍCH SỰ CỐ IoT','muc_nguy_hiem':severity['level'].upper(),
        'incident_id':context['incident_id'],'thoi_gian_vn':when_vn,
        'phat_hien':phat_hien,'ai_thuc_hien':ai_thuc_hien,'thiet_bi_anh_huong':thiet_bi,
        'nhan_dinh_ai':nhan_dinh,'hanh_dong_de_xuat':hanh_dong,
        'ghi_chu':'AI chỉ đề xuất. Mọi hành động chặn và khôi phục phải được phê duyệt.'}
    return {'schema_version':1,'incident_id':context['incident_id'],'backend':'deterministic_fallback',
        'human_report':human_report,
        'advisory_only':True,'can_approve':False,'can_execute':False,
        'classification':context['rule']['classification'],'summary':summary,'suspected_causes':causes,
        'severity':severity,'impact':impact,'timeline':timeline,'hypotheses':hypotheses,
        'actor_context':context.get('actor_context'),'verified_facts':evidence,
        'missing_evidence':missing_evidence,'recovery_verification':recovery_verification,
        'supporting_evidence':evidence,'confidence':{'observation':'high' if context['alert'] else 'medium',
          'malicious_intent':'undetermined','basis':'Rule và bằng chứng, không phải xác suất thống kê đã hiệu chuẩn.'},
        'uncertainty':uncertainty,'recommended_actions':[{'code':code,'text':ACTIONS[code]} for code in codes],
        'context_sha256':hashlib.sha256(json.dumps(context,sort_keys=True,ensure_ascii=True,allow_nan=False).encode()).hexdigest(),
        'fallback_reason':reason,'investigation_trace':[]}
