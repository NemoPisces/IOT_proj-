"""Layer A: deterministic security analysis. No LLM, no network, no invented data.

Everything here is derived from the sanitized incident context and from read-only Wazuh
query results that were actually returned. Each statement carries the evidence refs it
rests on and an `origin` label so the UI can separate recorded events, verified facts
and (later) AI inference.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json

SCENARIO_TITLES = {
    '110140': 'Kịch bản 1 · Leo quyền qua Gateway', '110190': 'Kịch bản 2 · Phát lại lệnh điều khiển',
    '110200': 'Kịch bản 3 · Vô hiệu hóa đèn theo PIR', '110101': 'Truy cập MQTT trái quyền (bị ACL chặn)',
    '110170': 'Phát hiện lưu lượng kết nối bất thường đến MQTT Broker',
    '110171': 'MQTT không mã hóa'}

# What a detector can and cannot establish, stated once, in plain Vietnamese.
DETECTION_MEANING = {
    '110101': 'Broker Mosquitto từ chối một lệnh publish vào topic điều khiển được bảo vệ. Việc bị từ chối chứng minh quyền truy cập đã được kiểm soát, không chứng minh ý đồ của người gửi.',
    '110190': 'Gateway từ chối một lệnh có command_id đã dùng trước đó (lệnh lặp). Đây là cơ chế chống phát lại của Gateway; chưa cho biết lệnh đầu tiên đã được thiết bị thực thi hay chưa.',
    '110200': 'Trong phiên bảo vệ đèn tự động, ESP32 báo chế độ thủ công, có chuyển động và đầu ra đèn tắt. Đây là trạng thái do phần mềm của board báo cáo, không phải đo trực tiếp ánh sáng.',
    '110170': 'Suricata thấy số gói SYN tới broker vượt ngưỡng trong thời gian ngắn. Chưa chứng minh dịch vụ bị gián đoạn.',
    '110171': 'Suricata thấy lệnh MQTT PUBLISH không mã hóa vào vùng topic điều khiển. Chưa chứng minh broker chấp nhận hay thiết bị thực thi.'}

LEVEL_LABELS = {
    'confirmed': 'Đã xác nhận', 'not_observed': 'Chưa ghi nhận', 'denied': 'Bị từ chối',
    'not_applicable': 'Không áp dụng', 'not_verified': 'Chưa xác minh'}

EXEC_EVENTS = {'command_executed'}
FORWARD_EVENTS = {'command_forward_enqueued'}
DENY_EVENTS = {'gateway_replay_rejected', 'gateway_request_rejected', 'mqtt_publish_denied', 'command_rejected', 'command_duplicate'}


def _vn_time(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return stamp.astimezone(timezone(timedelta(hours=7))).strftime('%d/%m/%Y %H:%M:%S')
    except (ValueError, TypeError):
        return None


def _events(live):
    """Flatten the live Wazuh results into unique events (by ref)."""
    seen, result = set(), []
    for query in (live or {}).values():
        if not isinstance(query, dict):
            continue
        for event in query.get('events', []):
            if isinstance(event, dict) and event.get('ref') and event['ref'] not in seen:
                seen.add(event['ref'])
                result.append(event)
    return sorted(result, key=lambda e: e.get('timestamp') or '')


def _ladder(context, events, operator_confirmations):
    rule = context['rule']['id']
    alert = context.get('alert') or {}
    cid = alert.get('correlation_id')
    transaction = rule == '110190' or alert.get('correlation_id_origin') == 'preserved'
    scoped = [e for e in events if not (transaction and cid) or e.get('correlation_id') == cid]
    by = lambda kinds: [e for e in scoped if e.get('event_type') in kinds]
    refs = lambda items: [e['ref'] for e in items][:4]
    forward, executed, denied = by(FORWARD_EVENTS), by(EXEC_EVENTS), by(DENY_EVENTS)
    ladder = []

    def step(key, title, state, basis, evidence=None):
        ladder.append({'key': key, 'title': title, 'state': state, 'state_label': LEVEL_LABELS[state],
                       'basis': basis, 'evidence_refs': evidence or []})

    if rule in ('110170', '110171'):
        # A passive network alert says nothing about commands, the device or physical effects.
        # Listing those six levels (all "not verified") only invites the model to talk about an
        # ESP32 receiving commands, so network incidents carry no command ladder at all.
        return ladder
    if rule == '110200':
        observations = (alert.get('payload') or {}).get('observations') or []
        window = ' trong cửa sổ truy vấn quanh cảnh báo; chưa chứng minh gắn với trạng thái đèn.'
        step('requested', '1. Lệnh được yêu cầu', 'not_verified',
             'Không có bằng chứng lệnh nào gây ra trạng thái này; chỉ thấy trạng thái cuối do board báo.')
        step('accepted', '2. Broker/Gateway chấp nhận', 'confirmed' if forward else 'not_verified',
             ('Gateway chuyển tiếp lệnh' + window) if forward else 'Không gắn được với một lệnh cụ thể trong cửa sổ bằng chứng.', refs(forward))
        step('dispatched', '3. Lệnh được chuyển tới thiết bị', 'confirmed' if forward else 'not_verified',
             ('Có lệnh được chuyển tiếp tới board' + window) if forward else 'Như trên.', refs(forward))
        step('device_ack', '4. ESP32 báo đã nhận/thực thi', 'confirmed' if executed else 'not_observed',
             ('Có sự kiện command_executed từ board' + window) if executed else 'Không có command_executed trong cửa sổ truy vấn.', refs(executed))
        step('state_verified', '5. Trạng thái thiết bị được xác minh', 'confirmed' if len(observations) == 2 else 'not_observed',
             'Hai báo cáo trạng thái độc lập của board: chế độ thủ công, có chuyển động, đèn tắt (mức phần mềm).' if len(observations) == 2
             else 'Chưa có đủ hai báo cáo trạng thái.', [alert['ref']] if alert else [])
    else:
        step('requested', '1. Lệnh được yêu cầu', 'confirmed' if alert else 'not_observed',
             'Có bản ghi cảnh báo trong Wazuh.' if alert else 'Chưa có cảnh báo khớp.', [alert['ref']] if alert else [])
        if rule == '110101':
            step('accepted', '2. Broker/Gateway chấp nhận', 'denied', 'Broker ghi nhận từ chối publish theo ACL.', [alert['ref']] if alert else [])
            step('dispatched', '3. Lệnh được chuyển tới thiết bị', 'not_applicable', 'Bị chặn tại broker nên không tới thiết bị.')
            step('device_ack', '4. ESP32 báo đã nhận/thực thi', 'not_applicable', 'Không có lệnh nào đến thiết bị từ yêu cầu này.')
            step('state_verified', '5. Trạng thái thiết bị được xác minh', 'not_applicable', 'Không có thay đổi nào cần xác minh.')
        else:
            first = 'Gateway đã chuyển tiếp lệnh đầu tiên cùng command_id.' if forward else 'Không thấy lệnh được chuyển tiếp cùng command_id trong cửa sổ truy vấn.'
            step('accepted', '2. Broker/Gateway chấp nhận', 'confirmed' if forward else 'not_observed', first, refs(forward))
            if denied and rule == '110190':
                step('dispatched', '3. Lệnh được chuyển tới thiết bị', 'confirmed' if forward else 'not_observed',
                     first + ' Bản lặp bị Gateway từ chối nên không được chuyển tiếp lần hai.', refs(forward) + refs(denied))
            else:
                step('dispatched', '3. Lệnh được chuyển tới thiết bị', 'confirmed' if forward else 'not_observed', first, refs(forward))
            step('device_ack', '4. ESP32 báo đã nhận/thực thi', 'confirmed' if executed else 'not_observed',
                 'Board báo command_executed cùng command_id.' if executed else 'Không thấy command_executed cùng command_id; không thể khẳng định thiết bị đã thực thi.', refs(executed))
            step('state_verified', '5. Trạng thái thiết bị được xác minh', 'not_observed',
                 'Chưa có truy vấn xác minh trạng thái sau lệnh trong phân tích này.')
    confirmed = [c for c in operator_confirmations or [] if isinstance(c, str)]
    step('physical_effect', '6. Hiệu ứng vật lý được quan sát', 'confirmed' if confirmed else 'not_verified',
         'Người vận hành đã xác nhận bằng mắt (không phải cảm biến độc lập).' if confirmed
         else 'Chưa có xác nhận của người vận hành; trạng thái GPIO không phải bằng chứng vật lý.')
    return ladder


def _severity(context, ladder):
    rule = context['rule']['id']
    state = {s['key']: s['state'] for s in ladder}
    if rule == '110200':
        return ('medium', 'Board báo đèn không theo chính sách PIR trong phiên bảo vệ (mức phần mềm); chưa xác minh hiệu ứng vật lý hay người gây ra.')
    if state.get('device_ack') == 'confirmed':
        return ('medium', 'Có bằng chứng thiết bị đã thực thi lệnh; chưa xác minh hiệu ứng vật lý.')
    if rule == '110101':
        return ('low', 'Lệnh bị broker chặn trước khi tới thiết bị; chưa thấy thay đổi nào trên ESP32.')
    if rule == '110190':
        return ('low', 'Bản lặp bị Gateway chặn; chưa có bằng chứng thiết bị bị thực thi lặp.')
    return ('informational', 'Chưa đủ bằng chứng để đánh giá cao hơn mức quan sát.')


def _apply_investigation(ladder, inv):
    """Replace generic 110101 ladder text with what the broker log actually proves."""
    delivered = (inv.get('fields') or {}).get('device_impact', {}).get('delivered_to_gateway')
    if not delivered:
        return
    if delivered['status'] != 'CONFIRMED':
        return
    for step in ladder:
        if step['key'] == 'dispatched':
            if delivered['value']:
                step.update(state='confirmed', state_label=LEVEL_LABELS['confirmed'], basis=delivered['note'], evidence_refs=delivered['sources'])
            else:
                step.update(state='not_applicable', state_label=LEVEL_LABELS['not_applicable'], basis=delivered['note'], evidence_refs=delivered['sources'])
        elif step['key'] == 'device_ack' and not delivered['value']:
            step.update(basis='Thông điệp không được broker chuyển cho Gateway nên ESP32 không nhận được từ yêu cầu này.', evidence_refs=delivered['sources'])


def _investigation_facts(inv):
    """Recorded facts from the investigation display rows (any scenario). UNKNOWN rows are skipped."""
    out = []
    for r in inv.get('display_rows', []):
        if r['status'] == 'UNKNOWN':
            continue
        out.append({'ref': (r['sources'] or ['điều tra'])[0], 'text': '%s: %s.' % (r['label'], r['value']),
                    'origin': 'verified' if r['status'] == 'CONFIRMED' else 'inferred', 'status': r['status']})
    return out


def build_facts(context, live=None, operator_confirmations=None, investigation=None):
    """Return the deterministic Layer A analysis for one incident."""
    rule = context['rule']['id']
    incident = context['incident']
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    actor = context.get('actor_context') or {}
    events = _events(live)
    ladder = _ladder(context, events, operator_confirmations)
    if investigation:
        _apply_investigation(ladder, investigation)
    level, reason = _severity(context, ladder)
    if investigation and investigation['response_basis']['reasons'] and level == 'low':
        level, reason = 'medium', 'Dấu hiệu ACL không chặn được hoặc thăm dò lặp lại: ' + ', '.join(investigation['response_basis']['reasons']) + '.'
    refs = {'incident': incident['ref'], 'rule': context['rule']['ref']}
    if alert:
        refs['alert'] = alert['ref']
    recorded = []
    recorded.append({'ref': incident['ref'], 'text': 'Incident ghi nhận theo rule ' + rule + ' lúc ' + (_vn_time(incident['alert_time']) or '—') + ' (giờ VN).', 'origin': 'recorded'})
    if alert:
        recorded.append({'ref': alert['ref'], 'text': 'Cảnh báo Wazuh khớp với incident (loại sự kiện ' + str(alert.get('event_type')) + ').', 'origin': 'recorded'})
    if payload.get('topic'):
        recorded.append({'ref': alert.get('ref') or incident['ref'], 'text': 'Topic MQTT liên quan: ' + payload['topic'] + '.', 'origin': 'recorded'})
    if payload.get('actor_id'):
        recorded.append({'ref': alert.get('ref') or incident['ref'], 'text': 'Tài khoản broker ghi nhận: ' + payload['actor_id'] + ' (định danh lấy từ ACL, không do người gửi tự khai).', 'origin': 'verified'})
    counts = {}
    for event in events:
        counts[event.get('event_type')] = counts.get(event.get('event_type'), 0) + 1
    for event in events:
        if event.get('event_type') in EXEC_EVENTS | FORWARD_EVENTS | DENY_EVENTS:
            recorded.append({'ref': event['ref'], 'text': str(event['event_type']) + ' lúc ' + (_vn_time(event.get('timestamp')) or '—') + ' (giờ VN).', 'origin': 'recorded'})
    unverified = ['Tác động vật lý lên đèn/quạt (cần người vận hành quan sát).',
                  'Danh tính thật của người gửi lệnh và ý đồ của họ.']
    unverified += [s['title'][3:] + ': ' + s['basis'] for s in ladder if s['state'] in ('not_observed', 'not_verified') and s['key'] != 'physical_effect']
    if not context.get('network_metadata') and rule in ('110170', '110171'):
        unverified.append('Không có metadata mạng gắn với incident; địa chỉ IP Docker NAT không phải danh tính người.')
    if context['coverage'].get('history_scan_truncated'):
        unverified.append('Truy vấn lịch sử bị giới hạn dung lượng nên bằng chứng có thể chưa đầy đủ.')
    for name, query in (live or {}).items():
        if isinstance(query, dict) and query.get('truncated'):
            unverified.append('Kết quả truy vấn Wazuh bị cắt bớt; không thể khẳng định "không có sự kiện khác".')
            break
    if investigation:
        recorded += _investigation_facts(investigation)
        unverified = [u['why'] for u in investigation['unknowns']]
    result = {
        'incident': {'id': context['incident_id'], 'rule_id': rule, 'scenario': SCENARIO_TITLES.get(rule, 'Cảnh báo ' + rule),
                     'classification': context['rule']['classification'], 'status': incident['status'],
                     'alert_time_utc': incident['alert_time'], 'alert_time_vn': _vn_time(incident['alert_time'])},
        'detection_meaning': DETECTION_MEANING.get(rule, context['rule']['threshold']),
        'detection_threshold': context['rule']['threshold'],
        'components': {'target_device': context.get('target_device'),
                       'account': actor.get('actor') or payload.get('actor_id'),
                       'account_identity_basis': actor.get('identity_basis') or ('broker_username_as_clientid' if payload.get('actor_id') else None),
                       'topic': payload.get('topic'),
                       'correlation_id': alert.get('correlation_id'),
                       'correlation_id_origin': alert.get('correlation_id_origin')},
        'authorization_status': 'unknown',
        'command_ladder': ladder,
        'severity': {'level': level, 'reason': reason, 'basis': 'deterministic_rule_of_evidence'},
        'recorded_facts': recorded,
        'unverified': unverified,
        'live_event_counts': counts,
        'live_queries': [name for name, q in (live or {}).items() if isinstance(q, dict) and q.get('source') == 'wazuh_indexer_tls_verified'],
        'known_refs': sorted(set(list(refs.values()) + [e['ref'] for e in events])),
        'primary_ref': refs.get('alert'),
    }
    if investigation:
        result['investigation'] = investigation
        network = (investigation.get('fields') or {}).get('network')
        if network:
            result['network'] = network   # what the source address was verified to be (validators read this)
    result['facts_sha256'] = hashlib.sha256(json.dumps(result, sort_keys=True, ensure_ascii=True, default=str).encode()).hexdigest()
    return result


def llm_view(facts):
    """Compact, allowlisted subset sent to a language model (kept small: tokens = latency)."""
    ladder = [{'muc': s['title'], 'trang_thai': s['state_label'], 'co_so': s['basis']} for s in facts['command_ladder']]
    extra = {}
    if facts.get('investigation'):
        from .investigation import ai_view
        extra = {'dieu_tra': ai_view(facts['investigation'])}
    return {**extra, 'su_co': facts['incident']['scenario'], 'rule': facts['incident']['rule_id'],
            'thoi_gian_vn': facts['incident']['alert_time_vn'],
            'y_nghia_phat_hien': facts['detection_meaning'],
            'thanh_phan': {k: v for k, v in facts['components'].items() if v},
            'chuoi_lenh': ladder,
            'muc_nguy_hiem_da_tinh': facts['severity']['level'],
            'su_kien_da_ghi_nhan': [{'ref': f['ref'], 'noi_dung': f['text']} for f in facts['recorded_facts']][:10],
            'chua_xac_minh': facts['unverified'][:6],
            'ref_hop_le': facts['known_refs']}
