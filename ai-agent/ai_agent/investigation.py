"""Evidence correlation for blocked-publish incidents (rule 110101).

Builds a structured investigation record from three trusted inputs and nothing else:
  1. the Wazuh alert (what the Collector recorded),
  2. the raw Mosquitto log session, located by the alert's `broker_file_id`+`broker_offset`
     (exact log position, verified byte-for-byte via the line hash; never by timestamp),
  3. the identity's current ACL directives.
Every field carries a status:
  CONFIRMED  a trusted record states it directly
  INFERRED   follows from confirmed facts plus a stated rule, or from absence of events
  UNKNOWN    no trusted record; `unknowns` says which layer lost it and what would fix it

No value is ever invented. The package stays free of subprocess/os: callers inject readers.
"""
import re

from collector.brokerlog import PUBACK_REASONS, classify_address, mqtt_topic_matches

CONFIRMED, INFERRED, UNKNOWN = 'CONFIRMED', 'INFERRED', 'UNKNOWN'
SCHEMA_VERSION = 1
CONTAIN_DENIAL_THRESHOLD = 10     # repeated denials by one identity that justify a containment proposal
CONTAIN_TOPIC_THRESHOLD = 3       # distinct protected topics probed by one identity


def field(value, status, sources=None, note=None):
    return {'value': value, 'status': status, 'sources': sources or [], 'note': note}


def unknown(why, cause=None):
    return {'value': None, 'status': UNKNOWN, 'sources': [], 'note': why, 'cause': cause}


def acl_review(lines, topic):
    """Does any directive of this identity grant write on `topic`? Pure computation on the ACL text."""
    grants, denies, matching = [], [], []
    for line in lines or []:
        parts = line.split()
        if len(parts) >= 3 and parts[0] == 'topic' and parts[1] in ('write', 'readwrite'):
            grants.append(parts[2])
            if mqtt_topic_matches(parts[2], topic):
                matching.append(line.strip())
        elif len(parts) >= 3 and parts[0] == 'topic' and parts[1] == 'deny':
            denies.append(parts[2])
    return {'identity_directives': [l.strip() for l in lines or []], 'write_grants': grants, 'matching_grants': matching,
            'explicit_denies': denies, 'grants_access': bool(matching)}


SCENARIO_TITLES = {'110140': 'Kịch bản 1 · Leo quyền qua Gateway (confused deputy)', '110190': 'Kịch bản 2 · Phát lại lệnh điều khiển',
                   '110200': 'Kịch bản 3 · Vô hiệu hóa đèn theo PIR', '110101': 'Truy cập MQTT trái quyền (bị ACL chặn)',
                   '110130': 'Yêu cầu lab trên topic được bảo vệ', '110150': 'Phát lại qua Gateway lỗ hổng',
                   '110170': 'Phát hiện lưu lượng kết nối bất thường đến MQTT Broker', '110171': 'MQTT không mã hóa vào vùng điều khiển'}


def build_investigation(context, live_events=None, broker=None, acl_lines=None, incident_evidence=None,
                        operator_confirmations=None, extras=None):
    """Dispatch to the scenario-specific builder. Every builder returns the same shape:
    rule_id, scenario, fields, display_rows, evidence_references, timeline, correlation,
    unknowns, response_basis, authorization_status, summary_vi, ai_view."""
    rule = context['rule']['id']
    if rule == '110101':
        return _acl_denial(context, live_events, broker, acl_lines, incident_evidence, operator_confirmations)
    if rule == '110190':
        return _replay(context, live_events, incident_evidence, operator_confirmations)
    if rule == '110200':
        return _light(context, incident_evidence, operator_confirmations)
    if rule == '110150':
        return _replay_gateway(context, live_events, incident_evidence, operator_confirmations)
    if rule in ('110140', '110130'):
        return _gateway_chain(context, live_events, incident_evidence, operator_confirmations)
    if rule in ('110170', '110171'):
        return _network(context, live_events, incident_evidence, operator_confirmations, extras)
    return None


def _acl_denial(context, live_events=None, broker=None, acl_lines=None, incident_evidence=None,
                operator_confirmations=None):
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    pos = alert.get('broker') or {}
    iid = context['incident_id']
    refs, unknowns, wazuh_ref, line_ref = [], [], None, None
    ev = incident_evidence or {}
    if ev.get('document_id'):
        wazuh_ref = 'wazuh:' + str(ev['document_id'])
        refs.append({'id': wazuh_ref, 'type': 'wazuh_alert', 'description': 'Cảnh báo rule 110101 trong Wazuh Indexer',
                     'location': {'index': ev.get('index'), 'document_id': ev['document_id']}, 'source_line_sha256': pos.get('raw_sha256'),
                     'time': alert.get('timestamp')})
    session = broker if (isinstance(broker, dict) and broker.get('available')) else None
    target = (session or {}).get('target') or {}
    if session:
        line_ref = 'broker:%s:%s' % (pos.get('file_id'), pos.get('offset'))
        refs.append({'id': line_ref, 'type': 'mosquitto_log_line', 'description': 'Dòng "Denied PUBLISH" gốc trong broker.log',
                     'location': {'file_id': pos.get('file_id'), 'offset': pos.get('offset'), 'file': session.get('source_file')},
                     'sha256': target.get('line_sha256'), 'time': target.get('ts')})
    sref = [r for r in (wazuh_ref,) if r]
    bref = [line_ref] if line_ref else []
    both = sref + bref
    sess = (session or {}).get('session') or {}

    # ---- correlation: how the alert was tied to the broker line
    matches_hash = bool(session and pos.get('raw_sha256') and pos['raw_sha256'] == target.get('line_sha256'))
    topic_match = bool(session and payload.get('topic') and payload['topic'] == target.get('topic'))
    client_match = bool(session and payload.get('actor_id') and payload['actor_id'] == target.get('client_id'))
    correlation = {'method': 'wazuh.broker_file_id + broker_offset -> exact broker.log line; session resolved by client id and log order',
                   'timestamp_proximity_used': False, 'broker_log_available': bool(session),
                   'line_hash_identical_to_wazuh_raw_sha256': matches_hash, 'topic_matches_wazuh': topic_match,
                   'client_matches_wazuh': client_match,
                   'unavailable_reason': None if session else (broker or {}).get('reason') or 'broker_position_not_in_alert'}
    if session and not (matches_hash and topic_match and client_match):
        session = None  # an unverified link is not evidence
        sess, target, bref, both = {}, {}, [], sref
        correlation['rejected'] = 'broker_line_does_not_match_alert'

    # ---- source IP (direct) and original source
    ip = sess.get('ip') or payload.get('source_ip')
    if ip:
        kind = classify_address(ip)
        port = sess.get('port') or payload.get('source_port')
        listener = sess.get('listener_port') or payload.get('listener_port')
        direct = field({'ip': ip, 'port': port, 'listener_port': listener, 'address_kind': kind}, CONFIRMED,
                       bref if sess.get('ip') else sref,
                       'Địa chỉ ngang hàng broker nhìn thấy trực tiếp ở tầng TCP.' +
                       (' Đây là gateway của mạng Docker (NAT), không phải máy gửi.' if kind == 'docker_bridge_gateway' else ''))
        if kind == 'docker_bridge_gateway':
            original = unknown('Docker chuyển tiếp cổng nên broker chỉ thấy địa chỉ gateway; không có log ở tầng host.', 'docker_nat_hides_origin')
        elif kind in ('private_lan', 'public'):
            original = field(ip, INFERRED, bref, 'Không thấy dấu hiệu NAT/proxy ở broker nhưng không loại trừ được.')
        else:
            original = unknown('Địa chỉ loopback: chỉ là máy chạy broker.', 'loopback')
    else:
        direct = unknown('Không có IP nguồn: Collector không ghi trường này và log Mosquitto gốc không đọc được (%s).' %
                         correlation['unavailable_reason'], 'collector_drops_fields')
        original = unknown('Chưa có IP trực tiếp nên không đánh giá được nguồn gốc.', 'collector_drops_fields')
    source_ip = {'direct_at_broker': direct, 'original_sender': original}

    # ---- identity
    wazuh_user = payload.get('actor_id')
    username = sess.get('username') or sess.get('client_id') or wazuh_user
    if wazuh_user and sess.get('username') and wazuh_user != sess['username']:
        username_f = unknown('Wazuh và log Mosquitto cho hai tên khác nhau.', 'conflicting_sources')
    elif username:
        username_f = field(username, CONFIRMED, both if sess else sref, 'Tên đăng nhập do broker xác thực (không phải do client tự khai).')
    else:
        username_f = unknown('Không có tên đăng nhập trong bằng chứng.', 'missing')
    client_id = {
        'broker_assigned': (field(sess['client_id'], CONFIRMED, bref, 'Broker gán client id = tên đăng nhập (cấu hình use_username_as_clientid).')
                            if sess.get('client_id') else (field(wazuh_user, CONFIRMED, sref, 'Wazuh ghi identity_basis=broker_username_as_clientid.') if wazuh_user
                                                         else unknown('Không có.', 'missing'))),
        'client_supplied': unknown('Broker ghi đè client id bằng tên đăng nhập và không ghi client id do máy khách tự đặt.', 'broker_overrides_client_id')}

    # ---- action
    denied = (session or {}).get('denied_in_session') or []
    if session:
        action = field({'connect': {'protocol': sess.get('protocol'), 'clean_start': sess.get('clean_start'), 'keepalive_seconds': sess.get('keepalive'),
                                    'listener_port': sess.get('listener_port'), 'connack': 'rc 0 (chấp nhận đăng nhập)' if any(
                                        t['kind'] == 'connack' and t.get('rc') == 0 for t in session['timeline']) else 'không rõ'},
                        'publish': {'count_in_session': len(denied), 'this_incident': {'mid': target.get('mid'), 'qos': target.get('qos'), 'retain': target.get('retain')}},
                        'subscribe': {'count': len(session['subscribes'])}}, CONFIRMED, bref,
                       'Từ log Mosquitto của đúng phiên kết nối.' + ('' if session['complete'] else ' Phiên chưa kết thúc trong cửa sổ log nên "không có SUBSCRIBE" chỉ là suy luận.'))
    else:
        value = {'publish': 'PUBLISH bị từ chối (loại sự kiện mqtt_publish_denied)'}
        note = 'Chỉ biết hành động PUBLISH từ loại sự kiện; CONNECT/SUBSCRIBE không có trong dữ liệu.'
        if payload.get('mqtt_protocol'):
            value['session'] = {k: payload.get(k) for k in ('mqtt_protocol', 'keepalive', 'clean_start', 'listener_port', 'session_started_at') if payload.get(k) is not None}
            value['this_incident'] = {k: payload.get(k) for k in ('mid', 'qos', 'retain') if payload.get(k) is not None}
            note = 'Trường phiên do Collector ghi vào cảnh báo từ log Mosquitto. Số lượng PUBLISH/SUBSCRIBE trong phiên không có trong cảnh báo này.'
        action = field(value, CONFIRMED, sref, note)

    # ---- topic, payload
    topic = target.get('topic') or payload.get('topic')
    target_topic = field(topic, CONFIRMED, both if session else sref, 'Khớp giữa Wazuh và log Mosquitto.' if topic_match else None) if topic else unknown('Không có topic.', 'missing')
    device = None
    if topic and (m := re.fullmatch(r'lab/requests/[A-Za-z0-9_-]+/([A-Za-z0-9-]+)', topic)):
        device = m.group(1)
    target_device = field(device, INFERRED, sref, 'Suy từ cấu trúc topic yêu cầu điều khiển; không có bằng chứng về lệnh cụ thể.') if device else unknown('Topic không theo mẫu yêu cầu thiết bị.', 'topic_pattern')
    payload_summary = {
        'size_bytes': (field(target['bytes'], CONFIRMED, bref, 'Mosquitto ghi kích thước thông điệp.') if target.get('bytes') is not None else
                       field(payload['payload_bytes'], CONFIRMED, sref, 'Collector ghi kích thước từ log Mosquitto vào cảnh báo.') if payload.get('payload_bytes') is not None else
                       unknown('Không có kích thước.', 'collector_drops_fields')),
        'qos': (field(target['qos'], CONFIRMED, bref) if target.get('qos') is not None else
                field(payload['qos'], CONFIRMED, sref, 'Collector ghi từ log Mosquitto vào cảnh báo.') if payload.get('qos') is not None else
                unknown('Không có.', 'collector_drops_fields')),
        'content': unknown('Mosquitto không ghi nội dung thông điệp; kết nối dùng TLS nên Suricata không đọc được; thông điệp bị từ chối nên không tới Gateway/Collector.', 'payload_not_logged'),
        'control_intent': field('Yêu cầu điều khiển gửi tới %s qua Gateway' % device, INFERRED, sref, 'Chỉ suy ra từ tên topic. Không biết lệnh cụ thể (quạt/đèn/chế độ).') if device else unknown('Không có.', 'payload_not_logged')}

    # ---- ACL
    acl = acl_review(acl_lines, topic) if (acl_lines is not None and topic) else None
    puback = next((d['puback_rc'] for d in denied if d['offset'] == target.get('offset')), None) if target else None
    acl_decision = {
        'result': field('DENIED', CONFIRMED, both, 'Wazuh rule 110101 + dòng "Denied PUBLISH"' + (' + PUBACK rc %s' % puback if puback is not None else '') + '.'),
        'puback': field({'rc': puback, 'meaning': PUBACK_REASONS.get(str(puback), 'không rõ')}, CONFIRMED, bref) if puback is not None else unknown('Không có dòng PUBACK.', 'broker_log_unavailable'),
        'rule': (field({'identity_directives': acl['identity_directives'], 'matching_grants': acl['matching_grants']}, INFERRED, [],
                       'ACL HIỆN TẠI của tài khoản; không có quy tắc nào cho phép ghi vào topic này nên mặc định từ chối. Chưa chứng minh ACL không đổi từ lúc sự kiện xảy ra.')
                 if acl and not acl['grants_access'] else
                 field({'identity_directives': acl['identity_directives'], 'matching_grants': acl['matching_grants']}, INFERRED, [],
                       'ACL hiện tại CÓ quy tắc khớp topic: cần xem lại, có thể ACL đã đổi hoặc đọc sai.') if acl else
                 unknown('Chưa đọc được ACL của tài khoản.', 'acl_not_provided'))}

    # ---- device impact
    delivered = (session or {}).get('delivered_target_topic') or []
    window = (sess.get('connected_at'), sess.get('closed_at'))
    in_session = lambda e: bool(window[0] and window[1] and window[0] <= (e.get('timestamp') or '')[:19] + 'Z' <= window[1])
    live = live_events or []
    forwarded = [e for e in live if e.get('event_type') == 'command_forward_enqueued' and in_session(e)]
    executed = [e for e in live if e.get('event_type') == 'command_executed' and in_session(e)]
    complete = bool(session and session['complete'])
    device_impact = {
        'delivered_to_gateway': (field(bool(delivered), CONFIRMED, bref, ('Có %d lần broker chuyển thông điệp tới client khác: ACL KHÔNG chặn.' % len(delivered)) if delivered else
                                       'Không có dòng "Sending PUBLISH" cho topic này trong cả phiên (log đầy đủ).' if complete else 'Phiên chưa kết thúc trong cửa sổ log.')
                                 if session else unknown('Không đọc được log broker.', 'broker_log_unavailable')),
        'gateway_forwarded_during_session': (field(bool(forwarded), INFERRED, [e.get('ref') for e in forwarded][:3],
                                                   'Truy vấn Wazuh trong khoảng thời gian của phiên; không có mã chung với lệnh bị từ chối nên không gắn được với yêu cầu này.')
                                             if window[0] and window[1] else unknown('Chưa biết khoảng thời gian của phiên.', 'session_unknown')),
        'esp32_executed_during_session': (field(bool(executed), INFERRED, [e.get('ref') for e in executed][:3],
                                                'Không thấy command_executed trong khoảng thời gian của phiên (vắng mặt không phải bằng chứng tuyệt đối).' if not executed else
                                                'Có command_executed trong phiên nhưng không gắn được với yêu cầu bị từ chối.')
                                          if window[0] and window[1] else unknown('Chưa biết khoảng thời gian của phiên.', 'session_unknown')),
        'esp32_received_this_request': (field(False, INFERRED, bref, 'ESP32 chỉ nhận lệnh do Gateway phát ở topic lab/devices/…/commands; yêu cầu này không được broker chuyển cho Gateway.')
                                        if session and not delivered and complete else unknown('Không đủ bằng chứng.', 'broker_log_unavailable')),
        'physical_effect': (field('Người vận hành đã xác nhận', CONFIRMED, [], 'Xác nhận bằng mắt.') if operator_confirmations else
                            unknown('Chưa có người quan sát; trạng thái GPIO không phải bằng chứng vật lý.', 'needs_human_observation'))}

    # ---- timeline (only recorded events)
    LABEL = {'connect': 'Đăng nhập (kết nối MQTT mới)', 'connack': 'Broker chấp nhận đăng nhập', 'denied_publish': 'PUBLISH bị broker từ chối theo ACL',
             'puback': 'Broker trả PUBACK', 'disconnect_req': 'Client gửi DISCONNECT', 'disconnect': 'Phiên kết thúc', 'subscribe': 'SUBSCRIBE'}
    timeline = []
    for t in (session or {}).get('timeline', []):
        detail = {k: t[k] for k in ('mid', 'rc', 'topic', 'bytes', 'qos') if k in t}
        timeline.append({'time': t['ts'], 'event': LABEL.get(t['kind'], t['kind']), 'detail': detail, 'source': 'broker:%s:%s' % (pos.get('file_id'), t['offset']),
                         'is_this_incident': t['offset'] == target.get('offset')})
    if alert.get('timestamp'):
        timeline.append({'time': alert['timestamp'], 'event': 'Wazuh lập cảnh báo rule 110101', 'detail': {}, 'source': wazuh_ref, 'is_this_incident': True})

    # ---- response basis (no containment proposal without a reason)
    reasons = []
    if delivered:
        reasons.append('acl_did_not_block_request_reached_other_client')
    if acl and acl['grants_access']:
        reasons.append('acl_currently_grants_access_to_denied_topic')
    if len(denied) >= CONTAIN_DENIAL_THRESHOLD:
        reasons.append('repeated_denials_in_session')
    if len({d['topic'] for d in denied}) >= CONTAIN_TOPIC_THRESHOLD:
        reasons.append('probing_multiple_protected_topics')
    blocked = bool(session and complete and not delivered)
    response_basis = {'acl_blocked_request': blocked if session else None, 'denied_publishes_in_session': len(denied) if session else None,
                      'distinct_denied_topics': len({d['topic'] for d in denied}) if session else None,
                      'contain_identity_justified': bool(reasons), 'reasons': reasons,
                      'thresholds': {'denials': CONTAIN_DENIAL_THRESHOLD, 'distinct_topics': CONTAIN_TOPIC_THRESHOLD},
                      'note': 'ACL đã chặn thành công và không có dấu hiệu leo thang: không đề xuất hạn chế thêm.' if blocked and not reasons else None}

    # ---- unknowns with the layer that lost the data and the fix
    for name, f in (('source_ip.direct_at_broker', direct), ('source_ip.original_sender', original), ('client_id.client_supplied', client_id['client_supplied']),
                    ('payload_summary.content', payload_summary['content']), ('device_impact.physical_effect', device_impact['physical_effect'])):
        if f['status'] == UNKNOWN:
            unknowns.append({'field': name, 'why': f['note'], 'cause': f.get('cause'), 'fix': FIXES.get(f.get('cause'))})
    for name in ('delivered_to_gateway', 'esp32_received_this_request'):
        if device_impact[name]['status'] == UNKNOWN:
            unknowns.append({'field': 'device_impact.' + name, 'why': device_impact[name]['note'], 'cause': device_impact[name].get('cause'), 'fix': FIXES.get(device_impact[name].get('cause'))})

    timeline.sort(key=lambda t: t['time'])  # stable: events of the same second keep log order
    result = {'schema_version': SCHEMA_VERSION, 'incident_id': iid, 'rule_id': context['rule']['id'],
              'fields': {'source_ip': source_ip, 'username': username_f, 'client_id': client_id, 'action': action, 'target_topic': target_topic,
                         'target_device': target_device, 'payload_summary': payload_summary, 'acl_decision': acl_decision, 'device_impact': device_impact},
              'evidence_references': refs, 'timeline': timeline, 'correlation': correlation, 'unknowns': unknowns,
              'response_basis': response_basis, 'authorization_status': field('Chưa xác định', UNKNOWN, [], 'Cần đối chiếu với phiên kiểm thử được cấp phép.')}
    result['scenario'] = SCENARIO_TITLES['110101']
    result['summary_vi'] = summarize(result)
    result['ai_view'] = _view_110101(result)
    result['display_rows'] = _rows_110101(result)
    return result


FIXES = {
    'docker_nat_hides_origin': 'Ghi IP thật ở lớp host (ví dụ chụp kết nối cổng 8883 trên Windows) hoặc chạy broker không qua NAT. Cần phê duyệt vì đổi hạ tầng/ghi log mới.',
    'broker_overrides_client_id': 'Không khuyến nghị tắt use_username_as_clientid (làm yếu ràng buộc ACL theo client). Phía attacker có client id trong log của họ nhưng đó không phải bằng chứng đáng tin.',
    'payload_not_logged': 'Mosquitto không có tùy chọn ghi payload. Cần plugin hoặc proxy MQTT ghi payload: ảnh hưởng quyền riêng tư và dung lượng, cần phê duyệt.',
    'needs_human_observation': 'Người vận hành quan sát thiết bị rồi xác nhận qua SOAR.',
    'collector_drops_fields': 'Collector phải phát trường phiên (đã sửa trong mã, chờ triển khai) hoặc đọc log Mosquitto gốc.',
    'topology_unverified': 'Chạy đối chiếu docker network của broker (SOAR đọc được, chỉ đọc) để biết địa chỉ nguồn có phải gateway NAT hay không.',
    'suricata_flow_log_unavailable': 'Đọc eve.json của Suricata cho cửa sổ quanh cảnh báo; nếu đã xoay vòng thì chỉ còn alert, không còn số kết nối.',
    'suricata_threshold_only': 'Cần capture gói (pcap) hoặc eve.json flow để đếm chính xác; alert Suricata chỉ báo đạt ngưỡng.',
    'network_layer_has_no_identity': 'Đối chiếu log broker theo thời điểm là không đủ tin cậy; cần ghi IP thật ở lớp host hoặc chạy broker không qua NAT.',
    'availability_not_measured': 'Chạy kiểm tra khả dụng (collect_network_evidence ghi health snapshot) ngay sau đợt; đo trước/sau mới kết luận được.',
    'network_metadata_missing': 'Alert Suricata cần mang src_ip/dest_ip; kiểm tra decoder Wazuh cho eve.json.',
    'broker_log_unavailable': 'Log broker đã xoay vòng hoặc không đọc được; Collector mới sẽ lưu trường phiên vào Wazuh để không phụ thuộc vào log gốc.'}


def summarize(inv):
    """Plain-Vietnamese who/what/from/to/reaction/impact sentence built only from the fields above."""
    f = inv['fields']
    user = f['username']['value'] or 'một tài khoản chưa xác định'
    ip = f['source_ip']['direct_at_broker']
    where = ''
    if ip['status'] == CONFIRMED:
        v = ip['value']
        where = ' từ địa chỉ %s:%s mà broker nhìn thấy trực tiếp' % (v['ip'], v['port']) if v.get('port') else ' từ địa chỉ %s mà broker nhìn thấy trực tiếp' % v['ip']
        if v['address_kind'] == 'docker_bridge_gateway':
            where += ' (gateway mạng Docker, không phải máy gửi)'
    act = f['action']['value']
    n = (act.get('publish') or {}).get('count_in_session') if isinstance(act.get('publish'), dict) else None
    n = n if isinstance(n, int) else None
    size = f['payload_summary']['size_bytes']['value']
    topic = f['target_topic']['value']
    parts = ['Tài khoản %s đăng nhập vào broker%s' % (user, where)]
    parts.append('rồi gửi %s PUBLISH%s tới topic %s' % ('%d lệnh' % n if n else 'lệnh', ' (%d byte mỗi lệnh)' % size if size else '', topic))
    code = f['acl_decision']['puback']['value']
    verdict = 'Broker từ chối' + (' (PUBACK %s, %s)' % (code['rc'], code['meaning']) if code and code.get('rc') is not None else '')
    rule = f['acl_decision']['rule']
    if rule['status'] != UNKNOWN and not rule['value']['matching_grants']:
        grants = ', '.join(d.replace('topic write ', '') for d in rule['value']['identity_directives']) or 'không có'
        verdict += ' vì ACL của tài khoản chỉ cho ghi vào: %s' % grants
    di = f['device_impact']['delivered_to_gateway']
    tail = 'Không có dòng log nào cho thấy lệnh được chuyển cho Gateway hay ESP32.' if di['status'] == CONFIRMED and di['value'] is False else \
        'Broker ĐÃ chuyển thông điệp cho client khác: ACL không chặn.' if di['status'] == CONFIRMED else 'Chưa xác minh được lệnh có tới thiết bị hay không.'
    missing = [m for m, k in (('nội dung thông điệp', 'payload_summary.content'), ('IP máy gửi gốc', 'source_ip.original_sender'),
                              ('client id do máy gửi tự đặt', 'client_id.client_supplied'), ('tác động vật lý', 'device_impact.physical_effect'))
               if any(u['field'] == k for u in inv['unknowns'])]
    sentences = [' '.join(parts), verdict, tail.rstrip('.')]
    if missing:
        sentences.append('Chưa biết: ' + ', '.join(missing))
    return '. '.join(sentences) + '.'


def ai_view(inv):
    """Short tagged strings for the model. Each builder precomputes inv['ai_view']."""
    return inv.get('ai_view') or {}


def _view_110101(inv):
    """Short Vietnamese strings, each tagged with its status, for the language model.
    The model may only assert CONFIRMED items; INFERRED must be hedged; UNKNOWN must be called unknown."""
    f = inv['fields']
    tag = lambda fl: '[%s]' % fl['status']
    ip = f['source_ip']['direct_at_broker']
    orig = f['source_ip']['original_sender']
    act = f['action']
    topic, size = f['target_topic'], f['payload_summary']['size_bytes']
    code = f['acl_decision']['puback']
    rule = f['acl_decision']['rule']
    delivered = f['device_impact']['delivered_to_gateway']
    view = {
        'tai_khoan': '%s %s' % (f['username']['value'], tag(f['username'])),
        'dia_chi_broker_thay_truc_tiep': ('%s:%s (%s) %s' % (ip['value']['ip'], ip['value']['port'], 'gateway mạng Docker, KHÔNG phải máy gửi' if ip['value']['address_kind'] == 'docker_bridge_gateway' else ip['value']['address_kind'], tag(ip))
                                          if ip['status'] != 'UNKNOWN' else 'chưa biết [UNKNOWN]'),
        'ip_may_gui_goc': '%s %s' % (orig['value'] or 'chưa biết', tag(orig)),
        'client_id_broker_gan': '%s %s' % (f['client_id']['broker_assigned']['value'], tag(f['client_id']['broker_assigned'])),
        'client_id_may_gui_tu_dat': 'chưa biết [UNKNOWN]',
        'hanh_dong': ('%s; %d PUBLISH; %d SUBSCRIBE %s' % (act['value']['connect']['protocol'], act['value']['publish']['count_in_session'], act['value']['subscribe']['count'], tag(act))
                      if isinstance(act['value'].get('connect'), dict) else 'PUBLISH bị từ chối %s' % tag(act)),
        'topic_dich': '%s %s' % (topic['value'], tag(topic)),
        'payload': '%s byte; nội dung chưa biết [UNKNOWN]' % size['value'] if size['value'] is not None else 'chưa biết [UNKNOWN]',
        'ket_qua_acl': 'broker TỪ CHỐI %s %s' % ('(PUBACK %s %s)' % (code['value']['rc'], code['value']['meaning']) if code['value'] else '', tag(f['acl_decision']['result'])),
        'quy_tac_acl': ('không có quy tắc cho phép ghi vào topic này (ACL hiện tại) [INFERRED]' if rule['status'] != 'UNKNOWN' and not rule['value']['matching_grants'] else 'chưa rõ [UNKNOWN]'),
        'thong_diep_toi_gateway': ('KHÔNG %s' % tag(delivered) if delivered['status'] == 'CONFIRMED' and not delivered['value'] else 'CÓ %s' % tag(delivered) if delivered['status'] == 'CONFIRMED' else 'chưa biết [UNKNOWN]'),
        'tac_dong_vat_ly': 'chưa biết [UNKNOWN]',
        'can_co_phan_ung_them': 'không: ACL đã chặn, chưa có dấu hiệu leo thang' if inv['response_basis']['acl_blocked_request'] and not inv['response_basis']['reasons'] else 'xem xét: %s' % ', '.join(inv['response_basis']['reasons']) if inv['response_basis']['reasons'] else 'chưa rõ'}
    return view



# ============================ generic row model (all scenarios) ============================
# A display row is what the UI shows and what Layer A / the model read:
#   {label, value (string for UI), status, sources, note, cause}
def row(label, value, status, sources=None, note=None, cause=None):
    return {'label': label, 'value': value, 'status': status, 'sources': sources or [], 'note': note, 'cause': cause}


def _slug(label):
    import unicodedata
    s = unicodedata.normalize('NFKD', label).encode('ascii', 'ignore').decode().lower()
    return '_'.join(''.join(c if c.isalnum() else ' ' for c in s).split())[:40]


def _view_from_rows(rows):
    return {_slug(r['label']): '%s [%s]' % (r['value'], r['status']) for r in rows}


def _unknowns_from_rows(rows):
    return [{'field': _slug(r['label']), 'why': r['note'] or r['label'], 'cause': r.get('cause'),
             'fix': FIXES.get(r.get('cause'))} for r in rows if r['status'] == UNKNOWN]


def _finalize(context, rule, rows, refs, timeline, correlation, response_basis, summary):
    timeline = sorted(timeline, key=lambda t: t.get('time') or '')
    return {'schema_version': SCHEMA_VERSION, 'incident_id': context['incident_id'], 'rule_id': rule,
            'scenario': SCENARIO_TITLES.get(rule, 'Cảnh báo ' + rule), 'fields': {}, 'display_rows': rows,
            'evidence_references': refs, 'timeline': timeline, 'correlation': correlation,
            'unknowns': _unknowns_from_rows(rows), 'response_basis': response_basis,
            'authorization_status': field('Chưa xác định', UNKNOWN, [], 'Cần đối chiếu với phiên kiểm thử được cấp phép.'),
            'summary_vi': summary, 'ai_view': _view_from_rows(rows)}


def operator_confirmed(inv):
    pe = inv.get('fields', {}).get('device_impact', {}).get('physical_effect')
    return bool(pe and pe['status'] == CONFIRMED)


def _rows_110101(inv):
    """Ordered display rows for the ACL-denial scenario, from its structured fields."""
    f = inv['fields']
    ip, orig = f['source_ip']['direct_at_broker'], f['source_ip']['original_sender']
    act = f['action']['value']
    conn = act.get('connect') if isinstance(act, dict) else None
    sess = act.get('session') if isinstance(act, dict) else None
    size = f['payload_summary']['size_bytes']
    rl = f['acl_decision']['rule']
    pb = f['acl_decision']['puback']
    d = f['device_impact']['delivered_to_gateway']

    def handong_note():
        c = conn or sess
        if not c:
            return None
        proto = c.get('protocol') or c.get('mqtt_protocol')
        keep = c.get('keepalive_seconds') if conn else c.get('keepalive')
        return '%s · keepalive %s giây' % (proto, keep)

    def nguyennhan():
        if rl['status'] == UNKNOWN:
            return 'Chưa đọc được ACL của tài khoản'
        if not rl['value']['matching_grants']:
            grants = ', '.join(x.replace('topic write ', '') for x in rl['value']['identity_directives']) or 'không có topic nào'
            return 'Không có quyền ghi vào topic này. Tài khoản chỉ được ghi: ' + grants
        return 'ACL hiện tại có quy tắc khớp topic — cần xem lại'

    def toigateway():
        if d['status'] != CONFIRMED:
            return 'Chưa xác minh'
        return 'Không — broker không chuyển thông điệp cho Gateway' if d['value'] is False else 'CÓ — broker đã chuyển cho client khác'

    rows = [
        row('IP nguồn (broker thấy trực tiếp)', ('%s:%s' % (ip['value']['ip'], ip['value']['port'])) if ip['value'] else 'Chưa biết', ip['status'], ip['sources'],
            'Đây là gateway mạng Docker (NAT), không phải máy gửi.' if (ip['value'] and ip['value']['address_kind'] == 'docker_bridge_gateway') else ip['note'], ip.get('cause')),
        row('IP máy gửi gốc', orig['value'] or 'Chưa biết', orig['status'], orig['sources'], orig['note'], orig.get('cause')),
        row('Tài khoản', f['username']['value'] or 'Chưa biết', f['username']['status'], f['username']['sources'], f['username']['note']),
        row('Client ID (broker gán)', f['client_id']['broker_assigned']['value'] or 'Chưa biết', f['client_id']['broker_assigned']['status'], f['client_id']['broker_assigned']['sources'],
            'Client ID máy gửi tự đặt: chưa biết, broker không ghi lại.'),
        row('Hành động', ('%d lần PUBLISH trong phiên' % act['publish']['count_in_session']) if conn else 'PUBLISH', f['action']['status'], f['action']['sources'], handong_note()),
        row('Topic mục tiêu', f['target_topic']['value'] or 'Chưa biết', f['target_topic']['status'], f['target_topic']['sources']),
        row('Nội dung lệnh', ('%s byte · nội dung chưa biết' % size['value']) if size['value'] is not None else 'Chưa biết', f['payload_summary']['content']['status'], size['sources'],
            'Mosquitto không ghi nội dung thông điệp.', 'payload_not_logged'),
        row('Kết quả ACL', 'DENIED' + (' · PUBACK %s (%s)' % (pb['value']['rc'], pb['value']['meaning']) if pb['value'] else ''), f['acl_decision']['result']['status'], f['acl_decision']['result']['sources']),
        row('Nguyên nhân', nguyennhan(), rl['status'], rl['sources'], 'Theo ACL hiện tại của broker.', rl.get('cause')),
        row('Lệnh có tới ESP32', toigateway(), d['status'], d['sources'],
            'Tác động vật lý: ' + ('đã xác nhận' if operator_confirmed(inv) else 'chưa biết (cần người quan sát)'), d.get('cause')),
    ]
    return rows


def _physical_row(operator_confirmations):
    if operator_confirmations:
        return row('Tác động vật lý (đèn/quạt thật)', 'Người vận hành đã xác nhận', CONFIRMED, [], 'Xác nhận bằng mắt, không phải cảm biến độc lập.')
    return row('Tác động vật lý (đèn/quạt thật)', 'Chưa biết', UNKNOWN, [], 'Chưa có người quan sát; trạng thái GPIO không phải bằng chứng vật lý.', 'needs_human_observation')


def _wazuh_ref(incident_evidence, rule):
    ev = incident_evidence or {}
    if not ev.get('document_id'):
        return None, []
    ref_id = 'wazuh:' + str(ev['document_id'])
    return ref_id, [{'id': ref_id, 'type': 'wazuh_alert', 'description': 'Cảnh báo rule ' + rule + ' trong Wazuh Indexer',
                     'location': {'index': ev.get('index'), 'document_id': ev['document_id']}}]


def _live_by_cid(live_events, cid, event_types):
    return [e for e in (live_events or []) if e.get('event_type') in event_types and (not cid or e.get('correlation_id') == cid)]


# ---------------------------------- SC02: replay (110190) ----------------------------------
def _replay(context, live_events, incident_evidence, operator_confirmations):
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    cid = alert.get('correlation_id')
    wref, refs = _wazuh_ref(incident_evidence, '110190')
    sref = [wref] if wref else []
    actor = payload.get('actor_id') or 'node-red'
    forwards = _live_by_cid(live_events, cid, {'command_forward_enqueued'})
    executed = _live_by_cid(live_events, cid, {'command_executed'})
    eref = lambda evs: [e.get('ref') for e in evs if e.get('ref')][:3]
    rows = [
        row('Tài khoản dịch vụ', actor, CONFIRMED, sref, 'Danh tính do broker xác thực qua topic ACL yêu cầu (node-red là tài khoản dịch vụ, không phải người).'),
        row('Mã lệnh (command_id)', cid or 'Chưa biết', CONFIRMED if cid else UNKNOWN, sref, 'Dùng để nối lần gửi đầu với lần phát lại.'),
        row('Bản lặp bị Gateway từ chối', 'Có — rule 110190 (gateway_replay_rejected)', CONFIRMED, sref, 'Gateway thấy command_id đã dùng nên từ chối chuyển tiếp lần hai.'),
        row('Lệnh đầu được Gateway chuyển tiếp', 'Có' if forwards else 'Chưa thấy trong cửa sổ truy vấn', CONFIRMED if forwards else INFERRED, eref(forwards) or sref,
            None if forwards else 'Không thấy command_forward_enqueued cùng command_id; lệnh gốc có thể ngoài cửa sổ truy vấn.', None if forwards else 'outside_query_window'),
        row('Số lần ESP32 thực thi', str(len(executed)) if executed else 'Không thấy', CONFIRMED if executed else INFERRED, eref(executed),
            'Đếm command_executed cùng command_id trong cửa sổ truy vấn.'),
        row('Thiết bị thực thi lặp', 'Không — chống phát lại hoạt động' if len(executed) <= 1 else 'Có %d lần — cần xem lại' % len(executed), INFERRED, eref(executed),
            'Lần đầu là lệnh hợp lệ được phép thực thi; bản lặp bị chặn ở Gateway, và ESP32 còn một lớp chống trùng nữa.'),
        _physical_row(operator_confirmations),
    ]
    timeline = []
    for e in sorted(forwards + executed, key=lambda e: e.get('timestamp') or ''):
        timeline.append({'time': e.get('timestamp'), 'event': {'command_forward_enqueued': 'Gateway chuyển tiếp lệnh', 'command_executed': 'ESP32 thực thi lệnh'}.get(e.get('event_type'), e.get('event_type')),
                         'detail': {'command_id': cid}, 'source': e.get('ref'), 'is_this_incident': False})
    if alert.get('timestamp'):
        timeline.append({'time': alert['timestamp'], 'event': 'Gateway từ chối bản lặp (Wazuh 110190)', 'detail': {}, 'source': wref, 'is_this_incident': True})
    correlation = {'method': 'nối theo command_id (correlation_id) giữa Gateway và thiết bị; không ghép theo thời gian',
                   'timestamp_proximity_used': False, 'broker_log_available': False, 'correlation_id': cid,
                   'forwards_found': len(forwards), 'executions_found': len(executed), 'unavailable_reason': None if cid else 'missing_correlation_id'}
    response_basis = {'acl_blocked_request': None, 'contain_identity_justified': False,
                      'reasons': [], 'note': 'Không khóa tài khoản dịch vụ node-red: nó là danh tính hợp lệ của hệ thống, khóa sẽ làm hỏng điều khiển thật. Chỉ kiểm chứng chống phát lại (đọc).'}
    summary = ('Tài khoản dịch vụ %s gửi lại một lệnh đã dùng (command_id %s). ' % (actor, (cid or '?')[:12]) +
               'Gateway nhận ra command_id trùng và từ chối chuyển tiếp lần hai (rule 110190). ' +
               ('Lệnh gốc được chuyển tiếp và thiết bị thực thi %d lần; ' % len(executed) if executed else 'Chưa thấy lệnh gốc hoặc lần thực thi trong cửa sổ truy vấn; ') +
               'bản phát lại không được thực thi lại. ' + ('Người vận hành đã xác nhận tác động vật lý.' if operator_confirmations else 'Chưa biết tác động vật lý.'))
    return _finalize(context, '110190', rows, refs, timeline, correlation, response_basis, summary)


# ----------------------------- SC03: light / PIR policy (110200) ---------------------------
def _light(context, incident_evidence, operator_confirmations):
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    wref, refs = _wazuh_ref(incident_evidence, '110200')
    sref = [wref] if wref else []
    baseline = payload.get('baseline') or {}
    obs = payload.get('observations') or []
    span = payload.get('observed_span_seconds')
    policy = payload.get('policy_id')

    def obs_str(o):
        return 'chế độ %s · chuyển động %s · đèn %s' % (o.get('light_mode'), 'có' if o.get('motion') else 'không', 'TẮT' if o.get('light') is False else 'bật')

    have = len(obs) == 2
    rows = [
        row('Thiết bị', payload.get('device_id') or context.get('target_device') or 'esp32-s3-01', CONFIRMED, sref),
        row('Chế độ nền (baseline)', baseline.get('light_mode') or 'Chưa biết', CONFIRMED if baseline.get('light_mode') else UNKNOWN, sref, 'Trước khi vi phạm, đèn ở chế độ tự động (AUTO).'),
        row('Quan sát 1', obs_str(obs[0]) if have else 'Chưa biết', CONFIRMED if have else UNKNOWN, sref),
        row('Quan sát 2', obs_str(obs[1]) if have else 'Chưa biết', CONFIRMED if have else UNKNOWN, sref),
        row('Khoảng cách hai quan sát', ('%.1f giây' % span) if isinstance(span, (int, float)) else 'Chưa biết', CONFIRMED if isinstance(span, (int, float)) else UNKNOWN, sref, 'Tính từ timestamp gốc; không phải thời gian PIR liên tục HIGH.'),
        row('Phiên bảo vệ (policy_id)', policy or 'Chưa biết', CONFIRMED if policy else UNKNOWN, sref),
        row('Phát hiện', 'MANUAL + có chuyển động + đèn TẮT (mức phần mềm)', CONFIRMED if have else UNKNOWN, sref, 'Trạng thái do board báo (GPIO), không phải đo ánh sáng đèn.'),
        row('Người gây ra / ý đồ', 'Chưa biết', UNKNOWN, [], 'actor_verified=false: không gắn được với một lệnh hay danh tính cụ thể.', 'actor_not_bound'),
        _physical_row(operator_confirmations),
    ]
    timeline = []
    if alert.get('timestamp'):
        timeline.append({'time': alert['timestamp'], 'event': 'SOAR lập cảnh báo vi phạm chính sách đèn (Wazuh 110200)', 'detail': {}, 'source': wref, 'is_this_incident': True})
    correlation = {'method': 'bằng chứng từ chính cảnh báo do SOAR sinh (baseline + hai quan sát cùng boot_id trong phiên đã arm)',
                   'timestamp_proximity_used': False, 'broker_log_available': False, 'observations': len(obs), 'unavailable_reason': None if have else 'observations_missing'}
    response_basis = {'acl_blocked_request': None, 'contain_identity_justified': False, 'reasons': [],
                      'note': 'Không hạn chế danh tính (chưa xác định được actor). Khôi phục đèn AUTO là hành động thay đổi, cần đề xuất hợp lệ và người vận hành phê duyệt.'}
    summary = ('Trong phiên bảo vệ đèn AUTO, thiết bị %s báo chế độ MANUAL, có chuyển động và đầu ra đèn TẮT ở %s quan sát%s. ' % (
               payload.get('device_id') or 'esp32-s3-01', 'hai' if have else 'một số', (' cách nhau %.1f giây' % span) if isinstance(span, (int, float)) else '') +
               'Đây là trạng thái do phần mềm board báo, không phải đo ánh sáng. ' +
               ('Người vận hành đã xác nhận đèn bị giữ tắt.' if operator_confirmations else 'Chưa có người quan sát xác nhận tác động vật lý.') +
               ' Chưa xác định được người gây ra.')
    return _finalize(context, '110200', rows, refs, timeline, correlation, response_basis, summary)


# -------------------- SC-PHYSICAL-01: gateway privilege escalation (110140) ----------------
GATEWAY_CALLER_RIGHTS = {'physical01-tester': 'chỉ set_fan (điều khiển quạt)'}


def _gateway_chain(context, live_events, incident_evidence, operator_confirmations):
    rule = context['rule']['id']
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    actor_ctx = context.get('actor_context') or {}
    wref, refs = _wazuh_ref(incident_evidence, rule)
    sref = [wref] if wref else []
    cid = alert.get('correlation_id')
    origin = payload.get('actor_origin') or actor_ctx.get('actor')
    svc = payload.get('forwarded_service_identity')
    requested = payload.get('requested_action')
    mode = payload.get('gateway_mode')
    executed = _live_by_cid(live_events, cid, {'light_command_executed', 'command_executed', 'light_mode_changed'})
    eref = [e.get('ref') for e in executed if e.get('ref')][:3]
    is_escalation = rule == '110140'
    rows = [
        row('Caller gốc (actor_origin)', origin or 'Chưa biết', CONFIRMED if origin else UNKNOWN, sref, 'Định danh lấy từ topic ACL của broker, không từ payload tự khai.'),
        row('Quyền gốc của caller', GATEWAY_CALLER_RIGHTS.get(origin, 'Chưa rõ'), CONFIRMED if origin in GATEWAY_CALLER_RIGHTS else UNKNOWN, [], 'Theo chính sách phân quyền của gateway (ALLOWED_ACTIONS).'),
        row('Dịch vụ chuyển tiếp', svc or 'Chưa biết', CONFIRMED if svc else UNKNOWN, sref, 'Gateway dùng danh tính dịch vụ quyền cao của mình để chuyển tiếp.'),
        row('Hành động được yêu cầu', requested or 'Chưa biết', CONFIRMED if requested else UNKNOWN, sref),
        row('Chế độ gateway', mode or 'Chưa biết', CONFIRMED if mode else UNKNOWN, sref, 'fixture = bỏ kiểm quyền caller (lỗ hổng); safe = chặn.'),
        row('Có phải vượt quyền', 'Có — gateway chuyển tiếp lệnh ngoài quyền caller (confused deputy)' if is_escalation else 'Yêu cầu được chấp nhận trên topic bảo vệ', CONFIRMED, sref,
            'Loại sự kiện gateway_privilege_escalation_forwarded (rule 110140).' if is_escalation else None),
        row('ESP32 thực thi lệnh đèn', 'Có' if executed else 'Không thấy trong cửa sổ truy vấn', CONFIRMED if executed else INFERRED, eref,
            'Có light_command_executed cùng correlation_id.' if executed else 'Chưa thấy lệnh thực thi; có thể ngoài cửa sổ truy vấn hoặc board chưa arm.', None if executed else 'outside_query_window'),
        row('Mã liên kết (correlation_id)', cid or 'Chưa biết', CONFIRMED if cid else UNKNOWN, sref),
        _physical_row(operator_confirmations),
    ]
    timeline = []
    for e in sorted(executed, key=lambda e: e.get('timestamp') or ''):
        timeline.append({'time': e.get('timestamp'), 'event': 'ESP32 thực thi lệnh đèn (GPIO5)', 'detail': {'correlation_id': cid}, 'source': e.get('ref'), 'is_this_incident': False})
    if alert.get('timestamp'):
        timeline.append({'time': alert['timestamp'], 'event': 'Gateway chuyển tiếp lệnh vượt quyền (Wazuh ' + rule + ')', 'detail': {}, 'source': wref, 'is_this_incident': True})
    correlation = {'method': 'bằng chứng từ cảnh báo gateway (actor_origin, dịch vụ chuyển tiếp) + nối command tới thiết bị theo correlation_id',
                   'timestamp_proximity_used': False, 'broker_log_available': False, 'correlation_id': cid,
                   'executions_found': len(executed), 'unavailable_reason': None if payload else 'alert_payload_unavailable'}
    justified = bool(origin and origin != 'node-red' and is_escalation)
    response_basis = {'acl_blocked_request': False, 'contain_identity_justified': justified,
                      'reasons': ['gateway_forwarded_over_privileged_request'] if justified else [],
                      'note': ('Mục tiêu hạn chế là caller gốc %s (không phải gateway). Cần người vận hành phê duyệt và vá gateway (bật kiểm quyền caller).' % origin) if justified else 'Chưa đủ bằng chứng để hạn chế danh tính.'}
    summary = ('Caller %s theo quyền gốc chỉ được điều khiển quạt, nhưng ' % (origin or 'chưa xác định') +
               'gateway lab (%s) đã dùng danh tính dịch vụ %s chuyển tiếp một yêu cầu %s vượt quyền tới thiết bị (confused deputy, rule %s). ' % (
                   mode or 'chế độ chưa rõ', svc or 'chưa rõ', requested or 'đèn', rule) +
               ('Thiết bị thực thi lệnh đèn (có bằng chứng command_executed cùng mã liên kết). ' if executed else 'Chưa thấy bằng chứng thiết bị thực thi trong cửa sổ truy vấn. ') +
               ('Người vận hành đã xác nhận đèn đổi trạng thái.' if operator_confirmations else 'Tác động vật lý trên đèn: chưa biết, cần người quan sát.'))
    return _finalize(context, rule, rows, refs, timeline, correlation, response_basis, summary)


# -------------------- SC-REPLAY-01: replay via vulnerable gateway (110150) -----------------
def _replay_gateway(context, live_events, incident_evidence, operator_confirmations):
    alert = context.get('alert') or {}
    payload = alert.get('payload') or {}
    actor_ctx = context.get('actor_context') or {}
    wref, refs = _wazuh_ref(incident_evidence, '110150')
    sref = [wref] if wref else []
    cid = alert.get('correlation_id') or payload.get('original_request_id')
    origin = payload.get('actor_origin') or actor_ctx.get('actor')
    svc = payload.get('forwarded_service_identity')
    guard = payload.get('gateway_replay_guard')              # 'off' = vulnerable, 'on' = patched
    fresh = payload.get('forwarded_as_fresh_nonce')          # True = device re-executed
    # The device re-execution is proven by a fan_command_executed carrying the (re-minted) id.
    executed = _live_by_cid(live_events, cid, {'fan_command_executed', 'command_executed', 'light_command_executed'})
    eref = [e.get('ref') for e in executed if e.get('ref')][:3]

    def guard_val():
        if guard == 'off':
            return 'off — đúc nonce mới mỗi lần (lỗ hổng)'
        if guard == 'on':
            return 'on — giữ nonce gốc (đã vá)'
        return 'Chưa biết'

    def result_val():
        if fresh is True:
            return 'THÀNH CÔNG — thiết bị thực thi lại gói phát lại'
        if fresh is False:
            return 'BỊ CHẶN — thiết bị loại gói phát lại (duplicate)'
        return 'Chưa biết'

    rows = [
        row('Caller gốc (actor_origin)', origin or 'Chưa biết', CONFIRMED if origin else UNKNOWN, sref, 'Định danh lấy từ topic ACL của broker (đây là danh tính kẻ tấn công, không phải tài khoản dịch vụ).'),
        row('Dịch vụ chuyển tiếp', svc or 'Chưa biết', CONFIRMED if svc else UNKNOWN, sref, 'Gateway lab trung gian.'),
        row('Gói bị phát lại (original_request_id)', cid or 'Chưa biết', CONFIRMED if cid else UNKNOWN, sref, 'Chính là nonce của gói lệnh hợp lệ ban đầu bị bắt và gửi lại.'),
        row('Chế độ chống phát lại của Gateway', guard_val(), CONFIRMED if guard else UNKNOWN, sref, 'Lỗ hổng nằm ở Gateway, không ở thiết bị.'),
        row('Gateway đúc nonce mới', 'Có' if fresh is True else 'Không' if fresh is False else 'Chưa biết', CONFIRMED if fresh is not None else UNKNOWN, sref,
            'Khi đúc nonce mới, thiết bị tưởng là lệnh tươi và thực thi lại.'),
        row('Kết quả phát lại', result_val(), CONFIRMED if fresh is not None else UNKNOWN, sref),
        row('ESP32 thực thi lại lệnh', 'Có' if executed else 'Không thấy trong cửa sổ truy vấn', CONFIRMED if executed else INFERRED, eref,
            'Có sự kiện thực thi cùng mã liên kết.' if executed else 'Chưa thấy sự kiện thực thi; có thể ngoài cửa sổ truy vấn hoặc board chưa arm.', None if executed else 'outside_query_window'),
        row('Cách attacker lấy được gói', 'Qua endpoint chẩn đoán /diag/replay-capture bị lộ', INFERRED, [], 'Theo thiết kế kịch bản; việc gọi HTTP này nằm ngoài SIEM nên không có bản ghi Wazuh.', 'http_exfil_out_of_band'),
        _physical_row(operator_confirmations),
    ]
    timeline = []
    for e in sorted(executed, key=lambda e: e.get('timestamp') or ''):
        timeline.append({'time': e.get('timestamp'), 'event': 'ESP32 thực thi lại lệnh quạt', 'detail': {'correlation_id': cid}, 'source': e.get('ref'), 'is_this_incident': False})
    if alert.get('timestamp'):
        timeline.append({'time': alert['timestamp'], 'event': 'Gateway relay gói phát lại (Wazuh 110150)', 'detail': {}, 'source': wref, 'is_this_incident': True})
    correlation = {'method': 'nối theo original_request_id (nonce gốc của caller) giữa Gateway và thiết bị; không ghép theo thời gian',
                   'timestamp_proximity_used': False, 'broker_log_available': False, 'correlation_id': cid,
                   'executions_found': len(executed), 'unavailable_reason': None if payload else 'alert_payload_unavailable'}
    succeeded = fresh is True
    justified = bool(origin and origin != 'node-red')
    reasons = (['replay_re_executed_on_device'] if succeeded else []) + (['attacker_identity_bound_by_broker_acl'] if justified else [])
    response_basis = {'acl_blocked_request': False, 'contain_identity_justified': justified,
                      'reasons': reasons,
                      'note': ('Bản vá đúng là bắt Gateway GIỮ nonce gốc (guard on) — thiết bị vốn đã chống trùng + TTL nên sẽ loại gói phát lại. '
                               + ('Có thể hạn chế danh tính kẻ tấn công %s qua SOAR sau phê duyệt.' % origin if justified else ''))}
    summary = ('Một lệnh quạt HỢP LỆ (nonce %s) của %s bị bắt và phát lại. ' % ((cid or '?')[:12], origin or 'caller') +
               ('Gateway lỗ hổng (guard off) đúc nonce mới nên thiết bị thực thi LẠI — quạt bật lại dù không có lệnh mới (rule 110150). ' if succeeded else
                'Gateway giữ nonce gốc (guard on) nên thiết bị loại gói phát lại — không thực thi lại. ' if fresh is False else
                'Chưa rõ gateway có đúc nonce mới hay không. ') +
               ('Có bằng chứng thiết bị thực thi lại. ' if executed else 'Chưa thấy bằng chứng thực thi lại trong cửa sổ truy vấn. ') +
               'Lỗ hổng ở Gateway (tái sinh nonce), không ở thiết bị. ' +
               ('Người vận hành đã xác nhận tác động vật lý.' if operator_confirmations else 'Tác động vật lý trên quạt: chưa biết, cần người quan sát.'))
    return _finalize(context, '110150', rows, refs, timeline, correlation, response_basis, summary)


# ------------- SC-NET-01: dồn dập kết nối MQTT (110170) / MQTT không mã hóa (110171) -------------
NETWORK_SIGNATURES = {
    '110170': {'sid': 2000001, 'name': 'MQTT SYN burst',
               'threshold': '≥ 20 gói TCP SYN trong 5 giây từ một nguồn tới cổng MQTT 1883/8883',
               'event': 'Suricata thấy dồn dập kết nối tới broker MQTT (rule 110170)'},
    '110171': {'sid': 2000002, 'name': 'Plaintext MQTT command namespace',
               'threshold': 'MQTT PUBLISH vào vùng topic lab/devices/*/commands trên cổng 1883 không mã hóa',
               'event': 'Suricata thấy lệnh MQTT không mã hóa vào vùng topic điều khiển (rule 110171)'},
}
NETWORK_HEALTH_EVENTS = {'device_timeout', 'device_offline'}
SCAN_PORTS = 10          # distinct destination ports from one source that look like a port scan
BURST_FLOWS = 20         # the detector's own threshold; below it a burst is not established


def classify_source(src, topology):
    """What the source address is, and whether that was verified against the real Docker topology.
    Returns (kind, detail, verified). kind: docker_gateway | docker_member | outside_docker | lan | unknown."""
    import ipaddress
    if not src:
        return ('unknown', None, False)
    try:
        address = ipaddress.ip_address(src)
    except ValueError:
        return ('unknown', None, False)
    if topology:
        for net in topology:
            if net.get('gateway') == src:
                return ('docker_gateway', net, True)
        for net in topology:
            try:
                if net.get('subnet') and address in ipaddress.ip_network(net['subnet'], strict=False):
                    return ('docker_member', net, True)
            except ValueError:
                continue
        return ('outside_docker', None, True)
    # No topology available: the shape of the address is only a hint, never a verified fact.
    shape = classify_address(src)
    return ('docker_gateway' if shape == 'docker_bridge_gateway' else 'lan' if shape in ('private_lan', 'public') else 'unknown', None, False)


def _source_texts(kind, detail, verified):
    net = (detail or {}).get('network') or 'Docker'
    if verified and kind == 'docker_gateway':
        return ('Cổng gateway của mạng Docker %s (đã đối chiếu docker network)' % net,
                'Đây là địa chỉ NAT của Docker, không phải máy gửi thật.')
    if verified and kind == 'docker_member':
        return ('Địa chỉ trong mạng Docker %s (container hoặc host nội bộ)' % net, 'Chưa biết cụ thể là máy nào.')
    if verified and kind == 'outside_docker':
        return ('Ngoài mạng Docker của broker', 'Địa chỉ do Suricata ghi; chưa gắn được với một tài khoản MQTT.')
    if kind == 'docker_gateway':
        return ('Có dạng gateway Docker nhưng chưa đối chiếu topology', 'Chưa kết luận đây là NAT; cần đối chiếu docker network.')
    return ('Chưa phân loại được', 'Địa chỉ do Suricata ghi; không phải danh tính.')


def _traffic_shape(flows):
    """Describe the observed traffic only. Never intent, never DoS."""
    if not flows or not flows.get('available'):
        return None
    ports, count = flows.get('dest_ports') or [], flows.get('flows') or 0
    if len(ports) >= SCAN_PORTS:
        return ('port_scan_like', 'Kết nối tới %d cổng đích khác nhau — giống quét cổng.' % len(ports))
    if count >= BURST_FLOWS and len(ports) <= 3:
        return ('syn_burst', 'Nhiều kết nối liên tiếp tới cùng cổng MQTT — dạng dồn kết nối (SYN burst).')
    return ('inconclusive', 'Chưa đủ dữ liệu để phân biệt SYN burst, quét cổng hay lưu lượng bình thường.')


def _network(context, live_events, incident_evidence, operator_confirmations, extras=None):
    extras = extras or {}
    rule = context['rule']['id']
    spec = NETWORK_SIGNATURES[rule]
    alert = context.get('alert') or {}
    meta = context.get('network_metadata') or {}
    wref, refs = _wazuh_ref(incident_evidence, rule)
    sref = [wref] if wref else []
    src, dst, dest_port = meta.get('src_ip'), meta.get('dest_ip'), meta.get('dest_port')
    # normalize_hit() already rejected any alert whose Suricata signature_id/location did not match,
    # so a context carrying this event_type proves the signature without trusting free text.
    sid = spec['sid'] if alert.get('event_type') in ('network_connection_burst', 'plaintext_command_observed') else None
    topology, flows, health = extras.get('topology'), extras.get('flows'), extras.get('health')
    kind, detail, verified = classify_source(src, topology)
    kind_text, kind_note = _source_texts(kind, detail, verified)
    shape = _traffic_shape(flows)
    timeouts = [e for e in (live_events or []) if e.get('event_type') in NETWORK_HEALTH_EVENTS]
    tref = [e.get('ref') for e in timeouts if e.get('ref')][:3]
    broker = next((h for h in (health or []) if 'mosquitto' in str(h.get('service'))), None)
    unhealthy = bool(broker and (not broker.get('running') or broker.get('health') not in ('healthy', 'not_configured') or (broker.get('restart_count') or 0) > 0))
    is_nat = kind == 'docker_gateway'

    rows = [
        row('Chữ ký Suricata', ('sid %s · %s' % (sid, spec['name'])) if sid == spec['sid'] else 'Chưa biết',
            CONFIRMED if sid == spec['sid'] else UNKNOWN, sref, 'Chữ ký đã được kiểm tra khớp nguồn /sensor/eve.json.'),
        row('Ngưỡng phát hiện', spec['threshold'], CONFIRMED, sref, 'Alert chỉ xác nhận đạt ngưỡng.'),
        row('IP nguồn (Suricata thấy)', src or 'Chưa biết', CONFIRMED if src else UNKNOWN, sref, kind_note if src else 'Cảnh báo không mang IP nguồn.',
            None if src else 'network_metadata_missing'),
        row('Loại địa chỉ nguồn', kind_text, (CONFIRMED if verified else INFERRED) if src else UNKNOWN,
            (['docker:network inspect'] if verified else []) or sref, 'Đối chiếu với docker network của broker.' if verified else 'Chưa có dữ liệu topology để đối chiếu.',
            None if verified else 'topology_unverified'),
        row('Đích', ('%s:%s' % (dst, dest_port)) if dst and dest_port else (dst or 'Chưa biết'),
            CONFIRMED if dst else UNKNOWN, sref, 'Cổng MQTT của broker.' if dest_port in (1883, 8883) else None),
        row('Máy gửi thật', 'Chưa xác định', UNKNOWN, [], 'Suricata chỉ thấy địa chỉ sau NAT; không thấy máy gốc.' if is_nat or not verified else 'Tầng mạng không cho biết danh tính.',
            'docker_nat_hides_origin' if is_nat or not verified else 'network_layer_has_no_identity'),
        row('Tài khoản / client ID MQTT', 'Chưa xác định', UNKNOWN, [], 'Cảnh báo TCP không chứa phiên MQTT.', 'network_layer_has_no_identity'),
    ]
    if flows and flows.get('available'):
        rows.append(row('Số kết nối Suricata ghi nhận', '%d kết nối từ %s trong %.1f giây' % (flows['flows'], src, flows.get('span_seconds') or 0),
                        CONFIRMED, ['suricata:eve.json'], 'Đếm bản ghi flow, không phải số gói SYN.'))
        rows.append(row('Dạng lưu lượng', shape[1], INFERRED, ['suricata:eve.json'], 'Mô tả dạng lưu lượng, không phải ý đồ; chưa đủ để gọi là DoS.'))
    else:
        rows.append(row('Số kết nối Suricata ghi nhận', 'Chưa biết', UNKNOWN, [], 'Không đọc được nhật ký flow của Suricata cho cửa sổ này.', 'suricata_flow_log_unavailable'))
    if broker:
        rows.append(row('Sức khỏe broker (lúc phân tích)', '%s · %s · restart %s' % ('đang chạy' if broker.get('running') else 'không chạy', broker.get('health'), broker.get('restart_count')),
                        CONFIRMED, ['docker:inspect'], 'Đo tại thời điểm phân tích, không phải lúc xảy ra burst.'))
    if unhealthy:
        rows.append(row('Broker bị gián đoạn?', 'Có dấu hiệu bất thường ở broker', INFERRED, ['docker:inspect'], 'Chưa chứng minh do đợt kết nối này.'))
    else:
        rows.append(row('Broker bị gián đoạn?', 'Chưa chứng minh', UNKNOWN, [], 'Chưa có phép đo khả dụng gắn với đợt này; chưa đủ để gọi là DoS.', 'availability_not_measured'))
    rows.append(row('Thiết bị mất kết nối?', 'Có sự kiện timeout' if timeouts else 'Không thấy trong cửa sổ truy vấn',
                    INFERRED, tref, 'Suy từ việc có/không có device_timeout; không phải bằng chứng nhân quả.'))

    timeline = []
    for e in sorted(timeouts, key=lambda e: e.get('timestamp') or ''):
        timeline.append({'time': e.get('timestamp'), 'event': 'Thiết bị báo timeout', 'detail': {}, 'source': e.get('ref'), 'is_this_incident': False})
    if alert.get('timestamp'):
        timeline.append({'time': alert['timestamp'], 'event': spec['event'], 'detail': {}, 'source': wref, 'is_this_incident': True})
    correlation = {'method': 'đối chiếu alert Suricata với Wazuh theo _index + _id; nguồn đối chiếu topology bằng docker network; flow đếm từ eve.json',
                   'timestamp_proximity_used': False, 'broker_log_available': False, 'network_metadata_available': bool(meta),
                   'topology_verified': verified, 'flow_log_available': bool(flows and flows.get('available')),
                   'unavailable_reason': None if meta else 'network_metadata_missing'}
    response_basis = {'acl_blocked_request': None, 'contain_identity_justified': False, 'reasons': [],
                      'connectivity_relevant': bool(timeouts or unhealthy),
                      'note': ('Không chặn IP: nguồn là địa chỉ NAT của Docker, chặn sẽ ảnh hưởng cả mạng. ' if is_nat else 'SOAR chưa có adapter chặn IP. ') +
                              'Hành động an toàn là thu bằng chứng mạng và kiểm tra khả dụng dịch vụ (chỉ đọc).'}
    # Wording is assembled from the evidence rows above; it never states more than they do. The first
    # sentence carries no IP so it can be quoted alone without hiding what kind of address it is.
    count_text = ''
    if flows and flows.get('available'):
        span = flows.get('span_seconds') or 0
        count_text = ' Suricata đã ghi %d kết nối %s.' % (flows['flows'], 'trong chưa đầy 1 giây' if span < 1 else 'trong %.1f giây' % span)
    first = 'Suricata báo %s tới broker MQTT%s.%s' % (spec['name'], (' (cổng %s)' % dest_port) if dest_port else '', count_text)
    lowered = kind_text[0].lower() + kind_text[1:]
    who = ('Suricata thấy nguồn %s: %s. %s ' % (src, lowered, kind_note) if src else 'Cảnh báo không mang địa chỉ nguồn. ') + \
          'Máy gửi thật và tài khoản MQTT chưa xác định.'
    if broker:
        state = '%s · %s' % ('đang chạy' if broker.get('running') else 'không chạy', broker.get('health'))
        impact = ('Đã xác nhận: broker %s lúc phân tích (đo sau sự kiện). ' % state)
    else:
        impact = 'Chưa đọc được trạng thái broker. '
    impact += ('Có dấu hiệu bất thường ở broker hoặc thiết bị báo mất kết nối; chưa chứng minh do đợt này.' if (unhealthy or timeouts)
               else 'Chưa chứng minh broker bị gián đoạn trong đợt này; chưa thấy thiết bị báo mất kết nối.')
    summary = ' '.join([first, who] + ([shape[1]] if shape else []) + ['Chưa có bằng chứng về ý đồ hay dịch vụ bị gián đoạn.'])
    result = _finalize(context, rule, rows, refs, timeline, correlation, response_basis, summary)
    result.update({'who_vi': who, 'impact_vi': impact, 'shape_vi': shape[1] if shape else None})
    result['fields'] = {'network': {'src_ip': src, 'source_kind': kind, 'topology_verified': verified, 'is_nat_gateway': is_nat,
                                    'maybe_nat': kind == 'docker_gateway' and not verified, 'traffic_shape': shape[0] if shape else None,
                                    'broker_unhealthy': unhealthy, 'device_timeouts': bool(timeouts)}}
    return result
