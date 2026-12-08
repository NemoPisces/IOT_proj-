"""Projection of a SOAR incident into a workflow run: nodes, timeline and device verification.

Read-only. Every status, timestamp and value is derived from rows the backend already
wrote (incidents / audit tables) and from the saved AI report. A step with no evidence is
reported as pending/skipped/unverified, never as success. Nothing is animated or invented.
"""
from datetime import datetime, timezone
import json
import statistics

STATUSES = ('pending', 'running', 'success', 'failed', 'skipped', 'waiting_approval')
LLM_BACKENDS = ('ollama_agent', 'openai_agent')
MUTATING = {'restrict', 'restore', 'restore_light_auto'}
# Only these audit keys are shown; values are clipped. Audit details are already redacted
# upstream (no tokens/ACL text); this is a second allowlist for the display layer.
SHOW = ('action', 'artifact', 'verification', 'records', 'available_action', 'target', 'analysis_incident',
        'rejection_code', 'failure_code', 'approval_basis', 'operator', 'analyst_reason', 'reason', 'command_id',
        'policy_id', 'http_isolated', 'hold_retained', 'mode', 'backend', 'provider', 'model', 'cache_hit',
        'fallback_reason', 'latency_ms', 'tokens', 'ai_fields', 'live_wazuh_queries', 'report_detail', 'rule_id',
        'status', 'finding', 'physical_effect_verified', 'decision', 'status_at_decision', 'timeout_seconds',
        'observation', 'outcome', 'report', 'report_sha256', 'expires')
LABELS = {
    'incident_created': 'Tạo incident từ cảnh báo Wazuh', 'response_eligibility_assessed': 'Đánh giá đủ điều kiện phản hồi',
    'analyst_review_required': 'Cần analyst điều tra (chưa đủ điều kiện phản hồi tự động)',
    'analysis_started': 'Bắt đầu phân tích AI', 'analysis_completed': 'Hoàn tất phân tích AI', 'analysis_failed': 'Phân tích AI không đạt (dùng fallback)',
    'agent_readonly_response_accepted': 'SOAR chấp nhận đề xuất chỉ-đọc của AI', 'agent_readonly_response_rejected': 'SOAR từ chối báo cáo AI',
    'agent_advice_requires_analyst': 'Đề xuất AI cần analyst (không có adapter chỉ-đọc phù hợp)',
    'evidence_collection_started': 'Bắt đầu thu bằng chứng', 'evidence_collection_completed': 'Thu bằng chứng hoàn tất',
    'evidence_collection_failed': 'Thu bằng chứng thất bại', 'network_collection_started': 'Bắt đầu thu bằng chứng mạng',
    'network_collection_completed': 'Thu bằng chứng mạng hoàn tất', 'network_collection_failed': 'Thu bằng chứng mạng thất bại',
    'action_dry_run': 'Chạy thử (dry-run) hành động', 'approval_granted': 'Người vận hành phê duyệt (token dùng một lần)',
    'approval_rejected': 'Người vận hành TỪ CHỐI phản hồi', 'action_started': 'Bắt đầu thực thi hành động',
    'action_completed': 'Hành động hoàn tất (xác minh hash chính sách)', 'action_failed': 'Hành động thất bại', 'action_rejected': 'Engine từ chối thực thi',
    'light_policy_armed': 'Bật phiên bảo vệ đèn', 'light_policy_violation': 'Phát hiện vi phạm chính sách đèn',
    'light_recovery_approved': 'Phê duyệt khôi phục đèn', 'light_mqtt_hold_installed': 'Cài khóa lệnh đèn qua MQTT',
    'light_recovery_request_published': 'Đã gửi lệnh AUTO lên broker', 'light_auto_restored_verified': 'Wazuh xác nhận AUTO (mức phần mềm)',
    'light_recovery_failed': 'Khôi phục đèn thất bại', 'light_physical_impact_operator_confirmed': 'Người vận hành xác nhận tác động vật lý',
    'light_physical_recovery_operator_confirmed': 'Người vận hành xác nhận đèn hoạt động lại', 'light_hold_retest_verified': 'Kiểm chứng khóa lệnh bằng thử lại',
    'light_policy_released': 'Kết thúc phiên bảo vệ đèn', 'review_closed': 'Đóng điều tra', 'incident_closed': 'Đóng incident',
    'reconciliation_required': 'Cần đối soát'}
START = {'evidence_collection_started', 'network_collection_started'}
EVIDENCE_DONE = {'evidence_collection_completed', 'network_collection_completed'}
EVIDENCE_FAIL = {'evidence_collection_failed', 'network_collection_failed'}


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def _clip(details):
    out = {}
    for key in SHOW:
        value = details.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            value = value[:200]
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False)
            value = json.loads(text) if len(text) <= 600 else text[:600] + '…'
        out[key] = value
    return out


def _load(db, iid):
    row = db.execute('SELECT id,rule_id,device,actor,eligible,status,alert_time,evidence FROM incidents WHERE id=?', (iid,)).fetchone()
    if row is None:
        raise ValueError('unknown_incident')
    audits = []
    for seq, stamp, kind, details in db.execute('SELECT seq,timestamp,event_type,details FROM audit WHERE incident=? ORDER BY seq', (iid,)):
        try:
            audits.append({'seq': seq, 'timestamp': stamp, 'event_type': kind, 'details': json.loads(details)})
        except ValueError:
            audits.append({'seq': seq, 'timestamp': stamp, 'event_type': kind, 'details': {}})
    return dict(zip(('id', 'rule_id', 'device', 'actor', 'eligible', 'status', 'alert_time', 'evidence'), row)), audits


def _last(audits, kinds):
    found = [a for a in audits if a['event_type'] in kinds]
    return found[-1] if found else None


def _first(audits, kinds):
    found = [a for a in audits if a['event_type'] in kinds]
    return found[0] if found else None


def _node(key, title, purpose, component, status, label, started=None, ended=None, inputs=None, outputs=None,
          evidence=None, action=None, result=None, error=None):
    assert status in STATUSES
    return {'key': key, 'title': title, 'purpose': purpose, 'component': component, 'status': status, 'label': label,
            'started_at': started, 'ended_at': ended, 'input': inputs or {}, 'output': outputs or {},
            'evidence': evidence or [], 'action_called': action, 'result': result, 'error': error}


def verification_ladder(row, audits, report):
    """Six verification levels. A level is 'confirmed' only if the journal proves it."""
    def level(key, title, state, basis, when=None):
        return {'key': key, 'title': title, 'state': state, 'basis': basis, 'at': when}
    approved = _last(audits, {'light_recovery_approved', 'approval_granted'})
    published = _last(audits, {'light_recovery_request_published'})
    restored = _last(audits, {'light_auto_restored_verified'})
    failed = _last(audits, {'light_recovery_failed', 'action_failed'})
    physical = _last(audits, {'light_physical_recovery_operator_confirmed'})
    acl_done = _last(audits, {'action_completed'})
    if row['rule_id'] == '110200' and (approved or published):
        return [
            level('requested', '1. Lệnh được yêu cầu', 'confirmed' if approved else 'not_observed', 'light_recovery_approved trong nhật ký SOAR.', approved and approved['timestamp']),
            level('accepted', '2. Broker chấp nhận', 'confirmed' if published else 'not_observed',
                  'SOAR nhận PUBACK mã 0 từ broker trước khi ghi light_recovery_request_published.', published and published['timestamp']),
            level('dispatched', '3. Gateway chuyển tới ESP32', 'confirmed' if restored else 'not_observed',
                  'Được suy ra từ bước 4: lệnh không thể được thực thi nếu Gateway không chuyển tiếp.' if restored else 'Chưa có bằng chứng.', restored and restored['timestamp']),
            level('device_ack', '4. ESP32 báo đã thực thi', 'confirmed' if restored else 'failed' if failed else 'not_observed',
                  'recover() chỉ ghi light_auto_restored_verified khi Wazuh có command_executed của board cùng command_id.' if restored else 'Không có command_executed cùng command_id trong 20 giây.', restored and restored['timestamp']),
            level('state_verified', '5. Trạng thái mới được xác minh', 'confirmed' if restored else 'not_observed',
                  'Trạng thái mới nhất cùng boot báo light_mode=auto (mức phần mềm).' if restored else 'Chưa có.', restored and restored['timestamp']),
            level('physical_effect', '6. Hiệu ứng vật lý được quan sát', 'confirmed' if physical else 'not_verified',
                  'Người vận hành xác nhận bằng mắt (không phải cảm biến độc lập).' if physical else 'Chưa có xác nhận của người vận hành; GPIO không phải bằng chứng vật lý.', physical and physical['timestamp'])]
    if acl_done:
        return [
            level('requested', '1. Yêu cầu hành động', 'confirmed', 'approval_granted + action_started.', approved and approved['timestamp']),
            level('accepted', '2. Engine chấp nhận', 'confirmed', 'Token một lần hợp lệ, hash ACL khớp.', acl_done['timestamp']),
            level('dispatched', '3. Thay ACL trên broker', 'confirmed', 'docker exec thay ACL và gửi HUP.', acl_done['timestamp']),
            level('device_ack', '4. Phản hồi từ ESP32', 'not_applicable', 'Hành động tác động broker, không gửi lệnh tới ESP32.'),
            level('state_verified', '5. Chính sách được xác minh', 'confirmed', 'Đọc lại ACL và khớp SHA-256; chưa thử publish thật (verification=policy_hash_only_requires_mqtt_probe).', acl_done['timestamp']),
            level('physical_effect', '6. Hiệu ứng vật lý', 'not_applicable', 'Không áp dụng cho thay đổi ACL.')]
    return []


def _jobs_running(jobs, iid):
    ai = (jobs or {}).get('ai_job') or {}
    return bool(ai.get('active') and ai.get('incident') == iid)


def _approve_cmd(iid, action, target):
    return 'python -m soar approve %s --action %s --confirm-target %s --reason "<lý do>"' % (iid, action, target)


def _execute_cmd(iid, action):
    return 'python -m soar execute %s --action %s --approval-file <file phê duyệt trong evidence/local/soar/approvals/>' % (iid, action)


def _acl_write_cmd(container):
    return "docker exec -i %s /bin/sh -c '<script cố định: kiểm sha256, ghi acl.soar-next, mv>' soar <sha256 ACL trước>" % container


def _acl_reload_cmd(container):
    return "docker exec %s /bin/sh -c 'kill -HUP \"$(pidof mosquitto)\"'" % container


def _acl_verify_cmd(container):
    return 'docker exec %s cat /tmp/broker-auth/acl   (so dấu vân tay)' % container


def command_trail(row, audits, options):
    """Commands SOAR ran (or would run after approval) for this incident, with purpose and result.
    Built only from audit rows; the command text is a fixed template filled with ids and hashes."""
    iid = row['id']
    steps = []
    running = []
    started_after = ''

    def add(command, purpose, status, at=None, result=None):
        steps.append({'order': len(steps) + 1, 'command': command, 'purpose': purpose, 'status': status, 'at': at, 'result': result})
        return steps[-1]

    for a in audits:
        kind, d, ts = a['event_type'], a['details'] or {}, a['timestamp']
        act = d.get('action')
        if kind == 'action_dry_run':
            add('python -m soar dry-run %s --action %s' % (iid, act), 'Xem trước quyền sẽ đổi thế nào. Chỉ tính toán, không ghi gì vào broker', 'done', ts,
                'Dấu vân tay file quyền hiện tại %s → sau khi đổi sẽ là %s (chưa áp dụng)' % (str(d.get('before_sha256'))[:12], str(d.get('after_sha256'))[:12]))
        elif kind == 'approval_granted':
            exp = d.get('expires')
            add(_approve_cmd(iid, act, d.get('target')), 'Người vận hành đồng ý. SOAR tạo mã chỉ dùng một lần, gắn với file quyền hiện tại', 'done', ts,
                'Người duyệt: %s. Mã hết hạn lúc %s (sau 5 phút nếu không dùng)' % (d.get('operator'), _iso(exp) if isinstance(exp, (int, float)) else '—'))
        elif kind == 'approval_rejected':
            add('Không có lệnh shell: POST /api/action/phys/reject_response', 'Ghi lại quyết định KHÔNG xử lý. Không đổi quyền nào', 'done', ts,
                'Không đổi gì. Quyết định này là cuối cùng cho sự cố.')
        elif kind == 'action_started':
            cont = str(d.get('container') or '')[:12] or '<container>'
            before, after = str(d.get('before_sha256') or '')[:12], str(d.get('after_sha256') or '')[:12]
            started_after = after
            running = [
                add(_execute_cmd(iid, act), 'Kiểm tra mã còn hạn, chưa dùng, đúng sự cố và file quyền chưa bị ai sửa. Rồi mới bắt đầu đổi quyền', 'running', ts),
                add(_acl_write_cmd(cont), 'Ghi file quyền mới vào broker. Chỉ ghi nếu file hiện tại vẫn đúng như lúc duyệt', 'running', ts, 'Dấu vân tay file quyền %s → %s' % (before, after)),
                add(_acl_reload_cmd(cont), 'Bảo Mosquitto đọc lại quyền ngay. Không tắt broker', 'running', ts),
                add(_acl_verify_cmd(cont), 'Đọc lại file quyền và so dấu vân tay (sha256) để xác nhận đã đổi đúng', 'running', ts)]
        elif kind == 'action_completed' and running:
            for s in running:
                s['status'] = 'done'
            running[0]['result'] = 'Xong. Trạng thái sự cố: %s' % d.get('status')
            running[2]['result'] = 'Mosquitto đã đọc lại quyền'
            running[3]['result'] = 'Dấu vân tay khớp %s. Đây chỉ là kiểm tra file; chưa thử gửi lệnh thật tới thiết bị.' % started_after
            running = []
        elif kind == 'action_failed' and running:
            for s in running:
                s['status'] = 'failed'
            running[-1]['result'] = 'Thất bại (%s). Chưa kết luận được quyền đã đổi hay chưa; cần kiểm tra lại' % (d.get('outcome') or 'không rõ')
            running = []
        elif kind == 'light_recovery_approved':
            add('python scripts/light_defense.py recover --incident %s --approve --operator <người duyệt>' % iid,
                'Người vận hành đồng ý đưa đèn về chế độ AUTO', 'done', ts, 'Người duyệt: %s' % d.get('operator'))
        elif kind == 'light_recovery_request_published':
            add('Gửi lệnh về AUTO qua MQTT (kết nối mã hóa) tới board', 'Đưa đèn về chế độ AUTO', 'done', ts, 'Broker nhận lệnh (PUBACK)')
        elif kind == 'light_auto_restored_verified':
            add('Đối chiếu log board: command_executed cùng command_id + trạng thái AUTO', 'Xác minh đèn đã về AUTO (mức phần mềm)',
                'done', ts, 'Hiệu ứng vật lý cần người vận hành xác nhận')
        elif kind == 'light_recovery_failed':
            add('python scripts/light_defense.py recover --incident %s --approve' % iid, 'Đưa đèn về chế độ AUTO', 'failed', ts,
                'Thất bại: %s' % (d.get('failure_code') or 'không rõ'))
    if not steps and not any(a['event_type'] == 'approval_rejected' for a in audits):
        mut = next((o for o in options if o.get('mutating') and o.get('executable_after_approval')), None)
        if mut and mut['soar_action'] in ('restrict', 'restore'):
            act = mut['soar_action']
            add(_approve_cmd(iid, act, row['actor']), 'Chờ người vận hành đồng ý. Chưa tạo mã nào, chưa đổi gì', 'not_run')
            add(_execute_cmd(iid, act), 'Chỉ chạy khi đã có mã hợp lệ từ bước duyệt', 'not_run')
            add(_acl_write_cmd('<container>'), 'Ghi file quyền mới vào broker', 'not_run')
            add(_acl_reload_cmd('<container>'), 'Bảo Mosquitto đọc lại quyền', 'not_run')
            add(_acl_verify_cmd('<container>'), 'Đọc lại file quyền và so dấu vân tay', 'not_run')
        elif mut and mut['soar_action'] == 'restore_light_auto':
            add('python scripts/light_defense.py recover --incident %s --approve --operator <người duyệt>' % iid,
                'Chờ duyệt; chưa gửi lệnh nào tới board', 'not_run')
    return steps


def build_run(db, iid, report=None, jobs=None, now=None):
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    row, audits = _load(db, iid)
    evidence = json.loads(row['evidence'])
    report = report if isinstance(report, dict) and not report.get('error') else None
    is_llm = bool(report and report.get('backend') in LLM_BACKENDS and not report.get('fallback_reason'))
    created = _first(audits, {'incident_created'})
    eligibility = _first(audits, {'response_eligibility_assessed', 'analyst_review_required'})
    refs = [{'index': evidence.get('index'), 'document_id': evidence.get('document_id')}]
    nodes = []
    nodes.append(_node('alert_received', 'Cảnh báo bảo mật', 'Wazuh Indexer có bản ghi cảnh báo khớp rule ' + row['rule_id'] + '.',
        'Wazuh → soar.monitor.sync_once (chu kỳ 10 giây)', 'success', 'Đã nhận', _iso(row['alert_time']), _iso(row['alert_time']),
        {'rule_id': row['rule_id']}, {'wazuh_alert_id': evidence.get('wazuh_alert_id'), 'source_event_id': evidence.get('source_event_id')}, refs,
        'fetch_alerts (Wazuh Indexer, HTTPS, chỉ đọc)', 'Cảnh báo được lấy từ Indexer, không từ nguồn tự khai.'))
    nodes.append(_node('incident_created', 'Tạo incident', 'Kiểm tra nhà sản xuất log, độ tươi, trùng lặp rồi ghi hồ sơ.', 'soar.engine.Engine.ingest',
        'success' if created else 'pending', 'Đã tạo' if created else 'Chưa có', created and created['timestamp'], created and created['timestamp'],
        {'checks': ['manager=wazuh.manager', 'agent=000', 'location đúng nguồn', 'event_type khớp rule', 'không phải test_fixture', 'cảnh báo ≤ 24 giờ', 'idempotent theo (index, _id)']},
        {'status': row['status'], 'eligible_for_response': bool(row['eligible']), 'target': row['actor']}, refs,
        'INSERT incidents + audit', eligibility and eligibility['event_type']))
    # Rule-based (Layer A) analysis lives inside the AI report; show it only if it exists.
    started = _first(audits, {'analysis_started'})
    ai_end = _last(audits, {'analysis_completed', 'analysis_failed'})
    facts = (report or {}).get('facts') if (report or {}).get('schema_version') == 2 else None
    lat = (report or {}).get('latency') or {}
    if facts:
        nodes.append(_node('rule_analysis', 'Phân tích theo quy tắc (Lớp A)', 'Dữ kiện tất định: thiết bị, tài khoản, topic, chuỗi lệnh 6 mức, mức nguy hiểm. Không gọi AI.',
            'ai_agent.facts.build_facts + 1–2 truy vấn Wazuh chỉ đọc chạy song song', 'success', 'Hoàn tất',
            started and started['timestamp'], ai_end and ai_end['timestamp'],
            {'live_queries': facts.get('live_queries')}, {'severity': facts['severity'], 'facts_sha256': facts['facts_sha256'],
             'command_ladder': [{'title': s['title'], 'state': s['state']} for s in facts['command_ladder']],
             'timing_ms': {k: lat.get(k) for k in ('context_ms', 'live_queries_ms', 'facts_ms')}},
            [{'ref': r} for r in facts.get('known_refs', [])[:8]], 'build_facts', 'Mức nguy hiểm do mã tính từ bằng chứng, AI không được nâng/hạ.'))
    else:
        nodes.append(_node('rule_analysis', 'Phân tích theo quy tắc (Lớp A)', 'Dữ kiện tất định từ bằng chứng.', 'ai_agent.facts.build_facts',
            'running' if _jobs_running(jobs, iid) else 'pending', 'Đang chạy' if _jobs_running(jobs, iid) else 'Chưa có báo cáo định dạng mới'))
    # AI analysis
    if _jobs_running(jobs, iid):
        ai_status, ai_label = 'running', 'Đang phân tích'
    elif ai_end and ai_end['event_type'] == 'analysis_completed':
        ai_status, ai_label = 'success', 'Hoàn tất'
    elif ai_end:
        ai_status, ai_label = 'failed', 'Không đạt — dùng văn bản mẫu'
    elif is_llm:
        ai_status, ai_label = 'success', 'Có báo cáo (không có audit vòng đời — trước khi bật ghi nhận)'
    elif report:
        ai_status, ai_label = 'failed', 'Chỉ có fallback tất định'
    else:
        ai_status, ai_label = 'pending', 'Chưa phân tích'
    d = (ai_end or {}).get('details', {})
    nodes.append(_node('ai_analysis', 'Phân tích AI (Lớp B)', 'Một lần gọi mô hình để viết giải thích và giả thuyết; kiểm tra từng trường với bằng chứng.',
        'ai_agent.fast.analyze_fast → ' + str(d.get('provider') or (report or {}).get('provider') or 'provider cấu hình'), ai_status, ai_label,
        started and started['timestamp'], ai_end and ai_end['timestamp'], _clip((started or {}).get('details', {})),
        _clip(d) or ({'backend': (report or {}).get('backend')} if report else {}), [], 'Provider.generate (1 lần, không retry)',
        'AI chỉ tư vấn: không có quyền phê duyệt hay thực thi.' if is_llm else None,
        d.get('fallback_reason') or (report or {}).get('fallback_reason')))
    # Recommendation
    proposals = (report or {}).get('response_proposals') or []
    options = [{'code': p['recommendation'], 'soar_action': p['soar_action'], 'mutating': p['soar_action'] in MUTATING,
                'requires_operator_approval': p['requires_operator_approval'], 'executable_after_approval': p['executable_after_approval'],
                'policy_reason': p['policy_reason']} for p in proposals]
    nodes.append(_node('recommendation', 'Đề xuất phản hồi', 'AI nêu đề xuất; SOAR kiểm tra độc lập từng đề xuất. Đề xuất KHÁC hành động được thực thi.',
        'ai_agent.reasoning.response_proposals', 'success' if (is_llm and options) else 'skipped' if report else 'pending',
        'Có đề xuất' if (is_llm and options) else 'Không có báo cáo AI hợp lệ' if report else 'Chưa có',
        None, None, {}, {'options': options}, [], None, 'Đề xuất chưa phải hành động.'))
    # Approval
    rejected = _last(audits, {'approval_rejected'})
    approved = _last(audits, {'approval_granted', 'light_recovery_approved'})
    fresh = -5 <= now - row['alert_time'] <= 600  # same window as the engine's containment gate
    if is_llm and options:  # the validated proposal list is authoritative once a valid AI report exists
        eligible = any(o['mutating'] and o['executable_after_approval'] for o in options)
    else:
        eligible = row['status'] == 'awaiting_approval' and row['eligible'] and fresh
    basis = ((report or {}).get('investigation') or {}).get('response_basis') or {}
    expired = row['status'] == 'awaiting_approval' and row['eligible'] and not fresh
    if rejected:
        a_status, a_label, a_at = 'success', 'Người vận hành TỪ CHỐI', rejected
    elif approved:
        a_status, a_label, a_at = 'success', 'Đã phê duyệt', approved
    elif row['status'] == 'closed':
        a_status, a_label, a_at = 'skipped', 'Hồ sơ đã đóng, không cần phê duyệt', None
    elif eligible:
        a_status, a_label, a_at = 'waiting_approval', 'Chờ người vận hành', None
    elif is_llm and options and basis.get('acl_blocked_request') and not basis.get('contain_identity_justified'):
        a_status, a_label, a_at = 'skipped', 'ACL đã chặn thành công và không có dấu hiệu leo thang: không đề xuất hạn chế thêm', None
    elif expired:
        a_status, a_label, a_at = 'skipped', 'Hết hạn phê duyệt: cảnh báo đã quá 10 phút nên engine từ chối cô lập', None
    elif any(o['mutating'] for o in options):
        a_status, a_label, a_at = 'skipped', 'Có đề xuất thay đổi nhưng không qua cổng chính sách: ' + str(next(o['policy_reason'] for o in options if o['mutating'])), None
    else:
        a_status, a_label, a_at = 'skipped', 'Không có hành động thay đổi cần duyệt', None
    nodes.append(_node('approval', 'Phê duyệt của người vận hành', 'Con người xem bằng chứng rồi duyệt hoặc từ chối. Token một lần, gắn với trạng thái hiện tại.',
        'soar.engine.Engine.approve / reject', a_status, a_label, a_at and a_at['timestamp'], a_at and a_at['timestamp'], {},
        _clip((a_at or {}).get('details', {})), [], 'approvals (hash token) + audit', None))
    # Execution (mutating) and read-only collection
    ex_start = _last(audits, {'action_started', 'light_recovery_request_published'})
    ex_done = _last(audits, {'action_completed', 'light_auto_restored_verified'})
    ex_fail = _last(audits, {'action_failed', 'light_recovery_failed'})
    if ex_done and (not ex_fail or ex_done['seq'] > ex_fail['seq']):
        e_status, e_label, e_end = 'success', 'Hoàn tất', ex_done
    elif ex_fail:
        e_status, e_label, e_end = 'failed', 'Thất bại', ex_fail
    elif ex_start:
        e_status, e_label, e_end = 'running', 'Đang thực thi', None
    elif rejected:
        e_status, e_label, e_end = 'skipped', 'Không thực thi: bị từ chối', None
    elif approved:
        e_status, e_label, e_end = 'pending', 'Đã duyệt, chưa có dấu hiệu thực thi', None
    else:
        e_status, e_label, e_end = 'skipped', 'Không thực thi vì chưa được phê duyệt', None
    nodes.append(_node('execute_response', 'Thực thi phản hồi (SOAR)', 'Chỉ chạy sau phê duyệt. Thực thi là việc của SOAR, không phải của AI.',
        'soar.engine.Engine.execute / soar.light_response.recover', e_status, e_label, ex_start and ex_start['timestamp'], e_end and e_end['timestamp'],
        {}, _clip(((e_end or ex_start) or {}).get('details', {})), [], 'docker exec (ACL) hoặc MQTT publish (đèn)',
        (e_end or {}).get('event_type'), (ex_fail or {}).get('details', {}).get('failure_code') if ex_fail else None))
    c_start = _last(audits, START); c_done = _last(audits, EVIDENCE_DONE); c_fail = _last(audits, EVIDENCE_FAIL)
    if c_done and (not c_fail or c_done['seq'] > c_fail['seq']):
        v_status, v_label = 'success', 'Đã thu bằng chứng chỉ-đọc'
    elif c_fail:
        v_status, v_label = 'failed', 'Thu bằng chứng thất bại'
    elif c_start:
        v_status, v_label = 'running', 'Đang thu'
    else:
        v_status, v_label = 'pending', 'Chưa thu bằng chứng SOAR'
    nodes.insert(4, _node('evidence_collection', 'Thu bằng chứng (SOAR, chỉ đọc)', 'Đọc lại bằng chứng gốc trong Wazuh và trạng thái hiện tại; không thay đổi hệ thống.',
        'soar.evidence_response / network_response / light_response.collect', v_status, v_label, c_start and c_start['timestamp'],
        (c_done or c_fail or {}).get('timestamp'), {}, _clip(((c_done or c_fail) or {}).get('details', {})), refs, 'query_indexer (chỉ đọc)',
        (c_done or {}).get('details', {}).get('verification'), (c_fail or {}).get('details', {}).get('failure_code')))
    # Verification
    ladder = verification_ladder(row, audits, report)
    if ladder:
        top = [s for s in ladder if s['key'] == 'state_verified'][0]
        ver_status = 'success' if top['state'] == 'confirmed' else 'failed' if ex_fail else 'pending'
        ver_label = 'Xác minh mức phần mềm; vật lý: ' + ('đã xác nhận bởi người' if ladder[-1]['state'] == 'confirmed' else 'chưa xác minh' if ladder[-1]['state'] == 'not_verified' else 'không áp dụng')
    elif v_status == 'success':
        ver_status, ver_label = 'skipped', 'Không có hành động thay đổi nên không có gì cần xác minh (chỉ có bằng chứng điều tra)'
    else:
        ver_status, ver_label = 'pending', 'Chưa xác minh'
    nodes.append(_node('verification', 'Xác minh kết quả', 'Phân biệt: yêu cầu, chấp nhận, chuyển tiếp, ESP32 xác nhận, trạng thái, hiệu ứng vật lý.', 'soar.light_response.recover / Engine._execute',
        ver_status, ver_label, None, None, {}, {'ladder': ladder} if ladder else {}, [], None,
        'Không báo thành công nếu thiếu bằng chứng ở mức tương ứng.'))
    closed = _last(audits, {'review_closed', 'incident_closed'})
    nodes.append(_node('report_closure', 'Báo cáo & đóng hồ sơ', 'Báo cáo AI (md/json) và quyết định đóng của analyst.', 'scripts/analyze_incident.py; Engine.close_review',
        'success' if closed else 'pending', 'Đã đóng' if closed else 'Hồ sơ đang mở', closed and closed['timestamp'], closed and closed['timestamp'], {},
        _clip((closed or {}).get('details', {})), [], None, None))
    timeline = [{'timestamp': _iso(row['alert_time']), 'event_type': 'alert_received', 'label': 'Cảnh báo Wazuh được ghi nhận (thời điểm của cảnh báo)',
                 'source': 'incident_row', 'details': {'rule_id': row['rule_id']}}]
    for a in audits:
        timeline.append({'timestamp': a['timestamp'], 'event_type': a['event_type'], 'label': LABELS.get(a['event_type'], a['event_type']),
                         'source': 'soar_audit', 'details': _clip(a['details'])})
    return {'incident': {'id': row['id'], 'rule_id': row['rule_id'], 'device': row['device'], 'actor': row['actor'], 'status': row['status'],
                         'alert_time': _iso(row['alert_time']), 'correlation_id': evidence.get('correlation_id')},
            'nodes': nodes, 'timeline': timeline, 'verification_ladder': ladder, 'commands': command_trail(row, audits, options), 'authority': {
                'ai': 'phân tích và đề xuất', 'operator': 'xem bằng chứng, duyệt hoặc từ chối', 'soar': 'thực thi hành động đã duyệt',
                'esp32_gateway': 'trả trạng thái để xác minh'},
            'ai_report': {'backend': (report or {}).get('backend'), 'fallback_reason': (report or {}).get('fallback_reason'), 'latency': lat or None,
                          'sections': (report or {}).get('sections') if (report or {}).get('schema_version') == 2 else None,
                          'field_origins': (report or {}).get('field_origins'), 'ai_fields': (report or {}).get('ai_fields'),
                          'investigation': (report or {}).get('investigation')},
            'basis': 'derived_from_soar_audit_journal_and_saved_ai_report'}


def overview(db, jobs=None, now=None):
    now = now if now is not None else datetime.now(timezone.utc).timestamp()
    cut = _iso(now - 86400)
    by_status = dict(db.execute('SELECT status,count(*) FROM incidents GROUP BY status').fetchall())
    total = sum(by_status.values())
    recent = [r[0] for r in db.execute('SELECT id FROM incidents WHERE alert_time>=?', (now - 86400,))]
    waiting = db.execute("SELECT count(*) FROM incidents WHERE status='awaiting_approval' AND eligible=1 AND alert_time>=?", (now - 600,)).fetchone()[0]
    failed_ids = {r[0] for r in db.execute('SELECT incident FROM audit WHERE timestamp>=? AND event_type IN (' + ','.join('?' * 4) + ')',
                  (cut, 'evidence_collection_failed', 'network_collection_failed', 'action_failed', 'light_recovery_failed'))}
    ai = [json.loads(r[0]).get('latency_ms', {}).get('total_ms') for r in db.execute(
        "SELECT details FROM audit WHERE event_type='analysis_completed' AND timestamp>=?", (cut,))]
    ai = [v for v in ai if isinstance(v, (int, float))]
    in_progress = by_status.get('executing', 0) + by_status.get('contained_pending_verification', 0) + by_status.get('restored_pending_verification', 0) + by_status.get('reconciliation_required', 0)
    active = [j for j in ((jobs or {}).get('job'), (jobs or {}).get('ai_job')) if j and j.get('active')]
    return {'total_incidents': total, 'incidents_24h': len(recent), 'by_status': by_status,
            'in_progress': in_progress + len(active), 'running_workflows': len(active),
            'waiting_approval': waiting, 'failed_workflows_24h': len(failed_ids),
            'ai_analyses_24h': len(ai), 'ai_latency_ms_median_24h': round(statistics.median(ai)) if ai else None,
            'ai_latency_ms_max_24h': max(ai) if ai else None,
            'note': 'Số liệu đếm từ nhật ký SOAR; không phải số cuộc tấn công. Thời gian chỉ tính từ các lần phân tích đã ghi audit.'}


def history(db, limit=30):
    rows = db.execute("SELECT id,rule_id,status,alert_time FROM incidents WHERE rule_id IN ('110101','110190','110200','110170','110171') ORDER BY alert_time DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for iid, rule, status, alert in rows:
        kinds = [r[0] for r in db.execute('SELECT event_type FROM audit WHERE incident=?', (iid,))]
        failed = [k for k in kinds if k in {'evidence_collection_failed', 'network_collection_failed', 'action_failed', 'light_recovery_failed', 'analysis_failed'}]
        result = ('đã đóng' if status == 'closed' else 'có lỗi' if failed and not any(k in kinds for k in ('action_completed', 'light_auto_restored_verified', 'evidence_collection_completed')) else
                  'bị từ chối phản hồi' if 'approval_rejected' in kinds else 'đã thực thi' if 'action_completed' in kinds or 'light_auto_restored_verified' in kinds else
                  'đã thu bằng chứng' if any(k in kinds for k in EVIDENCE_DONE) else 'đang mở')
        out.append({'id': iid, 'rule_id': rule, 'status': status, 'alert_time': _iso(alert), 'events': len(kinds), 'errors': failed, 'result': result})
    return out
