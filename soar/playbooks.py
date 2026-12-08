"""Playbook catalogue. Every entry describes what the backend code ACTUALLY does today and
names the function that does it. There is no n8n in this project: SOAR is the Python engine
in this package, journalled in SQLite and projected to Wazuh through audit.ndjson.

Nothing here executes anything; it is documentation the dashboard can show, plus a reader
that summarises past runs from the real audit journal.
"""
import json

READ, DECIDE, WRITE = 'read', 'decision', 'write'
# Audit events that mark a finished or failed run of a playbook (from the code paths below).
DONE = {'evidence_collection_completed', 'network_collection_completed', 'action_completed',
        'light_auto_restored_verified', 'review_closed', 'incident_closed'}
FAIL = {'evidence_collection_failed', 'network_collection_failed', 'action_failed', 'light_recovery_failed'}

PLAYBOOKS = [
    {'id': 'review_acl', 'title': 'Rà soát ACL cho publish bị từ chối', 'rules': ['110101'],
     'purpose': 'Đối chiếu việc broker từ chối publish với ACL hiện hành của đúng tài khoản. Chỉ đọc.',
     'trigger': {'auto': 'Sau khi AI liệt kê review_acl (luôn đứng đầu theo quy tắc mặc định) → collect_defense_evidence --from-agent',
                 'manual': 'Nút "Thu thập bằng chứng"'},
     'mutating': False, 'requires_approval': False, 'ai_role': 'Đề xuất; không thực thi.',
     'steps': [
         {'title': 'Kiểm tra cảnh báo gốc trong Wazuh', 'kind': READ, 'component': 'soar.evidence_response.collect',
          'detail': 'Đúng index/document_id, manager wazuh.manager, agent 000, location /iot/events.ndjson, nguồn mosquitto.'},
         {'title': 'Truy vấn các lần từ chối cùng tài khoản (±120 giây)', 'kind': READ, 'component': 'soar.source.query_indexer',
          'detail': 'HTTPS tới Wazuh Indexer, chỉ đọc, bỏ bản ghi test/lịch sử.'},
         {'title': 'Đọc ACL hiện tại của broker', 'kind': READ, 'component': 'soar.broker_policy.DockerBroker.read',
          'detail': 'docker exec cat /tmp/broker-auth/acl; chỉ lưu SHA-256 và các dòng topic của tài khoản.'},
         {'title': 'Lưu báo cáo bằng chứng và ghi audit', 'kind': WRITE, 'component': 'soar.engine.Engine.audit',
          'detail': 'Tệp JSON trong evidence/local/soar/investigations; audit evidence_collection_completed.'}],
     'effect': 'Không thay đổi ACL, broker hay ESP32.', 'audit_events': ['evidence_collection_started', 'evidence_collection_completed', 'evidence_collection_failed'],
     'implemented_in': ['soar/evidence_response.py', 'scripts/collect_defense_evidence.py']},
    {'id': 'verify_replay_protection', 'title': 'Kiểm chứng chống phát lại lệnh', 'rules': ['110190'],
     'purpose': 'Đối chiếu cùng command_id: lệnh đầu đã chuyển tiếp, bản lặp bị Gateway từ chối. Chỉ đọc.',
     'trigger': {'auto': 'AI liệt kê verify_replay_protection (mặc định của rule 110190)', 'manual': 'Nút "Thu thập bằng chứng"'},
     'mutating': False, 'requires_approval': False, 'ai_role': 'Đề xuất; không thực thi.',
     'steps': [
         {'title': 'Kiểm tra cảnh báo của Gateway', 'kind': READ, 'component': 'soar.evidence_response.collect',
          'detail': 'source=command_gateway, identity_basis=mqtt_acl_request_topic, lý do duplicate.'},
         {'title': 'Truy vấn theo correlation_id (±120 giây)', 'kind': READ, 'component': 'soar.source.query_indexer',
          'detail': 'Gồm sự kiện Gateway và sự kiện thiết bị cùng mã.'},
         {'title': 'Phân loại kết quả', 'kind': DECIDE, 'component': 'soar.evidence_response.collect',
          'detail': 'one_forward_and_duplicate_rejection_observed / multiple_forward_events_observed / insufficient_correlated_evidence.'},
         {'title': 'Lưu báo cáo và ghi audit', 'kind': WRITE, 'component': 'soar.engine.Engine.audit', 'detail': 'investigations/*.json'}],
     'effect': 'Không khóa tài khoản node-red (tài khoản dịch vụ), không cô lập thiết bị.',
     'audit_events': ['evidence_collection_started', 'evidence_collection_completed', 'evidence_collection_failed'],
     'implemented_in': ['soar/evidence_response.py']},
    {'id': 'collect_network_evidence', 'title': 'Thu bằng chứng mạng (Suricata)', 'rules': ['110170', '110171'],
     'purpose': 'Tập hợp cảnh báo Suricata cùng IP nguồn và chụp tình trạng dịch vụ. Chỉ đọc.',
     'trigger': {'auto': 'AI liệt kê collect_network_evidence', 'manual': 'Nút "Thu thập bằng chứng"'},
     'mutating': False, 'requires_approval': False, 'ai_role': 'Đề xuất; không thực thi.',
     'steps': [
         {'title': 'Kiểm tra cảnh báo Suricata gốc', 'kind': READ, 'component': 'soar.network_response.collect', 'detail': 'location /sensor/eve.json.'},
         {'title': 'Truy vấn cảnh báo cùng IP nguồn (±120 giây)', 'kind': READ, 'component': 'soar.source.query_indexer', 'detail': ''},
         {'title': 'Chụp sức khỏe container broker/collector/gateway', 'kind': READ, 'component': 'soar.broker_policy.DockerBroker.health_snapshot', 'detail': 'docker inspect cố định.'},
         {'title': 'Lưu báo cáo và ghi audit', 'kind': WRITE, 'component': 'soar.engine.Engine.audit', 'detail': 'network/*.json'}],
     'effect': 'Không chặn IP (IP thường là NAT của Docker, không phải danh tính người).',
     'audit_events': ['network_collection_started', 'network_collection_completed', 'network_collection_failed'],
     'implemented_in': ['soar/network_response.py']},
    {'id': 'review_light_policy', 'title': 'Kiểm chứng vi phạm chính sách đèn PIR', 'rules': ['110200'],
     'purpose': 'Xác nhận baseline AUTO và hai trạng thái MANUAL + chuyển động + đèn tắt từ các bản ghi Wazuh gốc. Chỉ đọc.',
     'trigger': {'auto': 'AI liệt kê review_light_policy (mặc định của rule 110200)', 'manual': 'Nút "Thu thập bằng chứng"'},
     'mutating': False, 'requires_approval': False, 'ai_role': 'Đề xuất; không thực thi.',
     'steps': [
         {'title': 'Đọc cảnh báo 110200 do SOAR sinh và đối chiếu nhật ký cục bộ', 'kind': READ, 'component': 'soar.light_response.verify', 'detail': 'event_id phải có trong audit.'},
         {'title': 'Đọc lại 3 bản ghi trạng thái gốc (baseline + 2 quan sát)', 'kind': READ, 'component': 'soar.light_response.state',
          'detail': 'Cùng boot_id, sau thời điểm arm, cách nhau 2–30 giây.'},
         {'title': 'Lưu báo cáo và ghi audit', 'kind': WRITE, 'component': 'soar.light_response.collect', 'detail': 'investigations/*.json'}],
     'effect': 'Không gửi lệnh tới thiết bị. Trạng thái là mức phần mềm, không phải đo ánh sáng.',
     'audit_events': ['evidence_collection_completed'], 'implemented_in': ['soar/light_response.py']},
    {'id': 'restore_light_auto', 'title': 'Khôi phục đèn về AUTO (có phê duyệt)', 'rules': ['110200'],
     'purpose': 'Khóa lệnh đèn qua MQTT, gửi set_light_mode=auto tới ESP32 và xác minh bằng log Wazuh.',
     'trigger': {'auto': 'Không bao giờ tự chạy', 'manual': 'Người vận hành duyệt trong hộp thoại (nút khôi phục đèn)'},
     'mutating': True, 'requires_approval': True,
     'ai_role': 'Chỉ đề xuất restore_light_auto; SOAR kiểm tra độc lập rồi mới cho phép duyệt.',
     'steps': [
         {'title': 'Kiểm tra đề xuất của AI hoặc lý do analyst', 'kind': DECIDE, 'component': 'scripts/light_defense.validate_advice', 'detail': 'Báo cáo mô hình hợp lệ + truy vấn Wazuh live; hoặc lý do analyst 20–300 ký tự (gắn nhãn không phải AI).'},
         {'title': 'Kiểm tra độ tươi', 'kind': DECIDE, 'component': 'soar.light_response.recover',
          'detail': 'Cảnh báo ≤ 30 phút, phiên còn ≥ 45 giây, trạng thái mới cùng boot đang MANUAL và đèn tắt.'},
         {'title': 'Ghi quyết định phê duyệt', 'kind': WRITE, 'component': 'soar.engine.Engine.audit', 'detail': 'light_recovery_approved (cơ sở: AI hay analyst).'},
         {'title': 'Cài khóa lệnh đèn tại Gateway', 'kind': WRITE, 'component': 'soar.light_response.write_hold', 'detail': 'Chỉ chặn đổi đèn qua MQTT; HTTP trực tiếp của board không bị khóa.'},
         {'title': 'Gửi lệnh set_light_mode=auto qua MQTT', 'kind': WRITE, 'component': 'scripts/light_defense.publish', 'detail': 'Tài khoản node-red → Mosquitto → Gateway → ESP32.'},
         {'title': 'Xác minh bằng Wazuh trong tối đa 20 giây', 'kind': READ, 'component': 'soar.light_response.recover',
          'detail': 'Cần command_executed của board cùng correlation_id VÀ trạng thái mới là AUTO.'}],
     'effect': 'Thay đổi chế độ đèn trên ESP32. Hiệu ứng vật lý chỉ được ghi nhận khi người vận hành xác nhận.',
     'audit_events': ['light_recovery_approved', 'light_mqtt_hold_installed', 'light_recovery_request_published',
                      'light_auto_restored_verified', 'light_recovery_failed'],
     'implemented_in': ['soar/light_response.py', 'scripts/light_defense.py']},
    {'id': 'contain_identity', 'title': 'Hạn chế danh tính MQTT bằng ACL (có phê duyệt)', 'rules': ['110101'],
     'purpose': 'Thêm "topic deny #" cho một tài khoản lab đã xác minh, sau đó có thể khôi phục.',
     'trigger': {'auto': 'Không bao giờ tự chạy', 'manual': 'Nút "Duyệt & cách ly mục tiêu"'},
     'mutating': True, 'requires_approval': True,
     'ai_role': 'Chỉ đề xuất contain_identity; engine kiểm tra danh tính, độ tươi và tính hợp lệ.',
     'steps': [
         {'title': 'Lập kế hoạch', 'kind': DECIDE, 'component': 'soar.engine.Engine.plan', 'detail': 'Danh tính trong danh sách cho phép, cảnh báo ≤ 10 phút, trạng thái cho phép.'},
         {'title': 'Cấp token phê duyệt dùng một lần', 'kind': WRITE, 'component': 'soar.engine.Engine.approve',
          'detail': 'Hết hạn ≤ 10 phút, gắn với hash ACL hiện tại; chỉ lưu hash của token.'},
         {'title': 'Thay ACL bằng compare-and-swap', 'kind': WRITE, 'component': 'soar.broker_policy.DockerBroker.replace', 'detail': 'docker exec: kiểm hash cũ, ghi ACL mới, HUP Mosquitto.'},
         {'title': 'Đọc lại ACL và so hash', 'kind': READ, 'component': 'soar.broker_policy.DockerBroker.read', 'detail': 'Chỉ xác minh hash chính sách; chưa phải thử publish thật.'}],
     'effect': 'Thay đổi ACL của broker (không chạm firmware ESP32).',
     'audit_events': ['approval_granted', 'action_started', 'action_completed', 'action_failed', 'action_rejected'],
     'implemented_in': ['soar/engine.py', 'soar/broker_policy.py']},
    {'id': 'close_review', 'title': 'Đóng điều tra (analyst)', 'rules': ['110101', '110190', '110200', '110170', '110171'],
     'purpose': 'Ghi nhận analyst đã xem bằng chứng SOAR thu được và đóng hồ sơ.',
     'trigger': {'auto': 'Không', 'manual': 'Nút "Đóng điều tra"'}, 'mutating': False, 'requires_approval': True,
     'ai_role': 'Không tham gia.',
     'steps': [{'title': 'Kiểm tra đã có thu bằng chứng thật', 'kind': DECIDE, 'component': 'soar.engine.Engine.close_review', 'detail': 'Cần evidence_collection_completed hoặc network_collection_completed.'},
               {'title': 'Ghi audit review_closed', 'kind': WRITE, 'component': 'soar.engine.Engine.audit', 'detail': 'physical_recovery_asserted=false.'}],
     'effect': 'Chỉ đổi trạng thái hồ sơ.', 'audit_events': ['review_closed'], 'implemented_in': ['soar/engine.py']},
]

BY_ID = {p['id']: p for p in PLAYBOOKS}


def describe(db):
    """Catalogue plus recent-run summary derived from the real audit journal."""
    result = []
    for playbook in PLAYBOOKS:
        kinds = playbook['audit_events']
        marks = ','.join('?' * len(kinds))
        rows = db.execute('SELECT timestamp,event_type,incident FROM audit WHERE event_type IN (' + marks +
                          ') ORDER BY seq DESC LIMIT 200', kinds).fetchall()
        completed = [r for r in rows if r[1] in DONE]
        failed = [r for r in rows if r[1] in FAIL]
        last = rows[0] if rows else None
        result.append(dict(playbook, history={
            'completed': len(completed), 'failed': len(failed),
            'last_event': {'timestamp': last[0], 'event_type': last[1], 'incident': last[2]} if last else None,
            'basis': 'audit_journal_last_200_events'}))
    return result


def for_json(db):
    return json.loads(json.dumps(describe(db), ensure_ascii=False))
