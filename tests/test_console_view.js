// Offline tests for the minimal console view-model. No browser, network, SIEM or device.
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const source = fs.readFileSync('scenario-runner/demo/console.js', 'utf8');
const pure = source.split('// BEGIN PURE MODEL')[1].split('// END PURE MODEL')[0];
const box = {}; vm.createContext(box);
vm.runInContext(pure + ';this.api={healthModel,agentView};', box);
const {healthModel, agentView} = box.api;

const n = (key, status, extra = {}) => Object.assign({key, status, label: extra.label || '', output: {}}, extra);
function mk(over = {}, nodes = {}, status = 'review_required', rule = '110170') {
  const base = {alert_received: n('alert_received', 'success'), incident_created: n('incident_created', 'success'),
    ai_analysis: n('ai_analysis', 'pending'), recommendation: n('recommendation', 'pending'), approval: n('approval', 'skipped', {label: 'Không có hành động thay đổi cần duyệt'}),
    execute_response: n('execute_response', 'skipped'), evidence_collection: n('evidence_collection', 'pending'),
    verification: n('verification', 'pending'), report_closure: n('report_closure', 'pending')};
  return Object.assign({incident: {id: 'a'.repeat(32), rule_id: rule, status}, timeline: [], ai_report: {}},
    {nodes: Object.values(Object.assign(base, nodes))}, over);
}
const same = (a, b) => assert.equal(JSON.stringify(a), JSON.stringify(b));
const readonlyRec = n('recommendation', 'success', {output: {options: [{code: 'collect_network_evidence', soar_action: 'collect_network_evidence', mutating: false}]}});
const restrictRec = n('recommendation', 'success', {output: {options: [{code: 'contain_identity', soar_action: 'restrict', mutating: true, executable_after_approval: true}]}});

// 10. Health: no telemetry claim without data; stale telemetry is "cũ", never "offline".
let h = healthModel(null, Date.now());
assert.equal(h.esp32.cls, 'unknown'); assert.equal(h.wazuh.cls, 'unknown');
h = healthModel({monitor: {running: true, last_sync: new Date().toISOString(), sensor_namespace: {matches: true}}, device: {state_is_current: false, state_observed_at: '2026-11-13T14:25:24Z'}}, Date.now());
assert.equal(h.wazuh.cls, 'ok'); assert.equal(h.suricata.cls, 'ok'); assert.equal(h.esp32.cls, 'warn'); assert.match(h.esp32.text, /^Telemetry cũ/);
assert.ok(!/offline/i.test(h.esp32.text));
h = healthModel({monitor: {running: true, last_sync: '2026-11-13T00:00:00Z'}, device: {state_is_current: true}}, Date.now());
assert.equal(h.wazuh.cls, 'warn'); assert.equal(h.esp32.text, 'Telemetry mới');

// 11. Agent view: five questions, certainty tags, NAT never becomes a person, words within budget.
const report = {backend: 'ollama_agent', fallback_reason: null, field_origins: {phat_hien: 'ai_inference', nguyen_nhan: 'ai_inference'},
  sections: [
    {key: 'phat_hien', content: 'Suricata phát hiện đợt SYN vượt ngưỡng tới cổng MQTT. Hệ thống chưa ghi nhận phản ứng nào.'},
    {key: 'lien_quan', items: [
      {label: 'IP nguồn (Suricata thấy)', value: '172.20.0.1', status: 'CONFIRMED', note: 'Đây là gateway mạng Docker (NAT)'},
      {label: 'Tài khoản MQTT / danh tính', value: 'Chưa biết', status: 'UNKNOWN', note: null},
      {label: 'Số gói thực tế', value: 'Chưa biết', status: 'UNKNOWN', note: null}]},
    {key: 'nguyen_nhan', content: 'Giả thuyết: client lỗi hoặc thử nghiệm dồn kết nối.'},
    {key: 'anh_huong_esp32', content: 'Chỉ có dữ liệu mạng thụ động.', ladder: [{key: 'physical_effect', state: 'not_verified'}]},
    {key: 'chua_xac_minh', items: ['Tác động vật lý chưa được người vận hành xác nhận.']},
    {key: 'khuyen_nghi', items: [{code: 'collect_network_evidence', text: 'Đối chiếu alert Suricata.'}, {code: 'monitor', text: 'Tiếp tục theo dõi.'}]}]};
const view = agentView(mk({ai_report: report}, {recommendation: readonlyRec}), null);
assert.equal(view.state, 'ready'); same(view.blocks.map(b => b.key), ['detect', 'who', 'cause', 'impact', 'advice']);
assert.equal(view.blocks[1].chips[0].note, 'Đây là cổng NAT Docker, không phải máy gửi thật.');
assert.equal(view.blocks[3].tag, 'Chỉ có dữ liệu quan sát'); assert.equal(view.blocks[2].tag, 'Giả định phân tích');
assert.match(view.blocks[2].text, /Nếu đây là attacker/);
assert.ok(view.blocks[1].chips.every(c => c.status !== 'UNKNOWN'));
assert.equal(view.blocks[4].items[0].kind.text, 'Chỉ đọc — không cần phê duyệt');
assert.equal(view.blocks[4].items[1].kind.text, 'Theo dõi / analyst', 'a proposal without a SOAR adapter is not presented as automated');
assert.ok(view.words >= 30 && view.words <= 280, 'words=' + view.words);
assert.ok(view.evidence.some(g => g.status === 'UNKNOWN'), 'missing evidence remains reviewable');

// 12. Deterministic fallback is labelled as such, and no report means no invented analysis.
const fb = agentView(mk({ai_report: Object.assign({}, report, {backend: 'deterministic_fallback', fallback_reason: 'provider_error'})}), null);
assert.equal(fb.origin.cls, 'warn'); assert.match(fb.notice, /không tạo được báo cáo hợp lệ/);
assert.equal(agentView(mk(), null).state, 'pending');
assert.equal(agentView(mk(), {error: 'previous_model_report_failed_current_validation'}).state, 'error');
// 13. Software execution remains a confirmed fact without a physical observation.
function withLadder(rule, ladder, investigation = {}) {
  const ai = Object.assign({}, report, {investigation, sections: report.sections.map(s =>
    s.key === 'anh_huong_esp32' ? Object.assign({}, s, {ladder}) : s)});
  return agentView(mk({ai_report: ai}, {}, 'review_required', rule), null);
}
const software = withLadder('110140', [
  {key: 'device_ack', state: 'confirmed', basis: 'Board báo command_executed cùng command_id.'},
  {key: 'physical_effect', state: 'not_verified'}]);
assert.equal(software.blocks[3].tag, 'Đã ghi nhận trong log');
assert.match(software.blocks[3].text, /command_executed/);
assert.ok(!/đèn đã bật/i.test(software.blocks[3].text));

// 14. A denied request and a replay result must remain distinct from first execution.
const denied = withLadder('110101', [
  {key: 'accepted', state: 'denied', basis: 'Broker từ chối publish theo ACL.'},
  {key: 'physical_effect', state: 'not_verified'}]);
assert.equal(denied.blocks[3].tag, 'Đã chặn yêu cầu');
const replay = withLadder('110190', [
  {key: 'dispatched', state: 'confirmed', basis: 'Lệnh đầu được chuyển tiếp. Bản lặp bị Gateway từ chối.'},
  {key: 'device_ack', state: 'confirmed', basis: 'Board báo thực thi lệnh đầu.'}]);
assert.match(replay.blocks[3].text, /lệnh đầu/);
assert.match(replay.blocks[3].text, /Bản lặp bị Gateway từ chối/);
const conflict = withLadder('110101', [
  {key: 'accepted', state: 'denied', basis: 'Có bản ghi từ chối.'},
  {key: 'dispatched', state: 'confirmed', basis: 'Có bản ghi chuyển tiếp.'}]);
assert.equal(conflict.blocks[3].tagCls, 'warn');
assert.match(conflict.blocks[3].text, /Tuy nhiên/);

// 15. Unknowns carry a concrete collection step when the investigation supplies one.
const gaps = withLadder('110170', [], {unknowns: [
  {why: 'Địa chỉ trước NAT chưa được ghi nhận.', fix: 'Đối chiếu log kết nối ở host broker.'}]});
assert.ok(gaps.evidence.some(g => g.rows.some(r => /Cách kiểm tra: Đối chiếu/.test(r.note || ''))));
assert.match(gaps.blocks[2].text, /chưa chứng minh broker bị quá tải/);
console.log('console view-model: 15 groups passed.');
