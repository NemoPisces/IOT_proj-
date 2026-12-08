// Offline tests for the SOAR workflow model shown inside Defender. No browser, network, broker or device.
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const source = fs.readFileSync('scenario-runner/demo/console.js', 'utf8');
const pure = source.split('// BEGIN PURE MODEL')[1].split('// END PURE MODEL')[0];
const box = {}; vm.createContext(box);
vm.runInContext(pure + ';this.api={workflowModel};', box);
const {workflowModel} = box.api;

const NOW = Date.parse('2026-11-13T17:20:00Z');
const ACCOUNT = 'physical01-tester';
const restrictOpt = {code: 'contain_identity', soar_action: 'restrict', mutating: true, executable_after_approval: true};
const n = (key, status, label = '', extra = {}) => Object.assign({key, status, label, output: {}}, extra);
const ts = offsetS => new Date(NOW + offsetS * 1000).toISOString();
const ev = (event_type, offsetS, details = {}) => ({event_type, timestamp: ts(offsetS), details});

function mk({status = 'awaiting_approval', actor = ACCOUNT, rule = '110140', ageS = 60, options = [restrictOpt], approval = n('approval', 'waiting_approval', 'Chờ người vận hành'),
  timeline = [], identity = {account: ACCOUNT, rules: ['topic write lab/requests/physical01-tester/esp32-s3-01', 'topic read lab/devices/esp32-s3-01/state'], restricted: false, checked_at: ts(0)}, nodes = {}}) {
  const base = {alert_received: n('alert_received', 'success'), incident_created: n('incident_created', 'success'),
    ai_analysis: n('ai_analysis', 'success', 'Hoàn tất'), recommendation: n('recommendation', 'success', 'Có đề xuất', {output: {options}}),
    approval, evidence_collection: n('evidence_collection', 'success'), execute_response: n('execute_response', 'pending'),
    verification: n('verification', 'pending'), report_closure: n('report_closure', 'pending')};
  const run = {incident: {id: 'a'.repeat(32), rule_id: rule, actor, status, alert_time: ts(-ageS)},
    nodes: Object.values(Object.assign(base, nodes)), timeline};
  return {run, state: {identity, job: {active: false}, ai_job: {active: false}}};
}
const model = (args) => { const {run, state} = mk(args); return workflowModel(run, state, NOW); };
const step = (m, n) => m.steps[n - 1];
const allText = m => JSON.stringify(m.steps.map(s => [s.summary, s.details.map(d => d.text)]));

// 1. Waiting for approval: the exact sentence, the rights to be blocked, and an explicit confirm button.
let m = model({});
assert.equal(step(m, 3).status, 'waiting');
assert.equal(step(m, 3).summary, 'SOAR đề xuất chặn quyền điều khiển MQTT của tài khoản physical01-tester. Hệ thống chưa thực hiện thay đổi.');
assert.equal(m.headline, step(m, 3).summary);
assert.equal(JSON.stringify(m.actions.approve), JSON.stringify({action: 'contain', account: ACCOUNT}));
assert.equal(m.actions.reject, true);
assert.equal(m.overall.text, 'Chờ phê duyệt');
assert.ok(step(m, 3).details.some(d => d.text === 'Sẽ bị chặn: gửi tin tới kênh lab/requests/physical01-tester/esp32-s3-01.'));
assert.equal(step(m, 4).status, 'not_started'); assert.equal(step(m, 5).status, 'not_started');
assert.equal(step(m, 1).status, 'done');

// 2. Account cannot be verified: no block is offered, and the reason is shown.
m = model({actor: 'unknown-user'});
assert.equal(m.actions.approve, null, 'an unverified account must not be blocked');
assert.equal(step(m, 2).status, 'blocked');
assert.match(step(m, 2).details.map(d => d.text).join(' '), /chưa được xác định chắc chắn/);
assert.equal(m.overall.text, 'Chưa đủ điều kiện xử lý');

// 3. AI proposed only a read-only step: nothing to approve, reason shown.
m = model({options: [{code: 'collect', soar_action: 'collect_network_evidence', mutating: false, executable_after_approval: false}], approval: n('approval', 'skipped', 'Không có hành động thay đổi cần duyệt')});
assert.equal(m.actions.approve, null);
assert.equal(step(m, 2).status, 'done', 'a verified account is a passed check even without an AI proposal');
assert.equal(step(m, 3).status, 'blocked');
assert.match(step(m, 3).details.map(d => d.text).join(' '), /AI chưa đề xuất chặn quyền hợp lệ/);

// 4. Stale alert (older than 10 minutes) cannot be approved even if the backend still shows it as waiting.
m = model({ageS: 900});
assert.equal(m.actions.approve, null, 'stale evidence must not authorise a block');
assert.match(allText(m), /quá 10 phút/);

// 5. Approved and executed, verified by reading the live broker configuration.
const executed = [ev('approval_granted', -30, {action: 'restrict', target: ACCOUNT, operator: 'analyst1'}),
  ev('action_started', -29, {action: 'restrict'}), ev('action_completed', -28, {action: 'restrict', status: 'contained_pending_verification'})];
m = model({status: 'contained_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: executed,
  identity: {account: ACCOUNT, rules: ['topic deny #'], restricted: true, checked_at: ts(0)}});
assert.equal(step(m, 3).status, 'done'); assert.match(step(m, 3).summary, /analyst1/);
assert.equal(step(m, 4).status, 'done');
assert.equal(step(m, 4).summary, 'SOAR đã chặn quyền điều khiển MQTT của tài khoản physical01-tester.');
assert.equal(step(m, 5).status, 'done');
assert.equal(step(m, 5).summary, 'Quyền mới đã được áp dụng. Chưa kiểm chứng bằng lệnh điều khiển thử.');
assert.ok(step(m, 5).details.some(d => /Đã đọc lại cấu hình trên broker/.test(d.text)));
assert.ok(step(m, 5).details.some(d => /Chưa xác minh hiệu quả chặn thực tế/.test(d.text)));
assert.equal(m.overall.text, 'Đã chặn quyền');
assert.equal(m.actions.approve, null, 'no second approval once the block is in place');

// 6b. A broker read taken before the action finished is stale: step 5 must not report failure from it.
m = model({status: 'contained_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: executed,
  identity: {account: ACCOUNT, rules: ['topic write lab/requests/physical01-tester/esp32-s3-01'], restricted: false, checked_at: ts(-60)}});
assert.equal(step(m, 5).status, 'done');
assert.ok(!allText(m).includes('Đọc lại cấu hình chưa thấy quyền bị chặn'));

// 6. Executed but the live read cannot be done: still no claim of verified blocking.
m = model({status: 'contained_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: executed,
  identity: {account: ACCOUNT, error: 'broker_operation_failed_1'}});
assert.equal(step(m, 5).status, 'done');
assert.match(step(m, 5).details.map(d => d.text).join(' '), /Chưa đọc lại được cấu hình hiện tại/);
assert.ok(!allText(m).includes('Đã đọc lại cấu hình'));

// 7. Live read shows the block missing: verification fails and says so.
m = model({status: 'contained_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: executed,
  identity: {account: ACCOUNT, rules: ['topic write lab/requests/physical01-tester/esp32-s3-01'], restricted: false, checked_at: ts(0)}});
assert.equal(step(m, 5).status, 'failed');
assert.equal(m.overall.text, 'Có bước thất bại');

// 8. Execution failed: the step and the cause are shown; verification does not run.
const failedRun = [ev('approval_granted', -30, {action: 'restrict', target: ACCOUNT, operator: 'analyst1'}),
  ev('action_started', -29, {action: 'restrict'}), ev('action_failed', -28, {action: 'restrict', outcome: 'uncertain_reconcile_before_retry'})];
m = model({status: 'action_failed', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: failedRun});
assert.equal(step(m, 4).status, 'failed');
assert.equal(step(m, 4).summary, 'SOAR chưa chặn thành công tài khoản physical01-tester.');
assert.match(step(m, 4).details.map(d => d.text).join(' '), /Nguyên nhân: không chắc việc ghi quyền đã xong/);
assert.equal(step(m, 5).status, 'not_started');
assert.match(m.headline, /chưa chặn thành công/);

// 9. Rejected: nothing is changed, no buttons remain.
const rejectedRun = [ev('approval_rejected', -20, {operator: 'analyst1', reason: 'Không đủ bằng chứng'})];
m = model({approval: n('approval', 'success', 'Người vận hành TỪ CHỐI'), timeline: rejectedRun});
assert.equal(step(m, 3).status, 'rejected');
assert.equal(step(m, 4).status, 'not_started');
assert.match(step(m, 4).summary, /Không thực hiện vì đã bị từ chối/);
assert.equal(m.actions.approve, null); assert.equal(m.actions.reject, false);

// 10. Approved, but SOAR has not started yet: shown as in progress, not as done.
m = model({approval: n('approval', 'success', 'Đã phê duyệt'), timeline: [ev('approval_granted', -5, {action: 'restrict', operator: 'analyst1'})]});
assert.equal(step(m, 4).status, 'running');
assert.equal(m.overall.text, 'Đang thực hiện');
assert.equal(step(m, 5).status, 'not_started');

// 11. A running update is shown as running with the plain sentence.
m = model({approval: n('approval', 'success', 'Đã phê duyệt'), timeline: [ev('approval_granted', -5, {action: 'restrict', operator: 'analyst1'}), ev('action_started', -4, {action: 'restrict'})]});
assert.equal(step(m, 4).summary, 'SOAR đang cập nhật quyền điều khiển của tài khoản physical01-tester.');

// 12. The restore done earlier is not reported as this workflow's block, and restore is never offered.
const restored = [ev('approval_granted', -60, {action: 'restrict', operator: 'a'}), ev('action_completed', -59, {action: 'restrict'}),
  ev('approval_granted', -30, {action: 'restore', operator: 'a'}), ev('action_completed', -29, {action: 'restore'})];
m = model({status: 'restored_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: restored, identity: {account: ACCOUNT, rules: ['topic write lab/requests/physical01-tester/esp32-s3-01'], restricted: false, checked_at: ts(0)}});
assert.equal(step(m, 4).status, 'skipped');
assert.equal(m.actions.restore, null, 'restore is offered only while a block is in place');
// 12b. While the block is in place, restore is offered as a separate action with its own analyst approval.
m = model({status: 'contained_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), timeline: executed,
  identity: {account: ACCOUNT, rules: ['topic deny #'], restricted: true, checked_at: ts(0)}});
assert.equal(JSON.stringify(m.actions.restore), JSON.stringify({action: 'restore_acl', account: ACCOUNT}));

// 13. Broker rejection from before is a detection, not a SOAR block; the two are never confused.
m = model({rule: '110101', actor: ACCOUNT});
assert.match(step(m, 1).details.map(d => d.text).join(' '), /Đó là kết quả của broker, không phải việc SOAR chặn tài khoản/);
assert.equal(step(m, 4).status, 'not_started');

// 13b. Replay (110150): the duplicate request_id from the evidence is shown in step 1.
{
  const r = mk({rule: '110150'});
  r.run.incident.correlation_id = 'fan-R1';
  const mm = workflowModel(r.run, r.state, NOW);
  assert.match(mm.steps[0].details.map(d => d.text).join(' '), /trùng request_id fan-R1/);
  const other = mk({rule: '110140'}); other.run.incident.correlation_id = 'x';
  assert.ok(!workflowModel(other.run, other.state, NOW).steps[0].details.some(d => /trùng request_id/.test(d.text)));
}

// 13c. Replay (110150): step 2 shows the duplicate request_id instead of the generic rights line.
{
  const r = mk({rule: '110150'});
  r.run.incident.correlation_id = 'fan-R1';
  const mm = workflowModel(r.run, r.state, NOW);
  const txt = mm.steps[1].details.map(d => d.text).join(' ');
  assert.match(txt, /2 lệnh gửi tiếp nhau có cùng request_id fan-R1/);
  assert.ok(!/Quyền hiện tại/.test(txt));
}

// 14. Only one response exists in this workflow; default text carries no command-line or broker jargon.
for (const args of [{}, {actor: 'x'}, {timeline: executed, status: 'contained_pending_verification', approval: n('approval', 'success', 'Đã phê duyệt'), identity: {account: ACCOUNT, rules: ['topic deny #'], restricted: true, checked_at: ts(0)}}]) {
  const mm = model(args);
  assert.equal(JSON.stringify(Object.keys(mm.actions).filter(k => !['reject', 'close', 'analyze', 'collect', 'busy', 'approve', 'restore', 'ipBlock', 'ipUnblock', 'confirmPhysical'].includes(k))), '[]');
  assert.doesNotMatch(allText(mm), /docker|sha256|mosquitto|kill -HUP|ACL|soar approve|python -m/i);
}

// 15. Closed incident: finished, no buttons.
m = model({status: 'closed', approval: n('approval', 'skipped', 'Hồ sơ đã đóng')});
assert.equal(step(m, 5).status, 'done'); assert.equal(m.overall.text, 'Đã đóng');
assert.equal(m.actions.approve, null); assert.equal(m.actions.reject, false);

// 16. No run selected: nothing is invented.
const empty = workflowModel(null, {}, NOW);
assert.equal(empty.steps.length, 0); assert.equal(empty.actions.approve, null);

console.log('SOAR workflow view-model: 16 groups passed.');
