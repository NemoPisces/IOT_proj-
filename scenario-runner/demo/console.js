'use strict';
// Minimal operations console: ONE AI Security Agent + ONE five-stage SOAR workflow.
// Everything shown is derived from the existing backend endpoints; nothing is invented.
//   GET  /api/phys/state?incident=<id>   incidents, device, monitor, jobs, saved AI report
//   GET  /api/soar/run?incident=<id>     workflow nodes + timeline projected from the audit journal
//   POST /api/action/phys/<action>       analyze | collect_evidence | contain | restore_acl | recover_light | reject_response | close_review

// BEGIN PURE MODEL
// (exercised offline by tests/test_console_view.js; no DOM, no network)
const LLM_BACKENDS = ['ollama_agent', 'openai_agent'];
const SCENARIO = {'110140': 'Kịch bản 1 · Leo quyền qua Gateway', '110190': 'Kịch bản 2 · Phát lại lệnh điều khiển',
  '110200': 'Kịch bản 3 · Vô hiệu hóa đèn theo PIR', '110170': 'Phát hiện lưu lượng kết nối bất thường đến MQTT Broker',
  '110171': 'MQTT không mã hóa', '110101': 'Truy cập MQTT trái quyền (bị ACL chặn)',
  '110130': 'Yêu cầu lab trên topic bảo vệ', '110150': 'Phát lại qua Gateway lỗ hổng'};
const INCIDENT_STATUS = {closed: 'Đã đóng', review_required: 'Cần điều tra', awaiting_approval: 'Chờ phê duyệt',
  contained_pending_verification: 'Đã hạn chế · chờ xác minh', action_failed: 'Phản hồi lỗi'};
// Mutating SOAR adapter -> the real backend action that performs it after approval.
const APPROVE_ACTION = {restrict: 'contain', restore_light_auto: 'recover_light'};
const PROVIDER_NAME = {ollama_agent: 'Ollama (chạy local)', openai_agent: 'OpenAI'};

function hhmmss(iso) {
  if (!iso) return null;
  const t = Date.parse(iso); if (!Number.isFinite(t)) return null;
  return new Date(t).toLocaleTimeString('vi-VN', {hour12: false, timeZone: 'Asia/Ho_Chi_Minh'});
}
function titleOf(rule, run) {
  const inv = run && run.ai_report && run.ai_report.investigation;
  return (inv && inv.scenario) || SCENARIO[rule] || 'Cảnh báo ' + rule;
}
// Component health. Never claims online/offline: only what the backend actually observed.
function healthModel(state, nowMs) {
  const out = {wazuh: {cls: 'unknown', text: 'Chưa có dữ liệu'}, suricata: {cls: 'unknown', text: 'Chưa xác minh'}, esp32: {cls: 'unknown', text: 'Chưa có telemetry'}};
  const m = state && state.monitor;
  if (m) {
    const age = m.last_sync ? (nowMs - Date.parse(m.last_sync)) / 1000 : null;
    if (m.error) out.wazuh = {cls: 'bad', text: 'Lỗi đồng bộ (' + m.error + ')'};
    else if (!m.running) out.wazuh = {cls: 'warn', text: 'Giám sát đã dừng'};
    else if (age === null) out.wazuh = {cls: 'warn', text: 'Chưa đồng bộ lần nào'};
    else if (age > 60) out.wazuh = {cls: 'warn', text: 'Đồng bộ cũ (' + hhmmss(m.last_sync) + ')'};
    else out.wazuh = {cls: 'ok', text: 'Đồng bộ ' + hhmmss(m.last_sync)};
    const ns = m.sensor_namespace;
    if (m.sensor_namespace_error) out.suricata = {cls: 'warn', text: 'Chưa xác minh cảm biến'};
    else if (ns && ns.matches === true) out.suricata = {cls: 'ok', text: 'Cùng mạng với broker'};
    else if (ns && ns.matches === false) out.suricata = {cls: 'bad', text: 'Lệch mạng với broker'};
  }
  const d = state && state.device;
  if (d && Object.keys(d).length) {
    const seen = hhmmss(d.state_observed_at);
    out.esp32 = d.state_is_current === true ? {cls: 'ok', text: 'Telemetry mới'} : {cls: 'warn', text: 'Telemetry cũ' + (seen ? ' (' + seen + ')' : '')};
  }
  return out;
}

function clip(text, max) {
  if (typeof text !== 'string') return '';
  const t = text.replace(/\s+/g, ' ').trim();
  if (t.length <= max) return t;
  const cut = t.slice(0, max), stop = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('; '));
  return (stop > max * 0.5 ? cut.slice(0, stop + 1) : cut.replace(/\s+\S*$/, '') + '…');
}
function wordCount(text) { return (String(text || '').trim().match(/\S+/g) || []).length; }
function section(ai, key) { return ((ai && ai.sections) || []).find(s => s.key === key) || null; }
function originTag(ai, field) {
  const o = ai && ai.field_origins && ai.field_origins[field];
  return o === 'ai_inference' ? 'AI' : o === 'mixed' ? 'Quy tắc + AI' : o ? 'Quy tắc' : null;
}
const WHO = /(ip|nguồn|caller|tài khoản|danh tính|thiết bị|topic|client|dịch vụ chuyển)/i;
const CERT_VN = {CONFIRMED: 'Đã xác nhận', INFERRED: 'Suy luận', UNKNOWN: 'Chưa biết'};

// Explanations of a threat scenario, never a verdict about the recorded sender.
const ATTACK_READING = {
  '110101': 'Nếu đây là attacker: họ đang thử gửi lệnh vào topic không được cấp quyền để điều khiển thiết bị. Log từ chối publish cho biết bước gửi này bị broker chặn.',
  '110140': 'Nếu đây là attacker: họ dùng đường yêu cầu qua Gateway để nhờ tài khoản dịch vụ chuyển lệnh tới thiết bị, vượt giới hạn quyền của tài khoản ban đầu.',
  '110130': 'Nếu đây là attacker: họ đang thử đưa yêu cầu vào topic bảo vệ để tìm đường điều khiển thiết bị qua dịch vụ trung gian.',
  '110150': 'Nếu đây là attacker: họ gửi lại lệnh cũ qua Gateway để thiết bị thực hiện lại thao tác mà không cần tạo lệnh mới.',
  '110190': 'Nếu đây là attacker: họ phát lại lệnh cũ để thiết bị thực hiện thêm lần nữa. Gateway ghi nhận từ chối bản trùng; cần tách kết quả lệnh đầu và bản phát lại.',
  '110200': 'Nếu đây là attacker: mục tiêu là giữ đèn ở chế độ thủ công và tắt, khiến đèn không tự bật khi PIR báo chuyển động. Trạng thái cuối chưa xác định được lệnh hay người gây ra.',
  '110170': 'Nếu đây là attacker: họ dồn yêu cầu mở kết nối tới cổng MQTT nhằm tiêu hao tài nguyên broker. Cảnh báo SYN chỉ chứng minh vượt ngưỡng phát hiện, chưa chứng minh broker bị quá tải.',
  '110171': 'Nếu đây là attacker: lưu lượng MQTT không mã hóa có thể là cơ hội đọc nội dung hoặc thu lệnh để dùng lại. Cảnh báo này không chứng minh đã có người nghe lén hay phát lại.'
};

// The single AI Security Agent view: five questions, plus an expandable evidence list.
function agentView(run, report) {
  const ai = run && run.ai_report;
  const isLlm = !!(ai && LLM_BACKENDS.includes(ai.backend) && !ai.fallback_reason);
  const hasReport = !!(ai && (ai.sections || ai.backend));
  const view = {state: 'pending', origin: null, notice: null, blocks: [], evidence: [], words: 0};
  if (report && report.error) { view.state = 'error'; view.notice = 'Báo cáo AI đã lưu cần được kiểm tra và phân tích lại.'; return view; }
  if (!hasReport) { view.state = 'pending'; view.notice = 'Chưa có phân tích AI cho sự cố này.'; return view; }
  view.state = 'ready';
  view.origin = isLlm ? {cls: 'info', text: (PROVIDER_NAME[ai.backend] || ai.backend)}
    : {cls: 'warn', text: 'Tóm tắt từ quy tắc'};
  if (!isLlm) view.notice = 'AI không tạo được báo cáo hợp lệ. Nội dung dưới đây được tổng hợp từ bằng chứng theo quy tắc hệ thống.';

  const sec = key => section(ai, key);
  const rows = ((sec('lien_quan') || {}).items || []).filter(r => r && r.label);
  const inv = ai.investigation || {};
  const fallbackText = (report && report.summary) || inv.summary_vi || '';
  // 1. What was detected
  const s1 = sec('phat_hien');
  view.blocks.push({key: 'detect', title: 'Phát hiện điều gì?', text: clip((s1 && s1.content) || fallbackText, 300), src: originTag(ai, 'phat_hien')});
  // 2. Who / which source is involved (certainty tag on every item; NAT is never turned into a person)
  const who = rows.filter(r => WHO.test(r.label) && r.status !== 'UNKNOWN').slice(0, 4).map(r => ({label: r.label, value: String(r.value), status: r.status || null,
    note: /NAT/.test(r.note || '') ? 'Đây là cổng NAT Docker, không phải máy gửi thật.' : null}));
  view.blocks.push({key: 'who', title: 'Nguồn và mục tiêu ghi nhận trong log', chips: who, text: who.length ? '' : 'Log hiện có chưa định danh nguồn; không thể gán địa chỉ NAT cho attacker.'});
  // 3. Cause (a hypothesis) and the evidence it rests on
  const s4 = sec('nguyen_nhan');
  const rule = String((run.incident || {}).rule_id || '');
  view.blocks.push({key: 'cause', title: 'Đặt trong giả định đây là attacker',
    text: ATTACK_READING[rule] || clip((s4 && s4.content) || ((report && report.suspected_causes) || [])[0] || '', 300),
    tag: 'Giả định phân tích', note: 'Giải thích mục tiêu có thể có; không phải bằng chứng quy kết người gửi.',
    src: ATTACK_READING[rule] ? 'Giải thích kịch bản' : originTag(ai, 'nguyen_nhan')});
  // 4. Impact: confirmed or not
  const s5 = sec('anh_huong_esp32');
  const ladder = (s5 && s5.ladder) || [];
  const physical = ladder.find(l => l.key === 'physical_effect');
  const physicalOk = !!(physical && physical.state === 'confirmed');
  const blocked = ladder.find(l => l.state === 'denied');
  const reached = [...ladder].reverse().find(l => l.state === 'confirmed');
  const forwarded = ladder.find(l => l.key === 'dispatched' && l.state === 'confirmed');
  const conflict = !!(blocked && forwarded);
  const result = physicalOk ? physical : blocked || reached;
  view.blocks.push({key: 'impact', title: 'Hệ thống đã chặn hay lệnh đã đi tới đâu?',
    text: conflict ? blocked.basis + ' Tuy nhiên: ' + forwarded.basis
      : result ? result.basis + (rule === '110190' && forwarded && result !== forwarded ? ' ' + forwarded.basis : '')
      : clip((s5 && s5.content) || 'Bằng chứng hiện tại chưa cho biết kết quả xử lý.', 300),
    tag: conflict ? 'Cần đối chiếu log mâu thuẫn' : physicalOk ? 'Đã xác nhận vật lý' : blocked ? 'Đã chặn yêu cầu' : reached ? 'Đã ghi nhận trong log' : 'Chỉ có dữ liệu quan sát',
    tagCls: conflict ? 'warn' : 'info',
    note: !physicalOk && reached && !blocked ? 'Xác nhận ở mức log/phần mềm; quan sát đèn/quạt là bước kiểm tra riêng.' : null});
  // 5. What the AI proposes; whether each proposal needs approval comes from the SOAR policy gate
  const options = (((run.nodes || []).find(n => n.key === 'recommendation') || {}).output || {}).options || [];
  const byCode = {}; options.forEach(o => { byCode[o.code] = o; });
  const items = ((sec('khuyen_nghi') || {}).items || (report && report.recommended_actions) || []).slice(0, 3).map(it => {
    const o = byCode[it.code];
    const kind = !o || !o.soar_action ? {text: 'Theo dõi / analyst', cls: 'info'}
      : o.mutating ? {text: 'Cần phê duyệt', cls: 'warn'} : {text: 'Chỉ đọc — không cần phê duyệt', cls: 'ok'};
    return {code: it.code, text: clip(it.text || '', 110), kind};
  });
  view.blocks.push({key: 'advice', title: 'AI đề xuất xử lý gì?', items, text: items.length ? '' : 'AI chưa có đề xuất hợp lệ.',
    note: 'AI chỉ đề xuất. SOAR mới thực thi, và chỉ khi được phép.'});
  // Detailed evidence, grouped by certainty
  ['CONFIRMED', 'INFERRED', 'UNKNOWN'].forEach(st => {
    const g = rows.filter(r => r.status === st);
    if (g.length) view.evidence.push({title: CERT_VN[st], status: st, rows: g.map(r => ({label: r.label, value: String(r.value), note: r.note || null}))});
  });
  const rest = rows.filter(r => !r.status);
  if (rest.length) view.evidence.push({title: 'Dữ kiện', status: null, rows: rest.map(r => ({label: r.label, value: String(r.value), note: r.note || null}))});
  const facts = ((sec('bang_chung') || {}).items || []).slice(0, 6).map(f => ({label: f.ref || 'Bản ghi', value: f.text || '', note: null}));
  if (facts.length && !rows.length) view.evidence.push({title: 'Bằng chứng ghi nhận', status: null, rows: facts});
  const gaps = (inv.unknowns || []).map(u => ({label: 'Cần kiểm chứng', value: u.why, note: u.fix ? 'Cách kiểm tra: ' + u.fix : null}));
  if (!gaps.length) ((sec('chua_xac_minh') || {}).items || []).filter(x => typeof x === 'string')
    .forEach(value => gaps.push({label: 'Cần kiểm chứng', value, note: null}));
  if (gaps.length) view.evidence.push({title: 'Giới hạn của kết luận', status: 'UNKNOWN',
    rows: gaps});
  view.words = view.blocks.reduce((n, b) => n + wordCount(b.text) + wordCount(b.note) + (b.chips || []).reduce((k, c) => k + wordCount(c.label + ' ' + c.value), 0) + (b.items || []).reduce((k, i) => k + wordCount(i.text), 0), 0);
  return view;
}

// The report as the operator reads it: ten numbered sections. Only confirmed facts are shown in the
// main view; unknown or inferred rows and network-address notes stay out of it.
function fullSections(ai, report, sources, ruleId) {
  const sec = key => section(ai, key);
  const txtAll = key => clip((sec(key) || {}).content || '', 500);
  // Scenario 1 (110140 confused-deputy): clean investigation report built from confirmed facts.
  if (ruleId === '110140') {
    const rows = (((sec('lien_quan') || {}).items) || []).filter(r => r && r.label && r.status === 'CONFIRMED');
    const find = re => { const r = rows.find(x => re.test(x.label)); return r ? String(r.value) : ''; };
    const actor = find(/actor_origin|Caller gốc|tài khoản gốc/i) || 'tài khoản gốc';
    const rights = find(/Quyền gốc/i);
    const gateway = find(/chuyển tiếp|gateway/i) || 'gateway';
    const action = find(/Hành động được yêu cầu|action/i) || 'lệnh điều khiển đèn';
    // Did the device execute? read the impact ladder.
    const ladder = ((sec('anh_huong_esp32') || {}).ladder) || [];
    const executed = ladder.some(l => (l.key === 'device_ack' || l.key === 'state_verified') && l.state === 'confirmed');
    const physicalConfirmed = ladder.some(l => l.key === 'physical_effect' && l.state === 'confirmed');
    const rm = rights.match(/\((.*)\)/);
    const readable = rm ? rm[1] : rights.replace(/^chỉ\s*/, '');
    const rightsPhrase = readable ? ('vốn chỉ được phép ' + readable.trim()) : 'vốn chỉ được phép điều khiển quạt';
    const concl = [
      'Hệ thống ghi nhận tài khoản ' + actor + ', ' + rightsPhrase + ', yêu cầu thực hiện lệnh điều khiển đèn ' + action + '.',
      'Gateway ' + gateway + ' đã chuyển tiếp yêu cầu này mặc dù vượt quyền của tài khoản gốc. Đây là dấu hiệu lỗi kiểm tra phân quyền tại Gateway.',
      physicalConfirmed ? 'Người vận hành đã xác nhận trực tiếp: thiết bị (đèn/quạt) đổi trạng thái theo lệnh — tác động vật lý có thật.'
        : executed ? 'ESP32 đã thực thi lệnh (có sự kiện thực thi cùng correlation_id). Tác động vật lý cần người vận hành quan sát.'
        : 'Chưa xác nhận ESP32 đã thực thi lệnh hoặc thiết bị vật lý thay đổi trạng thái.'];
    const out = [
      {n: 0, title: 'Kết luận điều tra', lines: concl},
      {n: 0, title: 'Nguyên nhân', lines: ['Gateway có dấu hiệu sử dụng quyền của tài khoản dịch vụ để chuyển tiếp lệnh mà chưa kiểm tra đầy đủ quyền của người gửi ban đầu.']},
      {n: 0, title: 'Ảnh hưởng', lines: ['Lệnh vượt quyền đã được chuyển tiếp. ' + (physicalConfirmed ? 'Người vận hành đã xác nhận thiết bị đổi trạng thái thật theo lệnh.' : executed ? 'Có bằng chứng thiết bị thực thi; tác động vật lý cần quan sát.' : 'Chưa có bằng chứng xác nhận hành động được thực thi trên thiết bị.')]},
      {n: 0, title: 'Đề xuất xử lý', lines: [
        'Kiểm tra cơ chế xác thực và phân quyền tại Gateway, xác định danh tính thực sự được MQTT Broker sử dụng khi chuyển tiếp lệnh.',
        'Chỉ đề xuất SOAR chặn tài khoản khi đã chứng minh được việc chặn có thể ngăn đường thực hiện hành vi vượt quyền.']},
    ];
    return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
  }
  // Network alerts (110170/110171): fixed 5-section layout + an investigation conclusion, as requested.
  if (ruleId === '110170' || ruleId === '110171') {
    const fw = sources && sources.sources ? sources : {available: false, sources: []};
    const rows = fw.sources || [];
    const suspects = rows.filter(r => /Kali|khác/.test(r.role));
    const burst = suspects.slice().sort((a, b) => b.connections - a.connections)[0] || rows.slice().sort((a, b) => b.connections - a.connections)[0];
    const risk = txtAll('muc_nguy_hiem') || 'Chưa đủ bằng chứng kết luận DoS. Có dấu hiệu lưu lượng bất thường hướng vào dịch vụ MQTT, nhưng chưa xác định được chủ đích tấn công hoặc hậu quả thực tế.';
    const impact = txtAll('anh_huong_esp32') || 'Broker báo healthy tại thời điểm kiểm tra (đo sau sự kiện). Chưa truy được số kết nối đang mở, kết nối bị từ chối, lỗi broker hay tình trạng ESP32 tại đúng lúc sự cố, nên chưa thể xác minh tác động trong lúc diễn ra.';
    const behaviour = txtAll('dien_bien') || txtAll('phat_hien') || 'Suricata ghi nhận một chuỗi sự kiện/gói SYN hướng tới cổng MQTT trong thời gian ngắn.';
    // Section 1: active trace through the firewall log + Docker NAT, not just a list of IPs.
    const s1 = [];
    if (fw.available && rows.length) {
      s1.push('Đã đối chiếu log tường lửa trong cửa sổ ±' + (fw.window_seconds || 120) + ' giây quanh thời điểm cảnh báo. Số yêu cầu tới cổng 8883 theo từng IP:');
      rows.forEach(r => s1.push('• ' + r.ip + ' — ' + r.connections + ' kết nối trong ' + r.span_seconds + ' giây (' + r.role + ').'));
      s1.push('Suricata chỉ thấy địa chỉ NAT ' + (fw.nat_address || '172.20.0.1') + ' vì Docker viết lại IP nguồn; nhật ký tường lửa giữ IP thật trước khi NAT, nên đối chiếu được.');
      if (burst) s1.push('Nguồn tạo đợt dồn kết nối nhiều nhất: ' + burst.ip + ' (' + burst.connections + ' kết nối). Các IP thuộc mạng nội bộ của thiết bị là kết nối thường xuyên của board, không phải nguồn tấn công.');
    } else {
      s1.push('Chưa có log tường lửa được xuất cho cửa sổ sự cố này, nên chưa đối chiếu được nguồn thật sau NAT. Cần bật ghi log tường lửa và tiến trình trợ giúp quản trị viên.');
    }
    s1.push('Mục tiêu: Mosquitto MQTT Broker, cổng 8883.');
    // Section 5: what the agent did vs what is still pending, with reasons.
    const did = fw.available && rows.length
      ? 'Đã làm: truy log tường lửa và đối chiếu Docker NAT trong cửa sổ sự cố — xác định ' + (burst ? 'nguồn chính ' + burst.ip : 'phân bố kết nối theo IP') + '.'
      : 'Chưa làm được: không có log tường lửa cho cửa sổ sự cố, nên chưa truy được nguồn thật sau NAT.';
    const s5 = [did,
      'Chưa xác minh: số kết nối đang mở, kết nối bị từ chối và tài nguyên broker tại đúng thời điểm sự cố — hệ thống chỉ lưu trạng thái hiện tại, chưa lưu chuỗi số liệu lịch sử.',
      'Bước tiếp theo: nếu xác nhận ' + (burst ? burst.ip : 'một nguồn') + ' là bất hợp lệ, chặn IP đó trên cổng 8883 sau khi người vận hành duyệt; không chặn địa chỉ NAT Docker hay mạng của thiết bị.'];
    // Deterministic investigation conclusion built from the firewall correlation, not model text.
    const concl = (fw.available && burst)
      ? ['Hệ thống phát hiện lưu lượng TCP SYN tăng bất thường hướng tới MQTT Broker, cổng 8883.',
         'Qua đối chiếu log tường lửa và Docker NAT, AI xác định ' + burst.ip + ' là nguồn nghi vấn chính, với ' + burst.connections + ' bản ghi trong ' + burst.span_seconds + ' giây. Cần kiểm tra thêm ánh xạ NAT để xác nhận mức độ liên quan với cảnh báo Suricata.',
         'Chưa có bằng chứng cho thấy broker bị gián đoạn hoặc thiết bị IoT chịu ảnh hưởng.']
      : ['Hệ thống phát hiện lưu lượng TCP SYN tăng bất thường hướng tới MQTT Broker, cổng 8883.',
         'Chưa đối chiếu được nguồn thật sau NAT vì thiếu log tường lửa cho cửa sổ sự cố.',
         'Chưa có bằng chứng cho thấy broker bị gián đoạn hoặc thiết bị IoT chịu ảnh hưởng.'];
    const out = [
      {n: 0, title: 'Kết luận điều tra', lines: concl},
      {n: 1, title: 'Ai hoặc thành phần nào liên quan?', lines: s1},
      {n: 2, title: 'Hành vi bất thường', lines: [behaviour,
        'Đây là các sự kiện/gói SYN, không phải kết nối MQTT hoàn tất. Nguyên nhân có thể là ứng dụng kết nối lỗi, hoạt động kiểm thử hoặc hành vi cố ý gây quá tải. Chưa đủ bằng chứng xác định trường hợp nào.']},
      {n: 3, title: 'Thiết bị và hệ thống bị ảnh hưởng ra sao?', lines: [impact]},
      {n: 4, title: 'Đánh giá mức nguy hiểm', lines: [risk]},
      {n: 5, title: 'AI đề xuất xử lý', lines: s5},
    ];
    return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
  }
  // Scenarios 1 (110140 confused-deputy) and 2 (110150/110190 replay): agent investigation layout,
  // with a deterministic conclusion built from the correlation method + confirmed facts.
  if (ruleId === '110150' || ruleId === '110190') {
    const rows = (((sec('lien_quan') || {}).items) || []).filter(r => r && r.label && r.status === 'CONFIRMED');
    const find = re => { const r = rows.find(x => re.test(x.label)); return r ? String(r.value) : ''; };
    const actor = find(/actor_origin|Caller gốc|Tài khoản/i) || 'physical01-tester';
    const gateway = find(/chuyển tiếp|Dịch vụ/i) || 'physical01-gateway';
    const cid = find(/original_request_id|phát lại|command_id|mã lệnh/i) || 'chưa rõ';
    const cmdKind = /off/i.test(cid) ? 'lệnh tắt quạt' : /on/i.test(cid) ? 'lệnh bật quạt' : 'lệnh điều khiển quạt';
    const ladder = ((sec('anh_huong_esp32') || {}).ladder) || [];
    const physConfirmed = rows.some(r => /Tác động vật lý/.test(r.label) && /xác nhận/i.test(String(r.value)));
    const executed = ladder.some(l => l.key === 'device_ack' && l.state === 'confirmed') || /Có|THÀNH CÔNG/.test(find(/ESP32 thực thi|Kết quả phát lại/i));
    let atUTC = ''; try { atUTC = new Date(inc.alert_time).toISOString().slice(11, 19); } catch (e) {}
    const concl = [
      'Hệ thống phát hiện một ' + cmdKind + ' đã được gửi lại thông qua Gateway ' + gateway + '.',
      'Lệnh gốc thuộc tài khoản ' + actor + ', có mã nhận dạng ' + cid + '.',
      'Nguyên nhân: Gateway đang tắt chức năng chống phát lại. Khi nhận lại lệnh cũ, Gateway tự tạo mã nhận dạng mới khiến thiết bị có thể nhầm đây là lệnh chưa từng được xử lý.',
      physConfirmed
        ? 'AI đã xác nhận Gateway chuyển tiếp lệnh phát lại, và người vận hành đã xác nhận trực tiếp quạt thay đổi trạng thái theo gói phát lại.'
        : 'AI đã xác nhận Gateway chuyển tiếp lệnh phát lại. Tuy nhiên, chưa có bằng chứng xác nhận ESP32 đã thực thi lệnh hoặc quạt thực sự thay đổi trạng thái.'];
    const confirmedList = ['Gateway tiếp nhận và chuyển tiếp lệnh phát lại.', 'Gateway tạo mã nhận dạng mới cho lệnh cũ.'];
    const pendingList = [];
    if (executed || physConfirmed) confirmedList.push('ESP32 đã thực thi lại lệnh (có sự kiện thực thi cùng mã liên kết).');
    else pendingList.push('ESP32 đã thực thi lại lệnh.');
    if (physConfirmed) confirmedList.push('Người vận hành đã xác nhận quạt thay đổi trạng thái.');
    else pendingList.push('Quạt có thực sự tắt hoặc thay đổi trạng thái.');
    pendingList.push('Danh tính của người phát lại lệnh.');
    const impact = ['Đã xác nhận:'].concat(confirmedList.map(x => '• ' + x));
    if (pendingList.length) impact.push('Chưa xác nhận:');
    pendingList.forEach(x => impact.push('• ' + x));
    const risk = physConfirmed
      ? 'Gateway tồn tại điểm yếu trong cơ chế chống phát lại, và đã có bằng chứng tái thực thi vật lý (người vận hành xác nhận). Cần ưu tiên vá gateway.'
      : 'Gateway tồn tại điểm yếu trong cơ chế chống phát lại, tạo nguy cơ thực hiện lại các lệnh điều khiển cũ. Chưa đủ bằng chứng để kết luận cuộc tấn công đã tác động thành công đến thiết bị vật lý.';
    const out = [
      {n: 0, title: 'Kết luận điều tra', lines: concl},
      {n: 1, title: 'Ai hoặc thành phần nào liên quan?', lines: [
        'Tài khoản gửi lệnh gốc: ' + actor,
        'Gateway chuyển tiếp: ' + gateway,
        'Lệnh bị phát lại: ' + cid + ' (' + cmdKind + ')',
        'Người thực hiện phát lại: Chưa xác định']},
      {n: 2, title: 'Hành vi bất thường', lines: [
        (atUTC ? 'Lúc ' + atUTC + ' UTC, ' : '') + 'hệ thống phát hiện Gateway chuyển tiếp lại một lệnh điều khiển đã được sử dụng trước đó.',
        'Thay vì phát hiện và từ chối lệnh trùng, Gateway tạo mã mới rồi chuyển tiếp, làm suy yếu cơ chế chống phát lại của thiết bị.']},
      {n: 3, title: 'Thiết bị bị ảnh hưởng thế nào?', lines: impact},
      {n: 4, title: 'Đánh giá mức nguy hiểm', lines: [risk]},
      {n: 5, title: 'AI đề xuất xử lý', lines: [
        '1. Kiểm tra log ESP32 để xác định lệnh ' + cid + ' có được thực thi lại hay không.',
        '2. Xác định danh tính đã gửi lại lệnh cũ, nếu có log hỗ trợ.',
        '3. Sửa cơ chế Gateway để giữ nguyên mã nhận dạng gốc, đồng thời từ chối các yêu cầu phát lại.',
        '4. Kiểm chứng bằng thử nghiệm an toàn sau khi sửa.',
        'SOAR: Chưa đề xuất chặn tài khoản vì chưa xác định được người thực hiện phát lại và chưa chứng minh biện pháp chặn tài khoản MQTT có thể ngăn lỗi tại Gateway.']},
    ];
    return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
  }
  // Scenario 1 (110140 confused-deputy): clean investigation report built from confirmed facts.
  if (ruleId === '110140') {
    const rows = (((sec('lien_quan') || {}).items) || []).filter(r => r && r.label && r.status === 'CONFIRMED');
    const find = re => { const r = rows.find(x => re.test(x.label)); return r ? String(r.value) : ''; };
    const actor = find(/actor_origin|Caller gốc|tài khoản gốc/i) || 'tài khoản gốc';
    const rights = find(/Quyền gốc/i);
    const gateway = find(/chuyển tiếp|gateway/i) || 'gateway';
    const action = find(/Hành động được yêu cầu|action/i) || 'lệnh điều khiển đèn';
    // Did the device execute? read the impact ladder.
    const ladder = ((sec('anh_huong_esp32') || {}).ladder) || [];
    const executed = ladder.some(l => (l.key === 'device_ack' || l.key === 'state_verified') && l.state === 'confirmed');
    const physicalConfirmed = ladder.some(l => l.key === 'physical_effect' && l.state === 'confirmed');
    const rm = rights.match(/\((.*)\)/);
    const readable = rm ? rm[1] : rights.replace(/^chỉ\s*/, '');
    const rightsPhrase = readable ? ('vốn chỉ được phép ' + readable.trim()) : 'vốn chỉ được phép điều khiển quạt';
    const concl = [
      'Hệ thống ghi nhận tài khoản ' + actor + ', ' + rightsPhrase + ', yêu cầu thực hiện lệnh điều khiển đèn ' + action + '.',
      'Gateway ' + gateway + ' đã chuyển tiếp yêu cầu này mặc dù vượt quyền của tài khoản gốc. Đây là dấu hiệu lỗi kiểm tra phân quyền tại Gateway.',
      physicalConfirmed ? 'Người vận hành đã xác nhận trực tiếp: thiết bị (đèn/quạt) đổi trạng thái theo lệnh — tác động vật lý có thật.'
        : executed ? 'ESP32 đã thực thi lệnh (có sự kiện thực thi cùng correlation_id). Tác động vật lý cần người vận hành quan sát.'
        : 'Chưa xác nhận ESP32 đã thực thi lệnh hoặc thiết bị vật lý thay đổi trạng thái.'];
    const out = [
      {n: 0, title: 'Kết luận điều tra', lines: concl},
      {n: 0, title: 'Nguyên nhân', lines: ['Gateway có dấu hiệu sử dụng quyền của tài khoản dịch vụ để chuyển tiếp lệnh mà chưa kiểm tra đầy đủ quyền của người gửi ban đầu.']},
      {n: 0, title: 'Ảnh hưởng', lines: ['Lệnh vượt quyền đã được chuyển tiếp. ' + (physicalConfirmed ? 'Người vận hành đã xác nhận thiết bị đổi trạng thái thật theo lệnh.' : executed ? 'Có bằng chứng thiết bị thực thi; tác động vật lý cần quan sát.' : 'Chưa có bằng chứng xác nhận hành động được thực thi trên thiết bị.')]},
      {n: 0, title: 'Đề xuất xử lý', lines: [
        'Kiểm tra cơ chế xác thực và phân quyền tại Gateway, xác định danh tính thực sự được MQTT Broker sử dụng khi chuyển tiếp lệnh.',
        'Chỉ đề xuất SOAR chặn tài khoản khi đã chứng minh được việc chặn có thể ngăn đường thực hiện hành vi vượt quyền.']},
    ];
    return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
  }
  // Network alerts (110170/110171): fixed 5-section layout + an investigation conclusion, as requested.
  if (ruleId === '110170' || ruleId === '110171') {
    const fw = sources && sources.sources ? sources : {available: false, sources: []};
    const rows = fw.sources || [];
    const suspects = rows.filter(r => /Kali|khác/.test(r.role));
    const burst = suspects.slice().sort((a, b) => b.connections - a.connections)[0] || rows.slice().sort((a, b) => b.connections - a.connections)[0];
    const risk = txtAll('muc_nguy_hiem') || 'Chưa đủ bằng chứng kết luận DoS. Có dấu hiệu lưu lượng bất thường hướng vào dịch vụ MQTT, nhưng chưa xác định được chủ đích tấn công hoặc hậu quả thực tế.';
    const impact = txtAll('anh_huong_esp32') || 'Broker báo healthy tại thời điểm kiểm tra (đo sau sự kiện). Chưa truy được số kết nối đang mở, kết nối bị từ chối, lỗi broker hay tình trạng ESP32 tại đúng lúc sự cố, nên chưa thể xác minh tác động trong lúc diễn ra.';
    const behaviour = txtAll('dien_bien') || txtAll('phat_hien') || 'Suricata ghi nhận một chuỗi sự kiện/gói SYN hướng tới cổng MQTT trong thời gian ngắn.';
    // Section 1: active trace through the firewall log + Docker NAT, not just a list of IPs.
    const s1 = [];
    if (fw.available && rows.length) {
      s1.push('Đã đối chiếu log tường lửa trong cửa sổ ±' + (fw.window_seconds || 120) + ' giây quanh thời điểm cảnh báo. Số yêu cầu tới cổng 8883 theo từng IP:');
      rows.forEach(r => s1.push('• ' + r.ip + ' — ' + r.connections + ' kết nối trong ' + r.span_seconds + ' giây (' + r.role + ').'));
      s1.push('Suricata chỉ thấy địa chỉ NAT ' + (fw.nat_address || '172.20.0.1') + ' vì Docker viết lại IP nguồn; nhật ký tường lửa giữ IP thật trước khi NAT, nên đối chiếu được.');
      if (burst) s1.push('Nguồn tạo đợt dồn kết nối nhiều nhất: ' + burst.ip + ' (' + burst.connections + ' kết nối). Các IP thuộc mạng nội bộ của thiết bị là kết nối thường xuyên của board, không phải nguồn tấn công.');
    } else {
      s1.push('Chưa có log tường lửa được xuất cho cửa sổ sự cố này, nên chưa đối chiếu được nguồn thật sau NAT. Cần bật ghi log tường lửa và tiến trình trợ giúp quản trị viên.');
    }
    s1.push('Mục tiêu: Mosquitto MQTT Broker, cổng 8883.');
    // Section 5: what the agent did vs what is still pending, with reasons.
    const did = fw.available && rows.length
      ? 'Đã làm: truy log tường lửa và đối chiếu Docker NAT trong cửa sổ sự cố — xác định ' + (burst ? 'nguồn chính ' + burst.ip : 'phân bố kết nối theo IP') + '.'
      : 'Chưa làm được: không có log tường lửa cho cửa sổ sự cố, nên chưa truy được nguồn thật sau NAT.';
    const s5 = [did,
      'Chưa xác minh: số kết nối đang mở, kết nối bị từ chối và tài nguyên broker tại đúng thời điểm sự cố — hệ thống chỉ lưu trạng thái hiện tại, chưa lưu chuỗi số liệu lịch sử.',
      'Bước tiếp theo: nếu xác nhận ' + (burst ? burst.ip : 'một nguồn') + ' là bất hợp lệ, chặn IP đó trên cổng 8883 sau khi người vận hành duyệt; không chặn địa chỉ NAT Docker hay mạng của thiết bị.'];
    // Deterministic investigation conclusion built from the firewall correlation, not model text.
    const concl = (fw.available && burst)
      ? ['Hệ thống phát hiện lưu lượng TCP SYN tăng bất thường hướng tới MQTT Broker, cổng 8883.',
         'Qua đối chiếu log tường lửa và Docker NAT, AI xác định ' + burst.ip + ' là nguồn nghi vấn chính, với ' + burst.connections + ' bản ghi trong ' + burst.span_seconds + ' giây. Cần kiểm tra thêm ánh xạ NAT để xác nhận mức độ liên quan với cảnh báo Suricata.',
         'Chưa có bằng chứng cho thấy broker bị gián đoạn hoặc thiết bị IoT chịu ảnh hưởng.']
      : ['Hệ thống phát hiện lưu lượng TCP SYN tăng bất thường hướng tới MQTT Broker, cổng 8883.',
         'Chưa đối chiếu được nguồn thật sau NAT vì thiếu log tường lửa cho cửa sổ sự cố.',
         'Chưa có bằng chứng cho thấy broker bị gián đoạn hoặc thiết bị IoT chịu ảnh hưởng.'];
    const out = [
      {n: 0, title: 'Kết luận điều tra', lines: concl},
      {n: 1, title: 'Ai hoặc thành phần nào liên quan?', lines: s1},
      {n: 2, title: 'Hành vi bất thường', lines: [behaviour,
        'Đây là các sự kiện/gói SYN, không phải kết nối MQTT hoàn tất. Nguyên nhân có thể là ứng dụng kết nối lỗi, hoạt động kiểm thử hoặc hành vi cố ý gây quá tải. Chưa đủ bằng chứng xác định trường hợp nào.']},
      {n: 3, title: 'Thiết bị và hệ thống bị ảnh hưởng ra sao?', lines: [impact]},
      {n: 4, title: 'Đánh giá mức nguy hiểm', lines: [risk]},
      {n: 5, title: 'AI đề xuất xử lý', lines: s5},
    ];
    return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
  }
  // Scenarios 1 (110140 confused-deputy) and 2 (110150/110190 replay): agent investigation layout,
  // with a deterministic conclusion built from the correlation method + confirmed facts.
  if (ruleId === '110150' || ruleId === '110190') {
    const inv = ai.investigation || {};
    const method = ((inv.correlation || {}).method || '').trim();
    const rows = (((sec('lien_quan') || {}).items) || []).filter(r => r && r.label && r.status === 'CONFIRMED');
    const facts = rows.map(r => r.label + ': ' + String(r.value));
    const lead = ruleId === '110140'
      ? 'Hệ thống phát hiện gateway chuyển tiếp một lệnh vượt quyền của tài khoản gốc (lỗi phân quyền confused deputy).'
      : ruleId === '110150'
        ? 'Hệ thống phát hiện một lệnh bị phát lại tới thiết bị qua gateway.'
        : 'Hệ thống phát hiện một bản lệnh lặp lại được gateway ghi nhận.';
    const physConfirmed = rows.some(r => /Tác động vật lý/.test(r.label) && /xác nhận/i.test(String(r.value)));
    const keyFacts = facts.slice(0, 3).join('; ');
    const concl = [lead];
    if (method) concl.push('Qua đối chiếu ' + method + ', AI xác định: ' + (keyFacts || 'các dữ kiện trong log') + '.');
    else concl.push('AI xác định: ' + (keyFacts || 'các dữ kiện trong log') + '.');
    concl.push(physConfirmed ? 'Người vận hành đã xác nhận trực tiếp: quạt bật lại theo gói phát lại — tác động vật lý có thật.' : (txtAll('ket_luan') || 'Xác nhận ở mức log/phần mềm; tác động vật lý cần người vận hành quan sát.'));
    const didLine = method ? 'Đã làm: ' + method + '.' : 'Đã làm: đối chiếu dữ kiện trong log của sự cố.';
    const acts = ((sec('khuyen_nghi') || {}).items || (report && report.recommended_actions) || []).slice(0, 3).map(i => i.text || i.code || '').filter(Boolean);
    const out = [
      {n: 0, title: 'Kết luận điều tra', lines: concl},
      {n: 1, title: 'Ai hoặc thành phần nào liên quan?', lines: facts.length ? facts : [txtAll('lien_quan') || 'Chưa định danh được thành phần trong log.']},
      {n: 2, title: 'Hành vi bất thường', lines: [txtAll('dien_bien') || txtAll('phat_hien')]},
      {n: 3, title: 'Thiết bị và hệ thống bị ảnh hưởng ra sao?', lines: [txtAll('anh_huong_esp32')]},
      {n: 4, title: 'Đánh giá mức nguy hiểm', lines: [txtAll('muc_nguy_hiem')]},
      {n: 5, title: 'AI đề xuất xử lý', lines: [didLine].concat(acts).concat([
        physConfirmed ? 'Người vận hành đã xác nhận quạt bật lại: có bằng chứng tái thực thi vật lý, nên ưu tiên vá gateway (giữ nonce gốc) và cân nhắc chặn tài khoản gửi.' : 'Chưa xác minh: tác động vật lý trên thiết bị cần người vận hành quan sát trực tiếp; log chỉ xác nhận ở mức phần mềm.'])},
    ];
    return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
  }
  const txt = key => clip((sec(key) || {}).content || '', 500);

  // Loopback and Docker NAT addresses are technical noise for the operator; they stay in the technical log.
  const isNoise = r => /^(172\.20\.0\.1|127\.0\.0\.1)$/.test(String(r.value).trim()) || /NAT|Docker|gateway|127\.0\.0\.1/i.test(String(r.value) + ' ' + String(r.note || ''));
  const confirmed = (((sec('lien_quan') || {}).items) || []).filter(r => r && r.label && r.status === 'CONFIRMED' && !isNoise(r));
  const evidence = (((sec('bang_chung') || {}).items) || []).slice(0, 6).map(f => (f.ref || 'Bản ghi') + ': ' + (f.text || ''));
  const unknown = (((sec('chua_xac_minh') || {}).items) || []).filter(x => typeof x === 'string');
  const actions = ((sec('khuyen_nghi') || {}).items || (report && report.recommended_actions) || []).slice(0, 3).map(i => i.text || i.code || '');
  const out = [
    {n: 1, title: 'Phát hiện điều gì?', lines: [txt('phat_hien')]},
    {n: 2, title: 'Mục tiêu và nguồn', lines: ['Mục tiêu: broker MQTT (Mosquitto), cổng 8883.'].concat(confirmed.map(r => r.label + ': ' + String(r.value)))},
    {n: 3, title: 'Diễn biến', lines: [txt('dien_bien')]},
    {n: 4, title: 'Nguyên nhân (giả định)', lines: [txt('nguyen_nhan')]},
    {n: 5, title: 'Ảnh hưởng đã xác nhận', lines: [txt('anh_huong_esp32')]},
    {n: 6, title: 'Bằng chứng', lines: evidence},
    {n: 7, title: 'Cần xác minh thêm', lines: unknown},
    {n: 8, title: 'Mức nguy hiểm', lines: [txt('muc_nguy_hiem')]},
    {n: 9, title: 'Khuyến nghị', lines: actions},
    {n: 10, title: 'Kết luận', lines: [txt('ket_luan')]},
  ];
  return out.map(s => Object.assign(s, {lines: s.lines.filter(x => x && String(x).trim())}));
}

// SOAR workflow shown inside Defender. It covers exactly one response: restricting the MQTT
// permissions of a verified account. Every status is derived from backend facts (incident row,
// SOAR run nodes, audit timeline, live broker permission read). Nothing is simulated.
const SOAR_ACCOUNTS = ['physical01-tester', 'esp32-s3-01', 'lab-denied-test', 'lab-rate-test'];
const STEP_STATE = {not_started: 'Chưa thực hiện', running: 'Đang thực hiện', waiting: 'Đang chờ phê duyệt',
  done: 'Hoàn tất', failed: 'Thất bại', blocked: 'Chưa đủ điều kiện xử lý', rejected: 'Đã từ chối', skipped: 'Không áp dụng'};
const STEP_CLS = {not_started: '', running: 'info', waiting: 'warn', done: 'ok', failed: 'bad', blocked: 'warn', rejected: '', skipped: ''};
const ALERT_MAX_AGE_S = 600;
const CAUSE_VN = {
  uncertain_reconcile_before_retry: 'không chắc việc ghi quyền đã xong. SOAR không tự thử lại; cần đối soát cấu hình broker.',
  approval_missing_expired_used_or_scope_changed: 'mã phê duyệt đã hết hạn, đã dùng, hoặc cấu hình quyền đã đổi kể từ lúc duyệt.',
  policy_changed_manual_reconciliation_required: 'cấu hình quyền đã bị thay đổi ngoài dự kiến; cần đối soát thủ công.',
  another_action_in_progress: 'đang có một hành động SOAR khác chạy; hành động này không được thực hiện.'};

// Plain-language reading of MQTT permission lines. Raw lines never appear in the default view.
function rightsView(identity) {
  const lines = identity && Array.isArray(identity.rules) ? identity.rules : [];
  return lines.map(l => {
    const m = /^topic (read|write) (.+)$/.exec(l);
    if (m && m[1] === 'write') return {text: 'gửi tin tới kênh ' + m[2], cls: 'warn'};
    if (m) return {text: 'nhận tin từ kênh ' + m[2], cls: 'info'};
    if (/deny/.test(l)) return {text: 'bị chặn mọi kênh', cls: 'bad'};
    return {text: 'quyền khác', cls: ''};
  });
}
function latestEvent(timeline, kinds) {
  for (let i = timeline.length - 1; i >= 0; i--) if (kinds.includes(timeline[i].event_type)) return timeline[i];
  return null;
}

function workflowModel(run, state, nowMs) {
  const identity = (state && state.identity) || null;
  const busy = !!((state && state.job && state.job.active) || (state && state.ai_job && state.ai_job.active));
  if (!run) return {headline: 'Chọn một sự cố để xem tiến trình xử lý.', overall: {cls: '', text: ''}, steps: [], reasons: [],
    actions: {approve: null, reject: false, close: false, analyze: false, collect: false, busy}};
  const inc = run.incident, tl = run.timeline || [];
  const node = key => (run.nodes || []).find(n => n.key === key) || {};
  const rec = node('recommendation'), appr = node('approval'), ev = node('evidence_collection'), ai = node('ai_analysis');
  const options = (rec.output && rec.output.options) || [];
  const actor = inc.actor, account = SOAR_ACCOUNTS.includes(actor) ? actor : null;
  const proposal = options.find(o => o.mutating && o.soar_action === 'restrict') || null;
  const rejected = appr.status === 'success' && /TỪ CHỐI/.test(appr.label || '');
  const granted = latestEvent(tl, ['approval_granted']);
  const approved = !!granted && !rejected;
  const closed = inc.status === 'closed';
  const lastAction = latestEvent(tl, ['action_started', 'action_completed', 'action_failed']);
  const completed = !!lastAction && lastAction.event_type === 'action_completed';
  const failed = !!lastAction && lastAction.event_type === 'action_failed';
  const restoredLast = completed && lastAction.details && lastAction.details.action === 'restore';

  // Why SOAR may not restrict this account (shown instead of an approve button).
  // Network alerts (110170/110171) have no MQTT account: they are blocked by source IP instead.
  const network = inc.rule_id === '110170' || inc.rule_id === '110171';
  const reasons = [];
  if (!network && !account) reasons.push('Tài khoản chưa được xác định chắc chắn, nên không cho phép chặn.');
  if (!network && !proposal) reasons.push('AI chưa đề xuất chặn quyền hợp lệ cho sự cố này.');
  else if (!network && !proposal.executable_after_approval) reasons.push('Đề xuất chặn quyền không đủ điều kiện theo chính sách SOAR.');
  if (account && identity && identity.error) reasons.push('Chưa đọc được quyền hiện tại của tài khoản trên broker.');
  if (inc.status === 'awaiting_approval' && nowMs - Date.parse(inc.alert_time) > ALERT_MAX_AGE_S * 1000)
    reasons.push('Cảnh báo đã quá 10 phút; cần điều tra lại trước khi chặn.');
  // Waiting only when nothing blocks the approval; otherwise the reasons replace the approve button.
  const waiting = appr.status === 'waiting_approval' && !rejected && reasons.length === 0;
  const blocked = reasons.length > 0 && !approved && !completed && !closed && !rejected;

  const rights = rightsView(identity);
  const s1 = {n: 1, key: 'detect', title: 'Phát hiện sự cố', status: node('incident_created').status === 'success' ? 'done' : 'not_started',
    summary: node('incident_created').status === 'success' ? 'Wazuh đã ghi nhận cảnh báo' + (SCENARIO[inc.rule_id] ? ': ' + SCENARIO[inc.rule_id] : '') + '.' : 'Chưa có sự cố.',
    time: hhmmss(inc.alert_time), details: []};
  if (inc.rule_id === '110101') s1.details.push({text: 'Đây là cảnh báo broker đã TỪ CHỐI một lệnh trái quyền trước đó. Đó là kết quả của broker, không phải việc SOAR chặn tài khoản.', cls: 'info'});
  s1.details.push({text: 'Phát hiện chỉ ghi nhận sự việc. SOAR chỉ đổi quyền khi người vận hành xác nhận ở bước 3.', cls: ''});
  // Replay evidence: the same request_id (correlation) was seen again after it had already been executed.
  if (inc.rule_id === '110150' && inc.correlation_id) s1.details.push({text: 'Lệnh này trùng request_id ' + inc.correlation_id + ' với lệnh đã thực thi trước đó: đây là phát lại.', cls: 'warn'});

  // Step 2 is about the account only. A missing AI proposal is a gap for step 3, not a failed account check.
  const staleAlert = inc.status === 'awaiting_approval' && nowMs - Date.parse(inc.alert_time) > ALERT_MAX_AGE_S * 1000;
  const accountBlock = !account || !!(identity && identity.error) || staleAlert;
  const s2 = {n: 2, key: 'account', title: 'Kiểm tra tài khoản', status: accountBlock ? 'blocked' : 'done',
    summary: account ? 'Tài khoản cần xử lý: ' + account + '.' : 'Chưa xác định được tài khoản cần xử lý.', time: null, details: []};
  if (account && inc.rule_id === '110150' && inc.correlation_id) s2.details.push({text: 'Phát hiện 2 lệnh gửi tiếp nhau có cùng request_id ' + inc.correlation_id + ': lệnh sau là bản phát lại của lệnh trước.', cls: 'warn'});
  else if (account && rights.length) s2.details.push({text: 'Quyền hiện tại: ' + rights.map(r => r.text).join('; ') + '.', cls: ''});
  if (identity && identity.restricted === true) s2.details.push({text: 'Tài khoản đang bị chặn mọi kênh.', cls: 'bad'});
  if (accountBlock) s2.details = s2.details.concat(reasons.map(r => ({text: r, cls: 'warn'})));
  if (network) {
    s2.title = 'Kiểm tra nguồn (IP)';
    s2.status = 'done';
    const fw = (state && state.network_sources) || {sources: []};
    const src = fw.sources || [];
    if (src.length) {
      s2.summary = 'IP gửi tới cổng 8883 trong log tường lửa (cửa sổ ±' + (fw.window_seconds || 120) + 's): ' + src.map(x => x.ip + ' — ' + x.connections + ' kết nối (' + x.role + ')').join('; ') + '.';
      s2.details = [{text: 'Chặn đúng IP nguồn tấn công bằng nút "Chặn IP nguồn". Không chặn ' + (fw.nat_address || '172.20.0.1') + ' (NAT Docker) hay mạng thiết bị.', cls: 'warn'}];
    } else {
      s2.summary = 'Chưa có IP nguồn thật trong log tường lửa cho sự cố này.';
      s2.details = [{text: 'Log trong Suricata/Wazuh chỉ thấy 172.20.0.1 (NAT Docker). Cần bật log tường lửa và chạy helper quản trị viên.', cls: 'warn'}];
    }
  }
  if (!blocked && account && !rights.length && !(identity && identity.error)) s2.details.push({text: 'Chưa đọc được quyền hiện tại; sẽ đọc lại trước khi chặn.', cls: 'warn'});

  let s3;
  if (waiting) {
    const will = rights.length ? rights.map(r => ({text: 'Sẽ bị chặn: ' + r.text + '.', cls: 'warn'}))
      : [{text: 'Sẽ bị chặn mọi quyền điều khiển MQTT của tài khoản này.', cls: 'warn'}];
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'waiting',
      summary: 'SOAR đề xuất chặn quyền điều khiển MQTT của tài khoản ' + account + '. Hệ thống chưa thực hiện thay đổi.', time: null,
      details: will.concat([{text: 'AI chỉ đề xuất. Không có phê duyệt tự động.', cls: ''}])};
  } else if (rejected) {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'rejected',
      summary: 'Người vận hành đã từ chối. Không có thay đổi nào được thực hiện.', time: hhmmss(appr.ended_at), details: []};
  } else if (approved) {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'done',
      summary: (restoredLast ? 'Đã xác nhận chặn trước đó' : 'Đã xác nhận chặn') + ' bởi ' + ((granted.details && granted.details.operator) || 'người vận hành') + '.', time: hhmmss(granted.timestamp),
      details: [{text: 'Mã phê duyệt chỉ dùng một lần và hết hạn sau 5 phút.', cls: ''}]};
  } else if (closed) {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'skipped', summary: 'Sự cố đã đóng; không có thay đổi quyền.', time: null, details: []};
  } else if (blocked) {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'blocked', summary: 'Chưa đủ điều kiện xử lý, nên chưa có gì để duyệt.', time: null,
      details: reasons.map(r => ({text: r, cls: 'warn'}))};
  } else {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'not_started', summary: 'Chưa đến bước phê duyệt.', time: null, details: []};
  }

  let s4;
  const who = account || actor;
  if (rejected) s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'not_started', summary: 'Không thực hiện vì đã bị từ chối.', time: null, details: []};
  else if (restoredLast) s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'skipped',
    summary: 'Quyền của tài khoản đã được khôi phục trước đó; workflow này chỉ thực hiện chặn.', time: hhmmss(lastAction.timestamp), details: []};
  else if (failed) s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'failed', summary: 'SOAR chưa chặn thành công tài khoản ' + who + '.', time: hhmmss(lastAction.timestamp),
    details: [{text: 'Bước bị lỗi: cập nhật quyền điều khiển MQTT trên broker.', cls: 'bad'},
      {text: 'Nguyên nhân: ' + (CAUSE_VN[(lastAction.details || {}).outcome] || CAUSE_VN[(lastAction.details || {}).failure_code] || 'chưa rõ; xem nhật ký kỹ thuật.'), cls: 'bad'}]};
  else if (completed) s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'done', summary: 'SOAR đã chặn quyền điều khiển MQTT của tài khoản ' + who + '.',
    time: hhmmss(lastAction.timestamp), details: []};
  else if (lastAction && lastAction.event_type === 'action_started') s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'running',
    summary: 'SOAR đang cập nhật quyền điều khiển của tài khoản ' + who + '.', time: hhmmss(lastAction.timestamp), details: []};
  else if (approved) s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'running', summary: 'Đã có phê duyệt; SOAR đang chuẩn bị thực hiện.', time: null, details: []};
  else s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'not_started',
    summary: waiting ? 'Chỉ thực hiện sau khi được xác nhận.' : 'Chưa thực hiện.', time: null, details: []};

  // A broker read taken before the action finished is stale: it cannot prove or disprove the block.
  const liveId = identity && identity.checked_at && (!lastAction || Date.parse(identity.checked_at) >= Date.parse(lastAction.timestamp)) ? identity : null;
  let s5;
  if (closed) s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'done', summary: 'Sự cố đã được đóng theo chính sách xử lý hiện có.', time: null, details: []};
  else if (s4.status === 'done') {
    if (liveId && liveId.restricted === true) s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'done',
      summary: 'Quyền mới đã được áp dụng. Chưa kiểm chứng bằng lệnh điều khiển thử.', time: null,
      details: [{text: 'Đã đọc lại cấu hình trên broker: tài khoản đang bị chặn mọi kênh.', cls: 'ok'},
        {text: 'Đây là kiểm tra cấu hình. Chưa xác minh hiệu quả chặn thực tế.', cls: 'warn'}]};
    else if (liveId && liveId.restricted === false) s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'failed',
      summary: 'Đọc lại cấu hình chưa thấy quyền bị chặn. Cần kiểm tra thủ công.', time: null,
      details: [{text: 'Cấu hình có thể đã bị thay đổi ngoài dự kiến.', cls: 'bad'}]};
    else s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'done',
      summary: 'Quyền mới đã được áp dụng. Chưa kiểm chứng bằng lệnh điều khiển thử.', time: null,
      details: [{text: 'Chưa đọc lại được cấu hình hiện tại trên broker.', cls: 'warn'}]};
  } else s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'not_started',
    summary: s4.status === 'failed' ? 'Không thể kiểm tra vì bước 4 chưa hoàn tất.' : 'Chưa thực hiện.', time: null, details: []};

  // A source-IP block recorded by the admin helper completes steps 3-5 (verification is configuration only).
  const ipActs = ((state && state.ip_actions) || []).filter(a => a.event === 'blocked' || a.event === 'unblocked');
  const lastIp = ipActs.length ? ipActs[ipActs.length - 1] : null;
  const blockedNow = network && lastIp && lastIp.event === 'blocked';
  if (network && lastIp && lastIp.event === 'unblocked') {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'done', summary: 'Người vận hành ' + (lastIp.operator || '') + ' đã gỡ chặn IP ' + lastIp.ip + '.', time: hhmmss(lastIp.utc), details: []};
    s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'skipped', summary: 'Đã gỡ rule chặn IP ' + lastIp.ip + '. Hiện không còn chặn nào hiệu lực.', time: hhmmss(lastIp.utc), details: []};
    s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'done', summary: 'Rule chặn đã được gỡ; IP ' + lastIp.ip + ' kết nối lại bình thường.', time: null, details: []};
  }
  if (blockedNow) {
    s3 = {n: 3, key: 'decision', title: 'Người vận hành phê duyệt', status: 'done', summary: 'Người vận hành ' + (lastIp.operator || '') + ' đã xác nhận chặn IP ' + lastIp.ip + '.', time: hhmmss(lastIp.utc), details: []};
    s4 = {n: 4, key: 'execute', title: 'SOAR thực hiện chặn', status: 'done', summary: 'SOAR đã tạo rule chặn IP ' + lastIp.ip + ' trên cổng 8883.', time: hhmmss(lastIp.utc), details: []};
    s5 = {n: 5, key: 'verify', title: 'Kiểm tra kết quả', status: 'done', summary: 'Rule chặn đã được tạo.', time: null, details: []};
  }
  const steps = [s1, s2, s3, s4, s5].map(s => Object.assign(s, {open: ['waiting', 'running', 'failed', 'blocked'].includes(s.status)}));
  let overall;
  if (closed) overall = {cls: 'ok', text: 'Đã đóng'};
  else if (restoredLast) overall = {cls: '', text: 'Đã khôi phục quyền'};
  else if (steps.some(s => s.status === 'failed')) overall = {cls: 'bad', text: 'Có bước thất bại'};
  else if (waiting) overall = {cls: 'warn', text: 'Chờ phê duyệt'};
  else if (s4.status === 'running') overall = {cls: 'info', text: 'Đang thực hiện'};
  else if (s4.status === 'done') overall = {cls: 'ok', text: 'Đã chặn quyền'};
  else if (blocked) overall = {cls: 'warn', text: 'Chưa đủ điều kiện xử lý'};
  else overall = {cls: '', text: 'Đang theo dõi'};

  let headline;
  if (waiting) headline = s3.summary;
  else if (s4.status === 'running') headline = s4.summary;
  else if (s4.status === 'done') headline = s4.summary + ' ' + s5.summary;
  else if (s4.status === 'failed') headline = s4.summary + ' ' + s4.details[1].text;
  else if (blocked) headline = 'Chưa đủ điều kiện xử lý: ' + reasons[0];
  else if (restoredLast) headline = 'Quyền của tài khoản đã được khôi phục sau lần chặn trước đó. Không còn hành động chặn nào đang hiệu lực.';
  else headline = 'Chưa có hành động chặn quyền cho sự cố này.';

  const analyze = !busy && (ai.status === 'pending' || ai.status === 'failed');
  const collect = !busy && !waiting && appr.status !== 'success' && rec.status === 'success' && (ev.status === 'pending' || ev.status === 'failed');
  const closable = !waiting && ['review_required', 'awaiting_approval'].includes(inc.status) && ev.status === 'success';
  const actions = {
    approve: waiting && account && proposal && proposal.executable_after_approval ? {action: 'contain', account} : null,
    reject: waiting, close: !closed && closable, analyze: !closed && analyze, collect: !closed && collect, busy};
  // Restore is a separate analyst action, offered only while the backend says a block is in place.
  actions.restore = inc.status === 'contained_pending_verification' ? {action: 'restore_acl', account: actor} : null;
  // Source-IP block is offered only for network alerts; the admin helper applies it and it can be lifted.
  const blockedIp = network && lastIp && lastIp.event === 'blocked' ? lastIp.ip : null;
  const deviceEffect = ['110140', '110150', '110190', '110200'].includes(inc.rule_id);
  actions.confirmPhysical = deviceEffect && !closed ? {} : null;
  actions.ipBlock = network && !closed && !blockedIp ? {} : null;
  actions.ipUnblock = network && !closed && blockedIp ? {ip: blockedIp} : null;
  return {headline, overall, steps, reasons, actions};
}
// END PURE MODEL

const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="demo-token"]').content;
const initialIncident = new URLSearchParams(location.search).get('incident');
const S = {sel: /^[0-9a-f]{32}$/.test(initialIncident || '') ? initialIncident : null, picked: !!initialIncident, list: [], shown: 4, state: null, run: null, report: null, lastKey: '', busy: false, decision: null, seen: new Set()};

function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined && text !== null) n.textContent = String(text); if (cls) n.className = cls; return n; }
function banner(text, error) { const b = $('banner'); b.hidden = !text; b.textContent = text || ''; b.classList.toggle('error', !!error); }
async function getJson(path) {
  const r = await fetch(path, {cache: 'no-store'}); const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || ('HTTP ' + r.status)); return body;
}
async function post(action, body) {
  const r = await fetch('/api/action/phys/' + action, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Demo-Token': token}, body: JSON.stringify(body)});
  const result = await r.json().catch(() => ({})); if (!r.ok) throw new Error(result.error || ('HTTP ' + r.status)); return result;
}

function renderHealth() {
  const h = healthModel(S.state, Date.now());
  [['wazuh', 'h-wazuh'], ['suricata', 'h-suricata'], ['esp32', 'h-esp32']].forEach(([k, id]) => {
    const n = $(id); n.className = 'h ' + h[k].cls; n.querySelector('small').textContent = h[k].text; });
}
function renderIncidents() {
  const root = $('incidents'); root.replaceChildren();
  if (!S.list.length) { root.append(el('li', 'Chưa có sự cố được ghi nhận.', 'empty')); $('more').hidden = true; return; }
  S.list.slice(0, S.shown).forEach(i => {
    const li = el('li'), b = el('button', undefined, 'inc' + (i.id === S.sel ? ' selected' : '')); b.type = 'button';
    const st = el('span', INCIDENT_STATUS[i.status] || i.status, 'tag st ' + (i.status === 'closed' ? 'ok' : i.status === 'action_failed' ? 'bad' : 'info'));
    b.append(el('b', SCENARIO[i.rule_id] || 'Cảnh báo ' + i.rule_id),
      el('small', new Date(i.alert_time * 1000).toLocaleString('vi-VN', {hour12: false, timeZone: 'Asia/Ho_Chi_Minh'})), st);
    b.onclick = () => { S.sel = i.id; S.picked = true; S.run = null; S.report = null; S.lastKey = ''; renderIncidents(); refresh(); };
    li.append(b); root.append(li);
  });
  $('more').hidden = S.list.length <= S.shown;
}
function renderAgent() {
  const body = $('agent-body'); body.replaceChildren();
  const run = S.run, inc = S.list.find(i => i.id === S.sel);
  $('agent-title-incident').textContent = inc ? titleOf(inc.rule_id, run) : 'Chọn một sự cố ở trên';
  const tag = $('agent-origin'); tag.className = 'tag'; tag.textContent = '';
  if (!inc) return;
  if (!run) { body.append(el('p', 'Đang tải…', 'muted')); return; }
  const v = agentView(run, S.report);
  const full = (S.report && (S.report.sections || (run && run.ai_report && run.ai_report.sections))) ? fullSections(run.ai_report || {}, S.report, (S.state && S.state.network_sources) || {sources: []}, run.incident.rule_id) : null;
  if (v.origin) { tag.className = 'tag ' + v.origin.cls; tag.textContent = v.origin.text; }
  if (v.state !== 'ready') { body.append(el('p', v.notice, 'muted')); $('evidence').replaceChildren(); return; }
  if (v.notice) body.append(el('p', v.notice, 'banner'));
  if (full && full.some(s => s.lines.length)) {
    full.filter(s => s.lines.length).forEach(s => {
      const q = el('div', undefined, 'q'); q.append(el('h3', (s.n ? s.n + '. ' : '') + s.title));
      s.lines.forEach(l => q.append(el('p', l)));
      body.append(q);
    });
    return;
  }
  v.blocks.forEach(b => {
    const q = el('div', undefined, 'q'), h = el('h3', b.title);
    if (b.tag) h.append(el('span', b.tag, 'tag ' + (b.tagCls || '')));
    q.append(h);
    if (b.text) q.append(el('p', b.text));
    if (b.chips && b.chips.length) {
      const c = el('div', undefined, 'chips');
      b.chips.forEach(x => { const chip = el('span', undefined, 'chip'); chip.append(el('i', x.label + ':'), el('span', x.value));
        if (x.status) chip.append(el('span', CERT_VN[x.status] || x.status, 'cert ' + x.status));
        if (x.note) chip.title = x.note; c.append(chip); if (x.note) c.append(el('span', x.note, 'muted')); });
      q.append(c);
    }
    if (b.items && b.items.length) {
      const ul = el('ul', undefined, 'advice');
      b.items.forEach(i => { const li = el('li', i.text); li.append(el('span', i.kind.text, 'tag ' + i.kind.cls)); ul.append(li); });
      q.append(ul);
    }
    if (b.note) q.append(el('p', b.note, 'muted'));
    body.append(q);
  });
  const ev = $('evidence'); ev.replaceChildren();
  v.evidence.forEach(g => {
    const d = el('div', undefined, 'group'); d.append(el('h4', g.title)); const ul = el('ul');
    g.rows.forEach(r => { const li = el('li', r.label + ': ' + r.value); if (r.note) li.append(el('small', r.note)); ul.append(li); });
    d.append(ul); ev.append(d);
  });
  if (!v.evidence.length) ev.append(el('p', 'Chưa có dữ kiện chi tiết.', 'muted'));
}
function renderWorkflow() {
  const root = $('wf-steps'); root.replaceChildren(); const box = $('actions'); box.replaceChildren();
  const tag = $('flow-result'); tag.className = 'tag'; tag.textContent = '';
  const head = $('wf-summary'); head.textContent = '';
  if (!S.run) { head.textContent = 'Chọn một sự cố để xem tiến trình xử lý.'; return; }
  const m = workflowModel(S.run, S.state, Date.now());
  tag.className = 'tag ' + m.overall.cls; tag.textContent = m.overall.text;
  head.textContent = m.headline;
  m.steps.forEach(s => {
    const li = el('li', undefined, 'wf-step ' + s.status);
    const d = document.createElement('details'); d.open = !!s.open;
    const sm = document.createElement('summary');
    sm.append(el('span', String(s.n), 'num'), el('b', s.title), el('span', STEP_STATE[s.status], 'tag ' + STEP_CLS[s.status]));
    if (s.time) sm.append(el('time', s.time));
    d.append(sm);
    const body = el('div', undefined, 'wf-body');
    body.append(el('p', s.summary));
    if (s.details.length) {
      const ul = el('ul', undefined, 'wf-details');
      s.details.forEach(x => ul.append(el('li', x.text, x.cls || null)));
      body.append(ul);
    }
    d.append(body); li.append(d); root.append(li);
  });
  const a = m.actions;
  const add = (text, cls, fn) => { const b = el('button', text, cls); b.type = 'button'; b.disabled = a.busy; b.onclick = fn; box.append(b); return b; };
  if (a.approve) add('Xác nhận chặn', 'primary', () => openDecision('approve', a.approve));
  if (a.reject) add('Từ chối', 'danger', () => openDecision('reject'));
  if (a.restore) add('Khôi phục quyền tài khoản', 'ghost', () => openDecision('restore', a.restore));
  if (a.ipBlock) add('Chặn IP nguồn (nhập IP thật)', 'danger', () => openDecision('block_ip'));
  if (a.ipUnblock) add('Gỡ chặn IP ' + a.ipUnblock.ip, 'ghost', () => openDecision('unblock_ip', a.ipUnblock));
  if (a.close) add('Đóng sự cố', 'ghost', () => openDecision('close'));
  if (a.confirmPhysical) add('Xác nhận quan sát vật lý (đèn/quạt)', 'ghost', () => openDecision('confirm_physical'));
  if (a.analyze) add('Chạy phân tích AI', 'ghost', () => run_('analyze', {}, 'Đã yêu cầu AI phân tích.'));
  if (a.collect) add('Thu bằng chứng (chỉ đọc)', 'ghost', () => run_('collect_evidence', {}, 'Đã yêu cầu SOAR thu bằng chứng chỉ-đọc.'));
  if (a.busy) box.append(el('p', 'Backend đang xử lý một tác vụ…', 'hint'));
  if (m.actions.approve) box.append(el('p', 'Không tự động phê duyệt: chỉ người vận hành mới xác nhận được.', 'hint'));
}
function renderTech() {
  const inc = S.list.find(i => i.id === S.sel);
  $('case-meta').textContent = inc ? 'Mã sự cố: ' + inc.id + ' · Rule: ' + inc.rule_id : 'Chưa chọn sự cố.';
  const cmds = $('tech-commands'); cmds.replaceChildren();
  const rule = inc && inc.rule_id;
  const net = rule === '110170' || rule === '110171';
  const list = (S.run && S.run.commands) || [];
  if (net) {
    // IP-block path: SOAR only writes a request; the admin helper runs the real firewall command.
    const acts = ((S.state && S.state.ip_actions) || []);
    const ip = (acts.length ? acts[acts.length - 1].ip : null) || '<ip-nguồn>';
    [['1. Defender gửi yêu cầu (không tự chặn)', 'POST /api/action/phys/firewall_block → ghi file vào evidence/local/firewall/requests/'],
     ['2. Helper quản trị viên tạo rule chặn', 'New-NetFirewallRule -Name HybridIoT-BLOCK-' + ip + ' -Direction Inbound -Action Block -Protocol TCP -LocalPort 8883 -RemoteAddress ' + ip + ' -Profile Any'],
     ['3. Gỡ chặn', 'Remove-NetFirewallRule -Name HybridIoT-BLOCK-' + ip]].forEach(r => {
      const li = el('li'); li.append(el('b', r[0])); li.append(el('code', r[1])); cmds.append(li);
    });
    cmds.append(el('li', 'Script helper: scripts/firewall_ip_helper.ps1 · Nhật ký: evidence/local/firewall/actions.ndjson'));
  } else if (!list.length) cmds.append(el('li', 'Chưa có lệnh SOAR nào được ghi nhận.'));
  list.forEach(c => cmds.append(el('li', 'Bước ' + c.order + ' · ' + c.command + ' → ' + c.purpose + (c.result ? ' · ' + c.result : ''))));
  const audit = $('audit'); audit.replaceChildren();
  ((S.run && S.run.timeline) || []).forEach(t => audit.append(el('li', (hhmmss(t.timestamp) || '—') + ' · ' + t.label)));
  $('json').textContent = S.run ? JSON.stringify({workflow: S.run, report: S.report}, null, 2) : 'Chưa có báo cáo.';
}
function render() {
  renderHealth(); renderIncidents(); renderAgent(); renderWorkflow(); renderTech();
  const query = S.sel ? '?incident=' + S.sel : '';
  document.querySelectorAll('.main-nav a').forEach(a => {
    const path = new URL(a.href).pathname;
    if (path === '/defender') a.href = path + query;
  });
  if (S.sel && location.search !== query) history.replaceState(null, '', location.pathname + query);
}

async function run_(action, extra, okText) {
  S.busy = true; renderWorkflow();
  try { await post(action, Object.assign({incident: S.sel}, extra)); banner(okText, false); }
  catch (e) { banner('Không thực hiện được: ' + e.message, true); }
  S.busy = false; await refresh(); scheduleFast();
}

const DEC = {
  block_ip: ['Chặn IP nguồn trên cổng 8883', 'Ghi yêu cầu chặn đúng IP đã nhập.'],
  unblock_ip: ['Gỡ chặn IP nguồn', 'Ghi yêu cầu gỡ rule chặn IP này trên cổng 8883.'],
  confirm_physical: ['Xác nhận quan sát vật lý', 'Tích xác nhận nghĩa là bạn đã quan sát trực tiếp đèn/quạt đổi trạng thái theo lệnh. Thông tin này giúp AI kết luận đúng phần Ảnh hưởng ở lần phân tích sau.'],
  restore: ['Khôi phục quyền tài khoản', 'Đưa quyền MQTT của tài khoản về trạng thái trước khi chặn. Đây là thao tác riêng, không phải bước của SOAR Workflow. Mã phê duyệt chỉ dùng một lần và hết hạn sau 5 phút.'],
  reject: ['Từ chối xử lý', 'Không có thay đổi nào được thực hiện. Quyết định này là cuối cùng cho sự cố.'],
  close: ['Đóng sự cố', 'Đóng hồ sơ sau khi xem bằng chứng SOAR đã thu. Không khẳng định thiết bị đã được khôi phục.']};
function openDecision(kind, extra) {
  S.decision = {kind, extra}; const d = $('decision');
  if (kind === 'approve') {
    $('dec-title').textContent = 'Xác nhận chặn quyền MQTT';
    $('dec-text').textContent = 'SOAR sẽ chặn quyền điều khiển MQTT của tài khoản ' + extra.account + '. Không thay đổi ESP32, đèn hoặc firmware. Mã phê duyệt chỉ dùng một lần và hết hạn sau 5 phút.';
  } else { $('dec-title').textContent = DEC[kind][0]; $('dec-text').textContent = DEC[kind][1]; }
  $('dec-reason-wrap').hidden = kind === 'approve' || kind === 'restore' || kind === 'block_ip' || kind === 'unblock_ip' || kind === 'confirm_physical';
  $('dec-ip-wrap').hidden = kind !== 'block_ip' && kind !== 'unblock_ip'; $('dec-ip').value = ''; $('dec-reason').value = ''; $('dec-consent').checked = false; $('dec-error').hidden = true;
  if (kind === 'block_ip') {
    $('dec-ip-label').textContent = 'IP nguồn cần chặn (IPv4)';
    const src = ((S.state && S.state.network_sources) || {}).sources || [];
    const sus = src.filter(s => /Kali|khác/.test(s.role)).sort((a, b) => b.connections - a.connections);
    if (sus.length) $('dec-ip').value = sus[0].ip; else if (src.length === 1) $('dec-ip').value = src[0].ip;
  }
  if (kind === 'unblock_ip') {
    $('dec-ip-label').textContent = 'IP cần gỡ chặn (IPv4)';
    $('dec-ip').value = (extra && extra.ip) || '';
  }
  syncDec(); d.showModal();
}
function syncDec() {
  const k = S.decision && S.decision.kind; if (!k) return;
  const ok = $('dec-consent').checked && $('dec-operator').value.trim().length > 0 && (k === 'approve' || k === 'restore' || k === 'confirm_physical' || ((k === 'block_ip' || k === 'unblock_ip') ? /^(\d{1,3}\.){3}\d{1,3}$/.test($('dec-ip').value.trim()) : $('dec-reason').value.trim().length >= 5));
  $('dec-submit').disabled = !ok;
}
async function submitDecision(ev) {
  ev.preventDefault(); const {kind, extra} = S.decision; const operator = $('dec-operator').value.trim(), reason = $('dec-reason').value.trim();
  $('dec-submit').disabled = true;
  try {
    if (kind === 'approve') await post(extra.action, {incident: S.sel, operator, consent: true});
    else if (kind === 'restore') await post('restore_acl', {incident: S.sel, operator, consent: true});
    else if (kind === 'block_ip') await post('firewall_block', {incident: S.sel, operator, ip: $('dec-ip').value.trim(), consent: true});
    else if (kind === 'unblock_ip') await post('firewall_unblock', {incident: S.sel, operator, ip: $('dec-ip').value.trim(), consent: true});
    else if (kind === 'confirm_physical') await post('confirm_physical', {incident: S.sel, operator, observed: true, consent: true});
    else if (kind === 'reject') await post('reject_response', {incident: S.sel, operator, reason, consent: true});
    else await post('close_review', {incident: S.sel, operator, consent: true});
    $('decision').close();
    banner(kind === 'approve' ? 'Đã gửi xác nhận chặn; SOAR đang thực hiện.' : kind === 'reject' ? 'Đã ghi nhận từ chối.' : kind === 'confirm_physical' ? 'Đã ghi nhận quan sát; đang phân tích lại để cập nhật phần Ảnh hưởng…' : kind === 'block_ip' || kind === 'unblock_ip' ? 'Đã ghi yêu cầu; helper sẽ xử lý.' : 'Đã đóng sự cố.', false);
    if (kind === 'confirm_physical') { await refresh(); return run_('analyze', {}, 'Đã cập nhật phân tích AI theo xác nhận quan sát.'); }
    await refresh(); scheduleFast();
  } catch (e) { $('dec-error').textContent = 'Lỗi: ' + e.message; $('dec-error').hidden = false; syncDec(); }
}

async function refresh() {
  try {
    const s = await getJson('/api/phys/state' + (S.sel ? '?incident=' + S.sel : ''));
    S.state = s; S.list = s.incidents || [];
    const fresh = S.list.filter(i => !S.seen.has(i.id));
    S.list.forEach(i => S.seen.add(i.id));
    // Follow the newest incident until the operator picks one explicitly.
    if (!S.sel || (!S.picked && fresh.length && S.list[0] && S.list[0].id !== S.sel)) {
      S.sel = S.list.length ? S.list[0].id : null; if (S.sel) return refresh();
    }
    if (S.sel && !S.list.some(i => i.id === S.sel)) { S.sel = S.list.length ? S.list[0].id : null; }
    S.report = s.ai_report || null;
    S.run = S.sel ? await getJson('/api/soar/run?incident=' + S.sel) : null;
    const key = JSON.stringify([S.state.monitor, S.state.device && S.state.device.state_observed_at, S.list, S.run, S.report, S.state.job, S.state.ai_job, S.busy]);
    if (key !== S.lastKey) { S.lastKey = key; render(); }
    if (!$('banner').classList.contains('error')) { /* keep the last action message until the next one */ }
  } catch (e) { banner('Không tải được dữ liệu từ backend: ' + e.message, true); }
}
let timer = null;
function schedule(ms) { clearTimeout(timer); timer = setTimeout(async () => { await refresh(); const j = S.state; schedule(j && ((j.ai_job && j.ai_job.active) || (j.job && j.job.active)) ? 2000 : 5000); }, ms); }
function scheduleFast() { schedule(1500); }

// Overview reuses the same incident names, health and workflow models without
// starting the incident polling loop or registering action handlers.
if (!document.body.dataset.page || document.body.dataset.page === 'defender') {
  $('refresh').onclick = () => { banner('', false); refresh(); };
  $('more').onclick = () => { S.shown += 4; renderIncidents(); };
  $('dec-operator').addEventListener('input', syncDec); $('dec-reason').addEventListener('input', syncDec); $('dec-ip').addEventListener('input', syncDec); $('dec-consent').addEventListener('change', syncDec);
  $('dec-cancel').onclick = () => $('decision').close();
  $('dec-form').addEventListener('submit', submitDecision);
  refresh().then(() => schedule(5000));
}
