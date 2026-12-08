'use strict';
const $ = id => document.getElementById(id);
const ADVICE={review_acl:'Đối chiếu quyền MQTT và cấu hình client',review_history:'Đối chiếu lịch sử liên quan',check_connectivity:'Kiểm tra nguồn, Wi-Fi và kết nối MQTT',validate_measurements:'Kiểm chứng dữ liệu đo',investigate_actor:'Xác minh danh tính liên quan',request_analyst_review:'Chuyển người vận hành đánh giá',contain_identity:'Đề xuất SOAR hạn chế quyền MQTT',verify_replay_protection:'SOAR kiểm chứng chống replay từ Wazuh',collect_network_evidence:'SOAR thu bằng chứng mạng từ Wazuh',monitor:'Tiếp tục theo dõi'};
const token = document.querySelector('meta[name="demo-token"]').content;
let state = null, selected = null, polling = false, pending = null;
let previousSnapshot=null, consentIncident=null;
let popupsEnabled=true;
try{popupsEnabled=localStorage.getItem('defender.popups')!=='off';}catch{}
Object.assign(ADVICE,{restore_light_auto:'Khôi phục đèn AUTO sau phê duyệt',review_light_policy:'Kiểm chứng chính sách và trạng thái đèn PIR'});
const toastKeys=new Set();
const SCENARIOS={'110140':'Kịch bản 1 · Leo quyền qua Gateway','110190':'Kịch bản 2 · Phát lại lệnh điều khiển','110200':'Kịch bản 3 · Vô hiệu hóa đèn theo PIR','110101':'Truy cập MQTT trái quyền (bị ACL chặn)','110130':'Yêu cầu lab trên topic bảo vệ','110150':'Phát lại qua Gateway lỗ hổng','110170':'Phát hiện lưu lượng kết nối bất thường đến MQTT Broker','110171':'MQTT không mã hóa'};

// BEGIN PURE JOURNEY MODEL
const LLM_BACKENDS=['ollama_agent','openai_agent'];
function deriveJourney(s,inc,proof) {
  const item=(title,status,label,detail)=>({title,status,label,detail});
  if(!inc)return {steps:['Phát hiện','Phân tích AI','Ra quyết định','SOAR phản hồi','Xác minh'].map(t=>item(t,'pending','Chưa có sự cố','Chọn một hồ sơ từ Wazuh.')),result:'Chưa có kết quả',next:'Chọn một sự cố trong danh sách để xem tiến trình.',tone:'neutral'};
  const audit=proof?.incident===inc.id?proof.audit||[]:[];
  const reports=proof?.incident===inc.id?proof.reports||[]:[];
  const last=kind=>[...audit].reverse().find(a=>a.event_type===kind);
  const report=s.ai_report?.incident_id===inc.id || (s.ai_report?.error && proof?.incident===inc.id)?s.ai_report:null;
  const running=s.ai_job?.active && s.ai_job.incident===inc.id;
  const badAI=!!(report?.error || report?.fallback_reason || (report && !LLM_BACKENDS.includes(report.backend)));
  const validAI=LLM_BACKENDS.includes(report?.backend) && !badAI;
  const steps=[item('Phát hiện','done','Có alert Wazuh','Rule '+inc.rule_id+' · bằng chứng của sự cố, chưa khẳng định ý đồ.')];
  steps.push(item('Phân tích AI',running?'active':badAI?'failed':validAI?'done':'pending',running?'Đang phân tích':badAI?'Chưa đạt':validAI?'Có báo cáo hợp lệ':'Chưa phân tích',running?'Mô hình đang đọc bằng chứng; chưa có kết luận cuối.':badAI?'Fallback hoặc báo cáo không đạt kiểm tra. Không dùng để phê duyệt phản hồi.':validAI?'Có suy luận mô hình; đề xuất chưa phải hành động đã thực thi.':'Đang chờ báo cáo đúng sự cố này.'));
  const approval=last('light_recovery_approved')||last('approval_granted');
  const closed=last('review_closed')||last('incident_closed');
  const proposed=validAI && (report.response_proposals||[]).some(p=>p.executable_after_approval);
  steps.push(item('Ra quyết định',approval?'done':proposed?'active':closed?'info':'pending',approval?(approval.details?.approval_basis==='analyst_override'?'Analyst phê duyệt':'Đã phê duyệt'):proposed?'Chờ phê duyệt':closed?'Đã đóng điều tra':'Chưa có quyết định',approval?(approval.details?.approval_basis==='analyst_override'?'Quyết định của analyst, không phải AI tự chọn khôi phục.':'Có audit phê duyệt; chỉ áp dụng đúng phạm vi được phép.'):proposed?'Có đề xuất thực thi; người vận hành cần xem và duyệt.':closed?'Đóng hồ sơ không tự chứng minh đã chặn tấn công.':'Đề xuất điều tra và thay đổi chính sách là hai hành động khác nhau.'));
  const failed=last('light_recovery_failed')||last('action_failed')||last('evidence_collection_failed')||last('network_collection_failed');
  const changed=last('light_auto_restored_verified')||last('action_completed');
  const started=last('light_recovery_request_published')||last('action_started');
  const readonly=last('evidence_collection_completed')||last('network_collection_completed');
  const failureNew=failed && (!changed || Date.parse(failed.timestamp)>Date.parse(changed.timestamp));
  steps.push(item('SOAR phản hồi',failureNew?'failed':changed?'done':started?'active':readonly?'info':'pending',failureNew?'Thao tác lỗi':changed?'Đã thực thi':started?'Đang xử lý':readonly?'Đã thu bằng chứng':'Chưa thực thi',failureNew?'Xem audit lỗi; chưa được kết luận phản hồi thành công.':changed?(inc.rule_id==='110200'?'Đã khôi phục AUTO và cài khóa MQTT đèn theo audit.':'Đã thay đổi chính sách theo audit. Cần xem bước xác minh.'):started?'Có audit bắt đầu; đang chờ kết quả được kiểm chứng.':readonly?'Tác vụ chỉ đọc hoàn tất. Đây chưa phải chặn hoặc khôi phục.':'Chưa có audit thực thi cho sự cố này.'));
  const physical=last('light_physical_recovery_operator_confirmed');
  const software=last('light_auto_restored_verified');
  const retest=last('light_hold_retest_verified');
  const replay=reports.find(r=>r.action==='verify_replay_protection' && r.verification==='one_forward_and_duplicate_rejection_observed');
  const verified=inc.rule_id==='110200'?!!(physical && software && retest):!!replay;
  steps.push(item('Xác minh',verified?'done':software?'active':readonly?'info':'pending',verified?'Đã xác minh':software?'Chờ xác nhận đầy đủ':readonly?'Có bằng chứng điều tra':'Chưa xác minh',verified?(inc.rule_id==='110200'?'Wazuh xác nhận AUTO, thử lại bị chặn; người quan sát xác nhận đèn.':'Cùng mã lệnh: một lần chuyển tiếp và một lần từ chối bản lặp.'):software?'Đã có AUTO qua Wazuh; cần quan sát đèn và kiểm thử lại.':readonly?'Chỉ xác nhận việc thu/đối chiếu log; chưa có kiểm chứng phản hồi.':'Chưa có bằng chứng kết quả sau phản hồi.'));
  return {steps,result:verified?(badAI?'Phản hồi đã xác minh · AI chưa đạt':'Đã xác minh kết quả'):failureNew?'Phản hồi gặp lỗi':software?'Đã khôi phục · chờ xác minh':readonly && !changed?'Đang điều tra · chưa chặn':'Chưa xác minh kết quả',tone:verified?'good':failureNew?'bad':'neutral',next:verified?'Đã có bằng chứng kết quả trong phạm vi kiểm thử. Xem giới hạn và audit bên dưới.':running?'Tiếp theo: chờ Agent phân tích, không coi tiến trình đang chạy là thành công.':badAI?'Tiếp theo: sửa/chạy lại phân tích AI, hoặc analyst quyết định riêng dựa trên bằng chứng đã kiểm chứng.':proposed?'Tiếp theo: xem đề xuất và phê duyệt hành động đúng phạm vi.':software?'Tiếp theo: xác nhận đèn vật lý và kiểm thử lại sau phản hồi.':'Tiếp theo: thu bằng chứng, phân tích và chọn hành động phù hợp.'};
}
// END PURE JOURNEY MODEL

function toast(title,text,tone='info',key='') {
  if(!popupsEnabled || (key && toastKeys.has(key)))return;
  if(key){toastKeys.add(key);if(toastKeys.size>300)toastKeys.delete(toastKeys.values().next().value);}
  const card=el('article',undefined,'result-toast '+tone);
  if(tone==='error')card.setAttribute('role','alert');
  const close=el('button','×','toast-close');close.setAttribute('aria-label','Đóng thông báo');close.onclick=()=>card.remove();
  card.append(el('strong',title),el('p',text),close);$('toast-stack').append(card);
  while($('toast-stack').children.length>4)$('toast-stack').firstElementChild.remove();
  if(tone!=='error')setTimeout(()=>card.remove(),10000);
}

function notifyChanges(previous,s) {
  if(!previous)return; // Opening a page must not replay old incident results.
  const known=new Set((previous.incidents||[]).map(i=>i.id));
  for(const i of s.incidents||[])if(!known.has(i.id))toast('Phát hiện mới',(SCENARIOS[i.rule_id]||'Cảnh báo Wazuh')+' · case '+i.id.slice(0,8)+'. Chưa đồng nghĩa đã chặn.','warning','incident:'+i.id);
  for(const name of ['job','ai_job']){
    const current=s[name],old=previous[name];
    if(current?.finished && current.finished!==old?.finished){
      const r=s.ai_report;const matching=name==='ai_job' && (r?.incident_id===current.incident || (r?.error && s.soar_evidence?.incident===current.incident));
      const failed=current.error || (matching && (r.error || r.fallback_reason));
      toast(failed?'Tác vụ chưa đạt':name==='ai_job'?'Agent đã kết thúc lượt xử lý':'Tác vụ SOAR đã kết thúc',failed?'Xem thông báo lỗi và bằng chứng bên dưới. Không coi tác vụ này là phản hồi thành công.':'Kiểm tra kết quả từng bước; hoàn tất tác vụ chưa đồng nghĩa đã chặn hoặc khôi phục.',failed?'error':'info',name+':'+current.finished);
    }
  }
  const proof=s.soar_evidence,old=previous.soar_evidence;
  if(!proof?.incident || proof.incident!==old?.incident)return; // Switching cases is not a new event.
  const key=a=>a.timestamp+':'+a.event_type;
  const seen=new Set((old.audit||[]).map(key));
  const labels={light_auto_restored_verified:['AUTO đã được xác minh','Wazuh xác nhận lệnh và trạng thái AUTO. Cần xác nhận đèn vật lý.','success'],light_hold_retest_verified:['Đã kiểm chứng khóa MQTT','Các yêu cầu kiểm thử lại bị từ chối theo audit. HTTP trực tiếp chưa bị khóa.','success'],light_physical_recovery_operator_confirmed:['Đã ghi nhận quan sát đèn','Người vận hành xác nhận đèn hoạt động lại. Đây là quan sát của con người.','success'],light_recovery_failed:['Khôi phục chưa thành công','Xem audit lỗi; không suy diễn thiết bị đã phục hồi.','error'],action_failed:['SOAR thực thi lỗi','Cần đối chiếu trạng thái trước khi thử lại.','error']};
  for(const a of proof.audit||[])if(!seen.has(key(a)) && labels[a.event_type])toast(...labels[a.event_type],proof.incident+':'+key(a));
}

function renderJourney(s,inc,proof) {
  const model=deriveJourney(s,inc,proof);const root=$('journey-steps');root.replaceChildren();
  $('journey-title').textContent=inc?(SCENARIOS[inc.rule_id]||'Điều tra cảnh báo'):'Chọn một sự cố để theo dõi';
  $('journey-meta').textContent=inc?'Case '+inc.id.slice(0,8)+' · Rule '+inc.rule_id+' · '+new Date(inc.alert_time*1000).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' · '+(inc.status==='closed'?'Hồ sơ đã đóng':'Đang theo dõi hồ sơ'):'Chỉ hiển thị trạng thái của sự cố đang chọn.';
  $('journey-result').className='badge '+model.tone;$('journey-result').textContent=model.result;
  model.steps.forEach((step,i)=>{const card=el('article',undefined,'journey-card '+step.status);card.append(el('span',String(i+1).padStart(2,'0'),'journey-number'),el('h3',step.title),el('strong',step.label,'journey-label'),el('p',step.detail));root.append(card);});
  $('journey-next').textContent=model.next;
  const lp=s.light_policy;
  $('scope-notice').textContent=inc?.rule_id==='110200'?'Phạm vi: khóa lệnh đèn qua Gateway MQTT. HTTP trực tiếp chưa bị khóa.'+(lp?.incident===inc.id && lp.expires*1000<=Date.now()?' Phiên bảo vệ đã hết hạn; khóa MQTT không còn hiệu lực.':''): 'Phạm vi: Suricata là IDS thụ động; chặn IP chỉ được công bố khi có adapter và audit thực thi tương ứng.';
  $('monitor-pill').textContent=s.monitor?.error?'Lỗi giám sát Wazuh':s.monitor?.running?'Đang đồng bộ Wazuh':'Chưa kết nối giám sát';
  $('monitor-pill').classList.toggle('offline',!!s.monitor?.error || !s.monitor?.running);
}

function el(tag, text, cls) { const n=document.createElement(tag); if(text!==undefined)n.textContent=String(text); if(cls)n.className=cls; return n; }
function badge(value, good, bad) {
  const cls = good&&good.includes(value)?'good':bad&&bad.includes(value)?'bad':'neutral';
  return el('span', value, 'badge '+cls);
}
function timeLabel(s) { return s?new Date(s).toLocaleTimeString('vi-VN',{hour12:false,timeZone:'Asia/Ho_Chi_Minh'}):'—'; }
function message(text, error=false) { $('message').textContent=text; $('message').classList.toggle('error',error); }

async function action(name, body={}) {
  try {
    const r = await fetch('/api/action/phys/'+name, {method:'POST',
      headers:{'Content-Type':'application/json','X-Demo-Token':token}, body:JSON.stringify(body)});
    const result = await r.json(); if(!r.ok) throw new Error(result.error);
    message('Đã nhận thao tác. Đang chờ kết quả thực tế…'); toast('Đã nhận yêu cầu','Đang xử lý. Chỉ xác nhận thành công sau khi có kết quả kiểm chứng.'); await poll(); return true;
  } catch(e) { message('Không thực hiện được: '+e.message, true); toast('Không thực hiện được',String(e.message),'error'); return false; }
}

function renderDevice(d) {
  const root = $('device-state'); root.replaceChildren();
  if(!d || Object.keys(d).length===0){ root.append(el('span','Chưa có state','muted')); return; }
  if(d.state_is_current===false){root.append(el('span','Không có telemetry hiện tại. Bản ghi cuối: '+timeLabel(d.state_observed_at)+' · dữ liệu cũ, không xác nhận thiết bị đang hoạt động.','error'));return;}
  if('light_mode' in d){root.append(el('span','Đèn: '+(d.light?'ON':'OFF')+' · '+d.light_mode+' · PIR: '+String(d.motion)+' · PAJ: '+String(d.sensor)+' · state '+timeLabel(d.state_observed_at)));return;}
  root.append(el('span','Lab armed: '), badge(String(!!d.lab_armed), ['true'], null), document.createTextNode('  '));
  root.append(el('span','Đèn bị vô hiệu: '), badge(String(!!d.light_suppressed), ['false'], ['true']), document.createTextNode('  '));
  root.append(el('span','Mapping: '), badge(d.mapping_state||'—', ['BASELINE'], ['INVERTED']));
}

function renderIncidents(list) {
  if($('case-scope').value==='current')list=(list||[]).filter(i=>['110101','110190','110200','110170','110171'].includes(i.rule_id) && i.alert_time*1000>=Date.now()-86400000);
  const root = $('incidents'); root.replaceChildren();
  if(!list || !list.length){ selected=null;root.append(el('p','Chưa có incident. Bấm “Làm mới phát hiện”.','muted')); return; }
  if(!selected || !list.some(i=>i.id===selected)) selected = (list.find(i=>i.actionable && i.actor) || list[0]).id;
  for(const inc of list) {
    const row = el('button', undefined, 'event-row'+(inc.id===selected?' selected':''));
    row.style.width='100%'; row.style.textAlign='left'; row.style.cursor='pointer';
    const statusNames={closed:'Đã đóng',review_required:'Cần điều tra',awaiting_approval:'Chờ phê duyệt',contained_pending_verification:'Đã hạn chế · chờ xác minh',action_failed:'Phản hồi lỗi'};
    row.append(el('strong', SCENARIOS[inc.rule_id]||'Cảnh báo '+inc.rule_id),el('span','Rule '+inc.rule_id+' · '+inc.id.slice(0,8),'case-reference'),
      el('span', (inc.rule_id==='110160'?'thiết bị: ':'mục tiêu cô lập: ')+(inc.actor||'—')+' · '+new Date(inc.alert_time*1000).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'}), 'event-detail'),
      badge(statusNames[inc.status]||inc.status, ['Đã đóng'], ['reconciliation_required','policy_conflict_manual_review','Phản hồi lỗi']),
      badge(inc.actionable?'có thể duyệt':inc.status==='closed'?'đã đóng':inc.actor && inc.eligible?'hết hạn duyệt cô lập':'điều tra / chưa cô lập', ['có thể duyệt'], null));
    row.onclick = () => { selected=inc.id; render(state); };
    root.append(row);
  }
}

function section(root, title, items, fmt) {
  if(!items || !items.length) return;
  root.append(el('h3', title));
  const ul = el('ul');
  for(const it of items) ul.append(el('li', fmt?fmt(it):it));
  root.append(ul);
}
function disclosureState(root) {
  return [...root.querySelectorAll('details')].map((node,index)=>({
    key:node.querySelector(':scope > summary')?.textContent||String(index),
    open:node.open,focused:node.querySelector(':scope > summary')===document.activeElement
  }));
}
function restoreDisclosures(root,saved) {
  const byKey=new Map(saved.map(item=>[item.key,item]));
  for(const node of root.querySelectorAll('details')){
    const item=byKey.get(node.querySelector(':scope > summary')?.textContent);
    if(!item)continue;
    node.open=item.open;
    if(item.focused)node.querySelector(':scope > summary')?.focus({preventScroll:true});
  }
}
let lastReportKey=null,lastReportIncident=null;
function renderReport(r) {
  const key=JSON.stringify([selected,r]);
  if(key===lastReportKey)return; // Polling must not rebuild an unchanged open report.
  const root=$('ai-report'),saved=lastReportIncident===selected?disclosureState(root):[];
  renderReportContent(r);
  restoreDisclosures(root,saved);
  lastReportKey=key;lastReportIncident=selected;
}
const INV_STATUS={CONFIRMED:'Đã xác nhận',INFERRED:'Suy luận',UNKNOWN:'Chưa biết'};
function investigationCard(r) {
  // Thẻ điều tra chung cho mọi kịch bản. Mọi dòng lấy từ hồ sơ điều tra của backend;
  // trường không có bằng chứng hiện "Chưa biết".
  const inv = r.investigation, card = el('section', undefined, 'inv-card');
  const head = el('div', undefined, 'inv-head');
  head.append(el('h3', 'Điều tra: ' + (inv.scenario || 'sự cố')));
  head.append(el('span', 'Rule ' + inv.rule_id, 'badge neutral'));
  card.append(head);
  const rows = el('dl', undefined, 'inv-rows');
  for (const r2 of inv.display_rows || []) {
    const dt = el('dt', r2.label), dd = el('dd');
    const unknown = r2.status === 'UNKNOWN';
    dd.append(el(unknown ? 'span' : 'code', r2.value, unknown ? 'muted' : undefined),
      el('span', INV_STATUS[r2.status] || r2.status, 'inv-tag ' + r2.status));
    if (r2.note) dd.append(el('small', (r2.sources && r2.sources.length ? r2.sources.join(', ') + ' — ' : '') + r2.note, 'muted'));
    rows.append(dt, dd);
  }
  card.append(rows);
  const sec = key => (r.sections || []).find(x => x.key === key) || {};
  const found = sec('phat_hien'), cause = sec('nguyen_nhan'), end2 = sec('ket_luan');
  const ai = found.origin === 'ai_inference';
  card.append(el('h3', ai ? 'Diễn giải của AI' : 'Diễn giải (văn bản mẫu theo rule, không phải AI)'));
  if (found.content) card.append(el('p', found.content));
  if (cause.content) { const p = el('p', cause.content); p.prepend(el('strong', 'Nguyên nhân khả dĩ' + (cause.origin === 'ai_inference' ? ' (AI)' : '') + ': ')); card.append(p); }
  if (end2.content) { const p = el('p', end2.content); p.prepend(el('strong', 'Kết quả' + (end2.origin === 'ai_inference' ? ' (AI)' : ' (hệ thống)') + ': ')); card.append(p); }
  const cor = inv.correlation || {};
  card.append(el('p', 'Phương pháp liên kết: ' + (cor.method || '') + (cor.broker_log_available && cor.line_hash_identical_to_wazuh_raw_sha256 ? ' (dòng log Mosquitto trùng từng byte với Wazuh)' : '') + '. Không ghép sự kiện theo độ gần thời gian.', 'muted'));
  const rb = inv.response_basis || {};
  if (rb.note) card.append(el('p', 'Cơ sở phản hồi: ' + rb.note, 'muted'));
  return card;
}
function renderReportContent(r) {
  const root = $('ai-report'); root.replaceChildren();
  $('inc-badge').replaceWith(Object.assign(badge(selected?selected.slice(0,8):'CHƯA CHỌN'), {id:'inc-badge'}));
  if(!selected){root.append(el('p','Chọn incident trong phạm vi hiện tại để điều tra.','muted'));return;}
  if(!r){ root.append(el('p','Chưa có báo cáo AI. Chọn incident rồi bấm “Phân tích AI”.','muted')); return; }
  if(r.error){ root.append(el('p','Báo cáo AI chưa đạt kiểm tra tính chính xác, không dùng để duyệt phản hồi. Bản gốc vẫn được lưu để truy vết.','error')); return; }
  if(selected && r.incident_id!==selected){root.append(el('p','Đang lấy báo cáo đúng incident đã chọn…','muted'));return;}
  const real = LLM_BACKENDS.includes(r.backend);
  root.append(el('p','Nguồn bằng chứng: '+(r.evidence_source==='wazuh_indexer'?'Wazuh Indexer qua TLS':'Snapshot trước đợt rà soát / chưa xác định nguồn mới')+' · '+r.backend,'muted'));
  const model=r.model_assessment;
  if(r.investigation){root.append(investigationCard(r));}
  else{
  root.append(el('h3',real?'Kết luận của AI Agent':'Bản tóm tắt dự phòng — chưa có suy luận mô hình'));
  root.append(el('p',r.summary||'Chưa có kết luận.'));
  }
  if(model){section(root,'Giả thuyết từ bằng chứng',model.suspected_causes);section(root,'Chưa thể kết luận',model.uncertainty);root.append(el('p','Mức tin cậy do AI tự đánh giá: '+({low:'Thấp',medium:'Trung bình',high:'Cao'}[model.confidence]||'Chưa rõ')+' · cần đối chiếu bằng chứng.','muted'));}
  else root.append(el('p','Fallback: '+(r.fallback_reason||'unknown'),'muted'));
  const evidenceDetails=el('details');evidenceDetails.append(el('summary','Bằng chứng và số liệu truy vấn Wazuh'));const facts=el('div');evidenceDetails.append(facts);root.append(evidenceDetails);
  if(r.computed_metrics){const m=r.computed_metrics;facts.append(el('h3','Mẫu hoạt động thiết bị trong snapshot'));facts.append(el('p',m.evidence_count+' sự kiện / '+m.observed_span_seconds+' giây · '+(m.events_per_second??'không đủ mẫu')+' sự kiện/giây'));facts.append(el('p',JSON.stringify(m.counts_by_event)));facts.append(el('p','Mẫu hoạt động thiết bị liên quan; alert chính và truy vấn live hiển thị riêng. Không phải số packet hoặc toàn bộ lưu lượng MQTT.','muted'));}
  if(r.computed_metrics?.light_policy_observation_span_seconds!=null)facts.append(el('p','Hai quan sát vi phạm cách nhau '+r.computed_metrics.light_policy_observation_span_seconds+' giây, tính từ timestamp gốc; không phải thời gian PIR liên tục HIGH.'));
  const live=Object.entries(r.investigation_evidence||{}).filter(([name,result])=>result.source==='wazuh_indexer_tls_verified');
  if(live.length){facts.append(el('h3','Truy vấn Wazuh do Agent chọn'));for(const [name,result] of live){facts.append(el('p',name+' · '+(result.events||[]).length+' chi tiết / '+(result.analyzed_alerts_count??(result.events||[]).length)+' alert trong mẫu truy vấn · '+JSON.stringify(result.unique_producer_counts_by_event||result.counts_by_event||{})+(result.truncated?' · mẫu bị giới hạn':'')));}}
  if(r.analysis_duration_seconds!=null)facts.append(el('p','Thời gian phân tích: '+r.analysis_duration_seconds+' giây · chu kỳ nhận alert chạy riêng.','muted'));
  section(root,real?'Bước tiếp theo do Agent đề xuất':'Hướng kiểm tra tham khảo — fallback',model?.recommendation_codes||r.recommended_actions,a=>typeof a==='string'?(ADVICE[a]||a):a.text);
  if(r.response_proposals?.length){root.append(el('h3','Hướng xử lý được hỗ trợ'));for(const p of r.response_proposals)root.append(el('p',(ADVICE[p.recommendation]||'Tiếp tục điều tra')+' · '+(p.executable_after_approval?'Có thể thực hiện sau phê duyệt':p.soar_action?.startsWith('review') || p.soar_action?.startsWith('collect') || p.soar_action==='verify_replay_protection'?'Chỉ đọc và kiểm chứng dữ liệu':'Cần kiểm tra thêm điều kiện')+'.'));}
  if(r.rule_id==='110200' || (state?.incidents||[]).find(i=>i.id===selected)?.rule_id==='110200')root.append(el('p','AUTO: đèn theo cảm biến · MANUAL: điều khiển thủ công · motion=true: phát hiện chuyển động · light=false: thiết bị báo đầu ra đèn tắt.','muted'));
  // Chi tiết kỹ thuật cho SOC — ẩn dưới, không chiếm phần chính
  const t=el('details'); t.append(el('summary','Chi tiết kỹ thuật (SOC)'));
  t.append(el('p','Backend: '+(r.backend||'—')+(r.model?' · '+r.model:'')+(real?' · suy luận thật':' · fallback có nhãn'),'muted'));
  if(r.observed_rule_summary){ t.append(el('h3','Điều kiện quan sát tham khảo theo rule')); t.append(el('p', r.observed_rule_summary)); }
  section(t,'Bằng chứng', r.supporting_evidence, e => (e&&e.fact?e.fact:JSON.stringify(e))+(e&&e.source?'  ['+e.source+']':''));
  if(r.timeline && r.timeline.length){ t.append(el('h3','Timeline tương quan (incident này)'));
    const ul=el('ul'); for(const x of r.timeline) ul.append(el('li',(x.collected_at||'')+' · '+x.event_type+' ['+x.layer+']'+(x.physical_verification?' ⚠':''))); t.append(ul); }
  if(!real && r.hypotheses && r.hypotheses.length){ t.append(el('h3','So sánh giả thuyết'));
    for(const h of r.hypotheses){ t.append(el('p','• '+h.claim)); const ul=el('ul');
      (h.supporting||[]).forEach(s=>ul.append(el('li','Ủng hộ: '+s)));
      (h.contradicting||[]).forEach(s=>ul.append(el('li','Phản bác: '+s))); t.append(ul); } }
  if(real && r.investigation_trace && r.investigation_trace.length){ t.append(el('h3','AI đã gọi công cụ read-only'));
    t.append(el('p', r.investigation_trace.map(x=>x.tool+(x.purpose?' ['+x.purpose+']':'')).join('  →  '))); }
  if(!real)section(t,'Checklist tham khảo của fallback', r.recovery_verification);
  t.append(el('p','advisory_only='+r.advisory_only+' · can_approve='+r.can_approve+' · can_execute='+r.can_execute
    +(r.context_sha256?' · context_sha256='+String(r.context_sha256).slice(0,16):''),'muted'));
  root.append(t);
  const d=el('details'); d.append(el('summary','Xem JSON báo cáo đầy đủ')); d.append(el('pre', JSON.stringify(r,null,2))); root.append(d);
  if(r.incident_id && r.incident_id!==selected) root.append(el('p','(Báo cáo mới nhất thuộc incident '+String(r.incident_id).slice(0,8)+')','muted'));
}

function render(s) {
  notifyChanges(previousSnapshot,s);previousSnapshot=s;
  state = s; const active = s.job && s.job.active;
  renderDevice(s.device);
  renderIncidents(s.incidents);
  renderReport(s.ai_report);
  const soar=$('soar-evidence');soar.replaceChildren();
  const proof=s.soar_evidence?.incident===selected?s.soar_evidence:{audit:[],reports:[]};
  const progress=$('case-progress');progress.replaceChildren();
  const progressCase=(s.incidents||[]).find(i=>i.id===selected);
  renderJourney(s,progressCase,proof);
  if(progressCase){
    const native={'110200':'Chính sách đèn AUTO đang bật nhưng hai trạng thái thật báo MANUAL, PIR có chuyển động, đầu ra đèn OFF. Chưa xác nhận đèn vật lý hoặc ý đồ.','110101':'Broker đã từ chối publish (alert Wazuh 110101).','110190':'Gateway đã từ chối mã lệnh trùng (alert Wazuh 110190).','110170':'Suricata đã phát hiện đạt ngưỡng; đây là IDS thụ động, chưa chặn kết nối.'}[progressCase.rule_id]||'Có alert Wazuh; cần điều tra.';
    progress.append(el('h3','Trạng thái thực tế của case'),el('p','Bảo vệ/phát hiện gốc: '+native));
    const report=(s.ai_report?.incident_id===selected || (s.ai_report?.error && proof.incident===selected))?s.ai_report:null;
    const aiElapsed=s.ai_job?.started?Math.max(0,Math.floor((Date.now()-Date.parse(s.ai_job.started))/1000)):0;
    const aiState=s.ai_job?.active && s.ai_job.incident===selected?'đang phân tích · '+aiElapsed+' giây':(s.monitor?.queued_incidents||[]).includes(selected)?'đang xếp hàng':report?.error?'báo cáo không đạt kiểm tra, không dùng để duyệt phản hồi':LLM_BACKENDS.includes(report?.backend)?'đã có kết luận mô hình':report?.fallback_reason?'thất bại: '+report.fallback_reason:'chưa có báo cáo cho case này';
    progress.append(el('p','Agent: '+aiState));
    const completed=proof.audit.filter(a=>['evidence_collection_completed','network_collection_completed'].includes(a.event_type));
    const accepted=proof.audit.some(a=>a.event_type==='agent_readonly_response_accepted');
    progress.append(el('p','SOAR: '+(completed.length?'đã hoàn tất '+completed.length+' lượt kiểm chứng/thu bằng chứng chỉ đọc'+(accepted?' · có lượt theo đề xuất Agent':' · thao tác kiểm chứng trực tiếp'):'chưa có lượt thu bằng chứng hoàn tất')));
    progress.append(el('p',progressCase.rule_id==='110200'?'Phản hồi đèn: '+(s.light_policy?.incident===selected?s.light_policy.status:'chưa có khôi phục cho case này')+' · HTTP trực tiếp chưa bị khóa.':'Cô lập bổ sung: '+(['contained_pending_verification','restored_pending_verification'].includes(progressCase.status)?'xem audit và trạng thái ACL':'chưa có xác nhận cô lập cho case này; thao tác đọc không phải hành động chặn.')));
  }
  const latestProof=proof.reports[0];
  if(latestProof?.blocked_requests!=null){
    soar.append(el('p','Kiểm thử lại sau SOAR: '+latestProof.blocked_requests+' yêu cầu bị khóa · '+latestProof.forwarded_requests_in_query+' chuyển tiếp · '+latestProof.device_executions_in_query+' thực thi trong truy vấn hai mã lệnh. Khôi phục do analyst phê duyệt; HTTP trực tiếp chưa bị khóa.'));
  }else if(latestProof?.action==='verify_replay_protection'){
    const c=latestProof.counts_by_event||{};
    soar.append(el('p','Kiểm chứng cùng command_id '+latestProof.correlation_id+': '+(c.command_forward_enqueued||0)+' lượt enqueue · '+(c.command_executed||0)+' lượt thiết bị báo thực thi · '+(c.gateway_replay_rejected||0)+' lượt trùng bị gateway từ chối. Hiệu ứng vật lý chưa được xác minh.'));
  }else if(latestProof?.action==='review_acl'){
    soar.append(el('p','Đã đối chiếu '+(latestProof.counts_by_event?.mqtt_publish_denied||0)+' bản ghi broker từ chối. Khớp danh tính ACL: '+String(latestProof.acl_review?.identity_found_in_acl)+'. Đây là kiểm tra quyền, chưa phải thay đổi ACL.'));
  }else if(latestProof?.kind==='soar_readonly_network_collection'){
    soar.append(el('p','Đã thu '+(latestProof.alerts||[]).length+' alert mạng liên quan từ Wazuh và kiểm tra dịch vụ. Chặn IP: '+String(latestProof.ip_block_executed)+'. Nguồn quan sát '+latestProof.observed_source_ip+' có thể là NAT.'));
  }
  const completed=proof.audit.filter(e=>['evidence_collection_completed','network_collection_completed'].includes(e.event_type));
  const mutation=proof.audit.some(e=>['light_auto_restored_verified','action_completed'].includes(e.event_type));
  const failed=proof.audit.filter(e=>['light_recovery_failed','action_failed','evidence_collection_failed','network_collection_failed'].includes(e.event_type));
  const latest=proof.audit[proof.audit.length-1];
  const summary=el('div',undefined,'response-summary');
  summary.append(el('strong',mutation?'Có ghi nhận thực thi phản hồi':completed.length?'Đã kiểm chứng bằng chứng · chưa xác nhận chặn/khôi phục':'Chưa có kết quả thực thi được xác minh'));
  summary.append(el('p',mutation?'Xem kết quả xác minh trong tiến trình phía trên.':completed.length?'SOAR đã đọc và đối chiếu dữ liệu. Chưa có bằng chứng thay đổi quyền truy cập hoặc phục hồi thiết bị cho sự cố này.':'Hệ thống chưa có bằng chứng hoàn tất hành động cho sự cố đang chọn.'));
  soar.prepend(summary);
  const labels={incident_created:'Ghi nhận sự cố',analyst_review_required:'Cần người vận hành đánh giá',light_physical_impact_operator_confirmed:'Người quan sát xác nhận đèn bị ảnh hưởng',evidence_collection_completed:'Đối chiếu bằng chứng hoàn tất',network_collection_completed:'Thu thập bằng chứng mạng hoàn tất',agent_readonly_response_rejected:'Đề xuất AI chưa đạt điều kiện kiểm chứng',agent_readonly_response_accepted:'Chấp nhận đề xuất điều tra',evidence_collection_started:'Đang đối chiếu bằng chứng',network_collection_started:'Đang thu bằng chứng mạng',evidence_collection_failed:'Đối chiếu bằng chứng thất bại',network_collection_failed:'Thu bằng chứng mạng thất bại',light_recovery_approved:'Đã duyệt khôi phục',light_mqtt_hold_installed:'Đã hạn chế lệnh đèn qua MQTT',light_recovery_request_published:'Đã gửi yêu cầu AUTO',light_auto_restored_verified:'Đã xác minh AUTO qua Wazuh',light_physical_recovery_operator_confirmed:'Người quan sát xác nhận đèn phục hồi',light_hold_retest_verified:'Thử lại: lệnh đèn bị hạn chế',review_closed:'Đã đóng điều tra',action_completed:'Đã thực thi phản hồi',action_failed:'Thực thi phản hồi thất bại'};
  const table=el('table');const head=el('thead'),hr=el('tr');['Thời gian','Bước xử lý','Kết quả'].forEach(x=>hr.append(el('th',x)));head.append(hr);table.append(head);const body=el('tbody');
  for(const e of [...proof.audit].slice(-6).reverse()){const tr=el('tr');const done=/completed|verified|confirmed|accepted|closed/.test(e.event_type),bad=/failed|rejected/.test(e.event_type);tr.append(el('td',timeLabel(e.timestamp)),el('td',labels[e.event_type]||'Cập nhật hồ sơ điều tra'),el('td',bad?'Cần kiểm tra':done?'Đã ghi nhận':'Theo dõi',bad?'text-warning':''));body.append(tr);}table.append(body);soar.append(table);
  if(!proof.audit.length)soar.append(el('p','Chưa có nhật ký xử lý cho sự cố này.','muted'));
  const hasSel = !!selected;
  $('sync').disabled = active;
  const current=(s.incidents||[]).find(i=>i.id===selected);
  $('collect-network').disabled = active || !current || !['110200','110101','110190','110170','110171'].includes(current.rule_id);
  $('restore').disabled = active || !current || current.status==='closed';
  $('analyze').disabled = active || s.ai_job?.active || !hasSel;
  const proposed=(s.ai_report?.incident_id===selected && LLM_BACKENDS.includes(s.ai_report?.backend) && (s.ai_report.response_proposals||[]).some(p=>p.soar_action==='restrict' && p.target===current?.actor && p.executable_after_approval));
  $('contain').disabled = active || !hasSel || !current?.actionable || !proposed;
  $('close-review').disabled=active || !current || !['review_required','awaiting_approval'].includes(current.status) || !(s.soar_evidence?.audit||[]).some(e=>['evidence_collection_completed','network_collection_completed'].includes(e.event_type));
  $('close').disabled = active || !hasSel || !current || !['contained_pending_verification','restored_pending_verification'].includes(current.status);
  $('contain').hidden=!proposed; $('close').hidden=$('close').disabled;
  if(s.job && s.job.error) message('Thao tác kết thúc với lỗi: '+s.job.error+'.', true);
  else if(s.ai_job?.error) message('Phân tích AI kết thúc với lỗi: '+s.ai_job.error, true);
  else if(active) message('Đang chạy thao tác phòng thủ ('+(s.job.kind||'')+')… chờ kết quả thật.');
  else if(s.ai_job?.active) message('Agent đang phân tích case '+(s.ai_job.incident||'').slice(0,8)+' · chờ '+(s.monitor?.pending_analysis||0)+' case. SOAR thao tác đọc vẫn sẵn sàng.');
  else if(s.monitor?.error) message('Giám sát Wazuh gặp lỗi: '+s.monitor.error,true);
  else message('Giám sát Wazuh: '+(s.monitor?.running?'đang chạy, chu kỳ 10 giây':'chưa chạy')+' · đồng bộ '+timeLabel(s.monitor?.last_sync)+'. Incident mới được phân tích nền; mọi cô lập cần phê duyệt.');
}

async function poll() {
  if(polling) return; polling=true;
  try { const r=await fetch('/api/phys/state'+(selected?'?incident='+encodeURIComponent(selected):'')); if(!r.ok) throw new Error('HTTP '+r.status); render(await r.json()); }
  catch(e){ message('Mất kết nối dashboard: '+e.message, true); }
  finally { polling=false; }
}

const CONSENT = {
  arm_light:['BẬT CHÍNH SÁCH ĐÈN PIR','Bật phiên 30 phút yêu cầu đèn giữ AUTO, với baseline Wazuh thật. Chưa gửi lệnh lên board.'],
  release_light:['KẾT THÚC PHIÊN','Tắt chính sách và gỡ khóa điều khiển đèn MQTT. Không tự đổi trạng thái đèn.'],
  recover_light:['KHÔI PHỤC ĐÈN AUTO','Theo đề xuất Agent và bằng chứng độc lập, khóa lệnh MQTT đổi đèn, cho phép AUTO và khôi phục AUTO. Không khóa HTTP trực tiếp.'],
  recover_light_analyst:['ANALYST QUYẾT ĐỊNH KHÔI PHỤC','Đây là quyết định của analyst, không phải đề xuất AI. SOAR vẫn đọc lại bằng chứng gốc và state hiện tại, khóa lệnh MQTT đổi đèn rồi khôi phục AUTO. HTTP trực tiếp chưa bị khóa.'],
  confirm_light:['XÁC NHẬN VẬT LÝ','Chỉ xác nhận sau khi bạn đi trước PIR và nhìn thấy đèn tự bật, sau đó tắt bình thường. Đây là xác nhận của người quan sát.'],
  close_review:['ĐÓNG ĐIỀU TRA','Đóng hồ sơ sau khi xem bằng chứng SOAR đã thu. Không tuyên bố khôi phục vật lý hoặc thay đổi ACL.'],
  contain: ['DUYỆT & CHẶN', 'Hạn chế quyền MQTT của danh tính đã được server xác minh trong incident. Không chặn IP hoặc sửa chương trình ESP32.'],
  restore_device: ['KHÔI PHỤC THIẾT BỊ', 'Dùng tài khoản responder gửi restore_baseline để gỡ suppress/đảo. Đèn/cử chỉ hoạt động lại.'],
  close_reset: ['KHÔI PHỤC ACL & ĐÓNG', 'Khôi phục ACL được lưu trước cô lập. Đây không phải xác nhận firmware hoặc hiệu ứng vật lý đã phục hồi.']
};
function openConsent(act) {
  pending = act;
  consentIncident=selected;
  $('consent-eyebrow').textContent = CONSENT[act][0];
  $('consent-title').textContent = CONSENT[act][0];
  const incident=(state?.incidents||[]).find(i=>i.id===selected);
  const tamper=incident?.rule_id==='110160';
  const detail=tamper ? ({contain:'Cách ly tài khoản MQTT esp32-s3-01. Không dừng mã cục bộ; không quy kết thiết bị là attacker.',restore_device:'Khôi phục mã golden qua USB COM7 và kiểm tra hash trên host. Thonny phải nhả cổng.',close_reset:'Chỉ phục hồi ACL sau khi hash mã đã được xác minh khôi phục, rồi đóng incident.'}[act]) : CONSENT[act][1];
  $('consent-desc').textContent = detail + (act!=='restore_device' && selected ? ' Incident: '+selected.slice(0,8)+'.' : '');
  $('consent').checked=false; $('operator').value=''; $('confirm').disabled=true;
  $('analyst-reason-field').hidden=act!=='recover_light_analyst';$('analyst-reason').value='';
  $('consent-dialog').showModal();
}
const consentReady = () => { $('confirm').disabled = !$('consent').checked || !$('operator').value.trim() || (pending==='recover_light_analyst' && $('analyst-reason').value.trim().length<20); };

$('collect-network').onclick=()=>{if(selected)action('collect_evidence',{incident:selected});};
$('case-scope').onchange=()=>{selected=null;if(state)render(state);poll();};
$('sync').onclick = () => action('sync');
$('analyze').onclick = () => { if(selected) action('analyze', {incident:selected}); };
$('contain').onclick = () => openConsent('contain');
$('restore').onclick = () => openConsent('restore_device');
$('close-review').onclick=()=>openConsent('close_review');
$('close').onclick = () => openConsent('close_reset');
$('consent').onchange = consentReady; $('operator').oninput = consentReady;
$('analyst-reason').oninput=consentReady;
$('confirm').onclick = async () => {
  const body = {consent:$('consent').checked, operator:$('operator').value.trim()};
  // Every physical01 mutating action is validated server-side against the selected
  // incident (including the device-level responder restore), so always send it.
  body.incident = consentIncident;
  if(pending==='recover_light_analyst')body.reason=$('analyst-reason').value.trim();
  const ok = await action(pending, body);
  if(ok) $('consent-dialog').close();
};
$('toggle-notifications').setAttribute('aria-pressed',String(popupsEnabled));
$('toggle-notifications').textContent='Thông báo: '+(popupsEnabled?'Bật':'Tắt');
$('toggle-notifications').onclick=()=>{popupsEnabled=!popupsEnabled;try{localStorage.setItem('defender.popups',popupsEnabled?'on':'off');}catch{}$('toggle-notifications').setAttribute('aria-pressed',String(popupsEnabled));$('toggle-notifications').textContent='Thông báo: '+(popupsEnabled?'Bật':'Tắt');if(!popupsEnabled)$('toast-stack').replaceChildren();};
poll(); setInterval(poll, 1500);

async function pollObservability(){
  const root=$('observability');if(!root)return;
  let saved=null;
  try{
    const response=await fetch('/api/siem/overview');if(!response.ok)throw new Error('HTTP '+response.status);
    const data=await response.json();saved=disclosureState(root);root.replaceChildren();
    if(data.status!=='ready'){$('metrics-updated').textContent='Chưa có số liệu mới · không coi dữ liệu cũ là hiện tại';root.append(el('p',data.status==='error'?'Không lấy được số liệu: '+data.error:'Đang lấy số liệu thật…','muted'));return;}
    renderMonitoring(data);
    const w=data.siem, ids=data.suricata, soar=data.soar;
    root.append(el('p','Cập nhật '+new Date(data.checked_at).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' (giờ VN)'));
    root.append(el('h3','Wazuh · 24 giờ'));
    root.append(el('p','Alert đồ án: '+w.project_alerts+' · Phát hiện mạng: '+w.network_findings+' · Replay bị chặn: '+w.blocked_replay_findings+' · ACL từ chối: '+w.acl_denial_findings+' · Tampering lịch sử: '+w.tamper_findings+' · Khôi phục: '+w.recovery_records+' · Audit SOAR: '+w.soar_audit_records+' · Marker IDS: '+w.ids_validation_markers));
    const rules=el('p');Object.entries(w.by_rule).sort((a,b)=>b[1]-a[1]).forEach(([id,n])=>rules.append(el('span','Rule '+id+': '+n+'   ')));root.append(rules);
    root.append(el('h3','Cảnh báo cần đối chiếu bằng chứng (không gồm audit/marker)'));
    for(const a of w.finding_alerts||[])root.append(el('p',new Date(a.timestamp).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' · Rule '+a.rule+' · '+a.description+' · '+a.location));
    root.append(el('p','Trong Wazuh chọn Last 24 hours; lọc rule.id:110170 hoặc 110171 cho IDS, 110101 cho ACL, 110190 cho replay; 110193 là vận hành, 110110 chỉ là marker.','muted'));
    const alerts=el('details');alerts.append(el('summary','Alert Wazuh gần nhất — timestamp, rule, nguồn log'));
    for(const a of w.recent_alerts)alerts.append(el('p',new Date(a.timestamp).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' · '+a.rule+' · '+(a.event_type||a.description)+' · '+a.location));root.append(alerts);
    root.append(el('h3','Suricata · từ lần khởi động sensor hiện tại'));
    if(ids.error)root.append(el('p',ids.error,'bad'));
    else{
      root.append(el('p','Packets: '+(ids.kernel_packets??'đang chờ')+' · Drops: '+(ids.kernel_drops??'—')+' · TLS: '+(ids.eve_counts.tls||0)+' · Flow: '+(ids.eve_counts.flow||0)+' · IDS alert: '+(ids.eve_counts.alert||0)));
      root.append(el('p','IDS quan sát mạng thụ động, không giải mã MQTT TLS, không phát hiện sửa file qua USB. SID 1000001 là marker kiểm chứng, KHÔNG phải tấn công.','muted'));
      for(const a of ids.latest_alerts)root.append(el('p',a.timestamp+' · SID '+a.sid+' · '+a.signature+' · '+a.classification));
    }
    root.append(el('h3','SOAR · journal và ACL thực tế'));
    root.append(el('p','Journal gồm cả lịch sử có sẵn trong FULL; awaiting_approval lưu trong DB không đồng nghĩa còn hạn phản ứng 10 phút.','muted'));
    root.append(el('p',Object.entries(soar.status_counts).map(([k,v])=>k+': '+v).join(' · ')));
    const p=soar.policy;if(p?.incident)root.append(el('p','Case '+p.incident.slice(0,8)+' · '+p.status+' · ACL khớp trước cách ly: '+p.matches_pre_containment+' · ACL khớp bản chặn: '+p.matches_contained+' · cùng container: '+p.same_broker_container));
    if(p?.current_sha256){const hashes=el('details');hashes.append(el('summary','Đối chiếu SHA-256 ACL'));hashes.append(el('pre',JSON.stringify(p,null,2)));root.append(hashes);}
    if(soar.saved_quarantine_probe?.verified)root.append(el('p','Kiểm chứng đã lưu lúc cách ly: PUBACK '+soar.saved_quarantine_probe.device_publish_reason+' (Not authorized), marker nhận được: '+soar.saved_quarantine_probe.command_marker_received+'. Đây là probe kiểm tra, không phải lệnh chấp hành.'));
    const audit=el('details');audit.append(el('summary','Timeline SOAR — phê duyệt / thực thi / khôi phục'));
    for(const a of soar.recent_audit)audit.append(el('p',new Date(a.timestamp).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' · '+a.incident.slice(0,8)+' · '+a.event_type+' · '+JSON.stringify(a.details)));root.append(audit);
  }catch(e){$('metrics-updated').textContent='Mất kết nối số liệu · dữ liệu có thể đã cũ';root.replaceChildren(el('p','Không lấy được thống kê: '+e.message,'muted'));}
  finally{if(saved)restoreDisclosures(root,saved);}
}
function renderMonitoring(data){
  const w=data.siem;
  $('metrics-updated').textContent='Cập nhật '+timeLabel(data.checked_at)+' · giờ Việt Nam';
  const metrics=$('monitor-metrics');metrics.replaceChildren();
  for(const [title,value,detail,tone] of [
    ['Truy cập trái quyền',w.acl_denial_findings,'Broker từ chối gửi lệnh','blue'],
    ['Lệnh gửi trùng',w.blocked_replay_findings,'Gateway từ chối lệnh lặp','teal'],
    ['Bất thường đèn PIR',w.by_rule?.['110200'],'Cần đối chiếu và xử lý','amber'],
    ['Bất thường mạng',w.network_findings,'Suricata phát hiện · chưa chặn','purple']]){
    const card=el('article',undefined,'security-metric '+tone);card.append(el('span',title),el('strong',value??'—'),el('small',detail));metrics.append(card);
  }
  const root=$('alert-feed');root.replaceChildren();
  const table=el('table');const head=el('thead'),row=el('tr');['Thời gian','Cảnh báo','Hệ thống ghi nhận','Bảo vệ ban đầu'].forEach(x=>row.append(el('th',x)));head.append(row);table.append(head);const body=el('tbody');
  for(const a of (w.finding_alerts||[]).slice(0,8)){
    const tr=el('tr'),rule=String(a.rule);const native={'110101':'Đã từ chối publish','110190':'Đã từ chối lệnh trùng','110200':'Ghi nhận bất thường đèn','110170':'Phát hiện · chưa chặn','110171':'Phát hiện · chưa chặn'};
    tr.append(el('td',new Date(a.timestamp).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})),el('td',SCENARIOS[rule]||'Cảnh báo cần điều tra'),el('td',rule.startsWith('11017')?'Suricata → Wazuh':'Wazuh · '+rule),el('td',native[rule]||'Cần đối chiếu'));body.append(tr);
  }
  table.append(body);root.append(table);
  if(!(w.finding_alerts||[]).length)root.append(el('p','Chưa có cảnh báo trong kết quả truy vấn. Đây không phải khẳng định hệ thống không có rủi ro.','muted'));
}
pollObservability();setInterval(pollObservability,5000);
