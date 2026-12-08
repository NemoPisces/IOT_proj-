'use strict';
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="demo-token"]').content;
let state = null, selected = null, polling = false, pending = null;

function el(tag, text, cls) { const n=document.createElement(tag); if(text!==undefined)n.textContent=String(text); if(cls)n.className=cls; return n; }
function badge(value, good, bad) {
  const cls = good&&good.includes(value)?'good':bad&&bad.includes(value)?'bad':'neutral';
  return el('span', value, 'badge '+cls);
}
function timeLabel(s) { return s?new Date(s).toLocaleTimeString('vi-VN',{hour12:false}):'—'; }
function message(text, error=false) { $('message').textContent=text; $('message').classList.toggle('error',error); }

async function action(name, body={}) {
  try {
    const r = await fetch('/api/action/phys/'+name, {method:'POST',
      headers:{'Content-Type':'application/json','X-Demo-Token':token}, body:JSON.stringify(body)});
    const result = await r.json(); if(!r.ok) throw new Error(result.error);
    message('Đã nhận thao tác. Đang chờ kết quả thực tế…'); await poll(); return true;
  } catch(e) { message('Không thực hiện được: '+e.message, true); return false; }
}

function renderDevice(d) {
  const root = $('device-state'); root.replaceChildren();
  if(!d || Object.keys(d).length===0){ root.append(el('span','Chưa có state','muted')); return; }
  if('light_mode' in d){root.append(el('span','Đèn: '+(d.light?'ON':'OFF')+' · '+d.light_mode+' · PIR: '+String(d.motion)+' · PAJ: '+String(d.sensor)+' · state '+timeLabel(d.state_observed_at)));return;}
  root.append(el('span','Lab armed: '), badge(String(!!d.lab_armed), ['true'], null), document.createTextNode('  '));
  root.append(el('span','Đèn bị vô hiệu: '), badge(String(!!d.light_suppressed), ['false'], ['true']), document.createTextNode('  '));
  root.append(el('span','Mapping: '), badge(d.mapping_state||'—', ['BASELINE'], ['INVERTED']));
}

function renderIncidents(list) {
  const root = $('incidents'); root.replaceChildren();
  if(!list || !list.length){ root.append(el('p','Chưa có incident physical01. Bấm “Làm mới phát hiện”.','muted')); return; }
  if(!selected || !list.some(i=>i.id===selected)) selected = (list.find(i=>i.actionable && i.actor) || list[0]).id;
  for(const inc of list) {
    const row = el('button', undefined, 'event-row'+(inc.id===selected?' selected':''));
    row.style.width='100%'; row.style.textAlign='left'; row.style.cursor='pointer';
    row.append(el('strong', 'Rule '+inc.rule_id+' · '+inc.id.slice(0,8)),
      el('span', (inc.rule_id==='110160'?'thiết bị cách ly: ':'caller: ')+(inc.actor||'—')+' · '+new Date(inc.alert_time*1000).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'}), 'event-detail'),
      badge(inc.status, ['closed'], ['reconciliation_required','policy_conflict_manual_review']),
      badge(inc.actionable?'có thể duyệt':'lịch sử / chỉ xem', ['có thể duyệt'], null));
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
function renderReport(r) {
  const root = $('ai-report'); root.replaceChildren();
  $('inc-badge').replaceWith(Object.assign(badge(selected?selected.slice(0,8):'CHƯA CHỌN'), {id:'inc-badge'}));
  if(!r){ root.append(el('p','Chưa có báo cáo AI. Chọn incident rồi bấm “Phân tích AI”.','muted')); return; }
  if(selected && r.incident_id!==selected){root.append(el('p','Đang lấy báo cáo đúng incident đã chọn…','muted'));return;}
  if(r.error){ root.append(el('p','Báo cáo: '+r.error,'muted')); return; }
  const real = r.backend==='ollama_agent';
  root.append(el('p','Nguồn bằng chứng: '+(r.evidence_source==='wazuh_indexer'?'Wazuh Indexer qua TLS':'Snapshot trước đợt rà soát / chưa xác định nguồn mới')+' · '+r.backend,'muted'));
  const H = r.human_report;
  if(H){
    const hd=el('p'); hd.append(el('strong','PHÂN TÍCH SỰ CỐ IoT   '), el('span','Mức nguy hiểm: '),
      badge(String(H.muc_nguy_hiem||'').toUpperCase(), ['LOW','INFORMATIONAL'], ['HIGH','MEDIUM','CRITICAL']));
    root.append(hd);
    root.append(el('p','Incident: '+String(H.incident_id||'').slice(0,12)+(H.thoi_gian_vn?'  ·  '+H.thoi_gian_vn:''),'muted'));
    root.append(el('h3','1. Phát hiện điều gì?')); root.append(el('p', H.phat_hien||'—'));
    root.append(el('h3','2. Ai thực hiện?'));
    const a=H.ai_thuc_hien||{}, au=el('ul');
    au.append(el('li','Tài khoản liên quan: '+(a.tai_khoan||'Chưa xác định')));
    au.append(el('li','Hành vi phát hiện: '+(a.hanh_vi_phat_hien||'Chưa xác định')));
    au.append(el('li','Bằng chứng tấn công: '+(a.bang_chung_tan_cong||'—')));
    au.append(el('li','Trạng thái ủy quyền: '+(a.trang_thai_uy_quyen||'Chưa xác định')));
    root.append(au);
    root.append(el('h3','3. Thiết bị bị ảnh hưởng như thế nào?'));
    const tb=el('ul');
    for(const row of (H.thiet_bi_anh_huong||[])){
      const li=el('li'); li.append(el('strong',(row.muc||'')+': '), document.createTextNode(row.trang_thai||'—')); tb.append(li);
    }
    root.append(tb);
    root.append(el('h3','4. Nhận định của AI')); root.append(el('p', H.nhan_dinh_ai||'—'));
    if(real && r.model_assessment){
      const m=r.model_assessment;
      root.append(el('p','Mô hình local bổ sung — độ tin: '+(m.confidence||'—')
        +(m.suspected_causes&&m.suspected_causes.length?'; giả thuyết: '+m.suspected_causes.join(', '):'')
        +(m.uncertainty&&m.uncertainty.length?'; chưa chắc: '+m.uncertainty.join(', '):''),'muted'));
    }
    root.append(el('h3','5. Hành động đề xuất'));
    const ol=el('ol'); for(const act of (H.hanh_dong_de_xuat||[])) ol.append(el('li', act)); root.append(ol);
    root.append(el('p', H.ghi_chu||'AI chỉ đề xuất. Mọi hành động chặn và khôi phục phải được phê duyệt.','muted'));
  } else {
    if(r.severity){ const p=el('p'); p.append(el('span','Mức nguy hiểm: '),
      badge(String(r.severity.level||'').toUpperCase(),['LOW','INFORMATIONAL'],['HIGH','MEDIUM'])); root.append(p); }
    if(r.summary) root.append(el('p', r.summary));
  }
  // Chi tiết kỹ thuật cho SOC — ẩn dưới, không chiếm phần chính
  const t=el('details'); t.append(el('summary','Chi tiết kỹ thuật (SOC)'));
  t.append(el('p','Backend: '+(r.backend||'—')+(r.model?' · '+r.model:'')+(real?' · suy luận thật':' · fallback có nhãn'),'muted'));
  if(r.summary){ t.append(el('h3','Nhận định xác định theo rule')); t.append(el('p', r.summary)); }
  section(t,'Bằng chứng', r.supporting_evidence, e => (e&&e.fact?e.fact:JSON.stringify(e))+(e&&e.source?'  ['+e.source+']':''));
  if(r.timeline && r.timeline.length){ t.append(el('h3','Timeline tương quan (incident này)'));
    const ul=el('ul'); for(const x of r.timeline) ul.append(el('li',(x.collected_at||'')+' · '+x.event_type+' ['+x.layer+']'+(x.physical_verification?' ⚠':''))); t.append(ul); }
  if(r.hypotheses && r.hypotheses.length){ t.append(el('h3','So sánh giả thuyết'));
    for(const h of r.hypotheses){ t.append(el('p','• '+h.claim)); const ul=el('ul');
      (h.supporting||[]).forEach(s=>ul.append(el('li','Ủng hộ: '+s)));
      (h.contradicting||[]).forEach(s=>ul.append(el('li','Phản bác: '+s))); t.append(ul); } }
  if(real && r.investigation_trace && r.investigation_trace.length){ t.append(el('h3','AI đã gọi công cụ read-only'));
    t.append(el('p', r.investigation_trace.map(x=>x.tool).join('  →  '))); }
  section(t,'Kiểm chứng khôi phục cần làm', r.recovery_verification);
  t.append(el('p','advisory_only='+r.advisory_only+' · can_approve='+r.can_approve+' · can_execute='+r.can_execute
    +(r.context_sha256?' · context_sha256='+String(r.context_sha256).slice(0,16):''),'muted'));
  root.append(t);
  const d=el('details'); d.append(el('summary','Xem JSON báo cáo đầy đủ')); d.append(el('pre', JSON.stringify(r,null,2))); root.append(d);
  if(r.incident_id && r.incident_id!==selected) root.append(el('p','(Báo cáo mới nhất thuộc incident '+String(r.incident_id).slice(0,8)+')','muted'));
}

function renderEvents(list) {
  const root = $('events'); root.replaceChildren();
  if(!list || !list.length){ root.append(el('p','Chưa có sự kiện.','muted')); return; }
  for(const e of list) {
    const row = el('div', undefined, 'event-row');
    const extra = e.action||e.requested||e.reason||'';
    row.append(el('time', timeLabel(e.collected_at)), el('strong', e.event_type), el('span', extra, 'event-detail'));
    root.append(row);
  }
  root.scrollTop = root.scrollHeight;
}

function render(s) {
  state = s; const active = s.job && s.job.active;
  renderDevice(s.device);
  renderIncidents(s.incidents);
  renderReport(s.ai_report);
  renderEvents(s.events);
  const hasSel = !!selected;
  $('sync').disabled = active;
  const current=(s.incidents||[]).find(i=>i.id===selected);
  $('restore').disabled = active || !current || current.status==='closed';
  $('analyze').disabled = active || s.ai_job?.active || !hasSel;
  $('contain').disabled = active || !hasSel || !current?.actionable;
  $('close').disabled = active || !hasSel || !current || !['contained_pending_verification','restored_pending_verification'].includes(current.status);
  if(s.job && s.job.error) message('Thao tác kết thúc với lỗi: '+s.job.error+'.', true);
  else if(s.ai_job?.error) message('Phân tích AI kết thúc với lỗi: '+s.ai_job.error, true);
  else if(active) message('Đang chạy thao tác phòng thủ ('+(s.job.kind||'')+')… chờ kết quả thật.');
  else if(s.ai_job?.active) message('AI đang đọc bằng chứng Wazuh; thao tác SOAR vẫn sẵn sàng.');
  else message('Sẵn sàng. Chọn incident, phân tích AI, rồi quyết định chặn/khôi phục/đóng.');
}

async function poll() {
  if(polling) return; polling=true;
  try { const r=await fetch('/api/phys/state'+(selected?'?incident='+encodeURIComponent(selected):'')); if(!r.ok) throw new Error('HTTP '+r.status); render(await r.json()); }
  catch(e){ message('Mất kết nối dashboard: '+e.message, true); }
  finally { polling=false; }
}

const CONSENT = {
  contain: ['DUYỆT & CHẶN', 'Thu hồi quyền của physical01-tester trên broker (chèn deny ACL, HUP). Chỉ chặn attacker, không đụng responder/thiết bị.'],
  restore_device: ['KHÔI PHỤC THIẾT BỊ', 'Dùng tài khoản responder gửi restore_baseline để gỡ suppress/đảo. Đèn/cử chỉ hoạt động lại.'],
  close_reset: ['ĐÓNG & RESET', 'Roll back ACL (trả quyền attacker) và đóng incident, sẵn sàng cho lần demo sau.']
};
function openConsent(act) {
  pending = act;
  $('consent-eyebrow').textContent = CONSENT[act][0];
  $('consent-title').textContent = CONSENT[act][0];
  const incident=(state?.incidents||[]).find(i=>i.id===selected);
  const tamper=incident?.rule_id==='110160';
  const detail=tamper ? ({contain:'Cách ly tài khoản MQTT esp32-s3-01. Không dừng mã cục bộ; không quy kết thiết bị là attacker.',restore_device:'Khôi phục mã golden qua USB COM7 và kiểm tra hash trên host. Thonny phải nhả cổng.',close_reset:'Chỉ phục hồi ACL sau khi hash mã đã được xác minh khôi phục, rồi đóng incident.'}[act]) : CONSENT[act][1];
  $('consent-desc').textContent = detail + (act!=='restore_device' && selected ? ' Incident: '+selected.slice(0,8)+'.' : '');
  $('consent').checked=false; $('operator').value=''; $('confirm').disabled=true;
  $('consent-dialog').showModal();
}
const consentReady = () => { $('confirm').disabled = !$('consent').checked || !$('operator').value.trim(); };

$('sync').onclick = () => action('sync');
$('analyze').onclick = () => { if(selected) action('analyze', {incident:selected}); };
$('contain').onclick = () => openConsent('contain');
$('restore').onclick = () => openConsent('restore_device');
$('close').onclick = () => openConsent('close_reset');
$('consent').onchange = consentReady; $('operator').oninput = consentReady;
$('confirm').onclick = async () => {
  const body = {consent:$('consent').checked, operator:$('operator').value.trim()};
  // Every physical01 mutating action is validated server-side against the selected
  // incident (including the device-level responder restore), so always send it.
  body.incident = selected;
  const ok = await action(pending, body);
  if(ok) $('consent-dialog').close();
};
poll(); setInterval(poll, 1500);

async function pollObservability(){
  const root=$('observability');if(!root)return;
  try{
    const response=await fetch('/api/siem/overview');if(!response.ok)throw new Error('HTTP '+response.status);
    const data=await response.json();root.replaceChildren();
    if(data.status!=='ready'){root.append(el('p',data.status==='error'?'Không lấy được số liệu: '+data.error:'Đang lấy số liệu thật…','muted'));return;}
    const w=data.siem, ids=data.suricata, soar=data.soar;
    root.append(el('p','Cập nhật '+new Date(data.checked_at).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' (giờ VN)'));
    root.append(el('h3','Wazuh · 24 giờ'));
    root.append(el('p','Alert đồ án: '+w.project_alerts+' · Tampering: '+w.tamper_findings+' · Khôi phục: '+w.recovery_records+' · Audit SOAR: '+w.soar_audit_records+' · Marker IDS: '+w.ids_validation_markers));
    const rules=el('p');Object.entries(w.by_rule).sort((a,b)=>b[1]-a[1]).forEach(([id,n])=>rules.append(el('span','Rule '+id+': '+n+'   ')));root.append(rules);
    root.append(el('h3','Cảnh báo cần đối chiếu bằng chứng (không gồm audit/marker)'));
    for(const a of w.finding_alerts||[])root.append(el('p',new Date(a.timestamp).toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' · Rule '+a.rule+' · '+a.description+' · '+a.location));
    root.append(el('p','Trong Wazuh chọn Last 24 hours; lọc rule.id:110160 để xem tampering, rule.id:110110 để xem IDS marker.','muted'));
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
  }catch(e){root.replaceChildren(el('p','Không lấy được thống kê: '+e.message,'muted'));}
}
pollObservability();setInterval(pollObservability,5000);
