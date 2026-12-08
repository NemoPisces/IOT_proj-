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
  root.append(el('span','Lab armed: '), badge(String(!!d.lab_armed), ['true'], null), document.createTextNode('  '));
  root.append(el('span','Đèn bị vô hiệu: '), badge(String(!!d.light_suppressed), ['false'], ['true']), document.createTextNode('  '));
  root.append(el('span','Mapping: '), badge(d.mapping_state||'—', ['BASELINE'], ['INVERTED']));
}

function renderIncidents(list) {
  const root = $('incidents'); root.replaceChildren();
  if(!list || !list.length){ root.append(el('p','Chưa có incident physical01. Bấm “Làm mới phát hiện”.','muted')); return; }
  if(!selected || !list.some(i=>i.id===selected)) selected = (list.find(i=>i.eligible && i.actor) || list[0]).id;
  for(const inc of list) {
    const row = el('button', undefined, 'event-row'+(inc.id===selected?' selected':''));
    row.style.width='100%'; row.style.textAlign='left'; row.style.cursor='pointer';
    row.append(el('strong', 'Rule '+inc.rule_id+' · '+inc.id.slice(0,8)),
      el('span', 'actor: '+(inc.actor||'—'), 'event-detail'),
      badge(inc.status, ['closed'], ['reconciliation_required','policy_conflict_manual_review']),
      badge(inc.eligible?'eligible':'review', ['eligible'], null));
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
  if(r.error){ root.append(el('p','Báo cáo: '+r.error,'muted')); return; }
  const real = r.backend==='ollama_agent';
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
  $('restore').disabled = active;
  $('analyze').disabled = active || !hasSel;
  $('contain').disabled = active || !hasSel;
  $('close').disabled = active || !hasSel;
  if(s.job && s.job.error) message('Thao tác kết thúc với lỗi: '+s.job.error+'.', true);
  else if(active) message('Đang chạy thao tác phòng thủ ('+(s.job.kind||'')+')… chờ kết quả thật.');
  else message('Sẵn sàng. Chọn incident, phân tích AI, rồi quyết định chặn/khôi phục/đóng.');
}

async function poll() {
  if(polling) return; polling=true;
  try { const r=await fetch('/api/phys/state'); if(!r.ok) throw new Error('HTTP '+r.status); render(await r.json()); }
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
