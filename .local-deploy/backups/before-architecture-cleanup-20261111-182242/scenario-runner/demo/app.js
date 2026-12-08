'use strict';
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="demo-token"]').content;
let state = null, tab = 'device', snapshotKey = '', historyKey = '', polling = false;
const labels = {
  baseline: ['Hoạt động bình thường', 'Kiểm tra telemetry và quyền publish hợp lệ.'],
  authentication_attempts: ['Thử đăng nhập trái phép', 'Hai lần đăng nhập giả cố định, không dò mật khẩu thật.'],
  unauthorized_publish: ['Thử lệnh OFF ngoài quyền', 'Chỉ nhắm plug-01 mô phỏng; quan sát phản hồi Broker.'],
  collector: ['Thu thập bằng chứng', 'Đối chiếu sự kiện từ log Broker qua Collector.'],
  wazuh: ['Wazuh phát hiện', 'Cảnh báo thật liên kết bằng source event_id.'],
  device_nonexecution: ['Kiểm tra thiết bị', 'Tìm lệnh đã thực thi và telemetry trong cửa sổ quan sát.'],
  incident: ['SOAR tạo incident', 'Liên kết nguồn sự kiện vào kho incident chung.'],
  response_proposal: ['Đề xuất phản ứng', 'Dry-run, chưa thay quyền tài khoản.'],
  ai: ['AI phân tích', 'Ollama hoặc fallback có nhãn; chỉ tư vấn.'],
  legitimate_client_recheck: ['Kiểm tra client hợp lệ', 'Kiểm tra quyền hợp lệ và telemetry vẫn hoạt động.'],
  containment: ['Chặn có phê duyệt', 'Kiểm chứng tài khoản test bị chặn, client hợp lệ không bị ảnh hưởng.'],
  recovery: ['Khôi phục', 'Kiểm chứng quyền publish và ACL đã trở về ban đầu.'],
  closure: ['Đóng incident', 'Chỉ đóng sau các kiểm tra phục hồi.']
};
const stages = Object.keys(labels);
const gates = {
  authentication: ['Baseline đã xong. Giải thích hệ thống đang hoạt động, sau đó cho chạy hai lần đăng nhập giả.', '3. Thử đăng nhập trái phép'],
  publish: ['Quan sát kết quả đăng nhập bị từ chối. Tiếp theo thử gửi OFF ngoài quyền vào plug-01.', '4. Thử gửi lệnh ngoài quyền'],
  analysis: ['Log, cảnh báo Wazuh và incident đã được ghi nhận. Có thể mở Wazuh để đối chiếu trước khi gọi AI.', '5. Cho AI phân tích']
};
const eventNames = {authentication_result:'Broker trả kết quả đăng nhập',command_attempted:'Gửi yêu cầu OFF',command_acknowledged:'Broker trả kết quả publish',presentation_waiting:'Chờ người trình diễn',presentation_advanced:'Người trình diễn tiếp tục',analysis_started:'Bắt đầu phân tích AI',containment_evidence:'Bằng chứng chặn tài khoản',simulation_stopped:'Đã dừng mô phỏng',runner_failed:'Runner gặp lỗi'};
function el(tag, text, cls) { const node=document.createElement(tag); if(text!==undefined)node.textContent=String(text); if(cls)node.className=cls; return node; }
function badge(value) { return el('span',value,'badge '+(['PASS','READY','CLOSED','DENIED'].includes(value)?'good':['FAIL','FAILED','ROLLBACK_FAILED','UNEXPECTED'].includes(value)?'bad':['PENDING','AWAITING_APPROVAL','WAITING_OPERATOR'].includes(value)?'pending':'neutral')); }
function timeLabel(stamp) { return stamp?new Date(stamp).toLocaleTimeString('vi-VN',{hour12:false}):'—'; }
function message(text,error=false) { $('message').textContent=text; $('message').classList.toggle('error',error); }
function detail(parent,label,value) { const dl=el('dl'); dl.append(el('dt',label),el('dd',value??'Chưa có bằng chứng')); parent.append(dl); }
function raw(parent,value,title='Xem dữ liệu nguồn') { const d=el('details');d.append(el('summary',title),el('pre',JSON.stringify(value,null,2)));parent.append(d); }
function card(title) { const node=el('article',undefined,'data-card');node.append(el('h3',title));return node; }
function empty(text='Chưa có dữ liệu cho bước này. Kết quả chỉ xuất hiện sau khi bước thực sự diễn ra.') { return el('p',text,'muted'); }
function list(parent,title,items) { if(!items?.length)return;parent.append(el('h3',title));const ul=el('ul');for(const item of items)ul.append(el('li',typeof item==='string'?item:JSON.stringify(item)));parent.append(ul); }
async function action(name,body={}) {
  try {
    const response=await fetch('/api/action/'+name,{method:'POST',headers:{'Content-Type':'application/json','X-Demo-Token':token},body:JSON.stringify(body)});
    const result=await response.json();if(!response.ok)throw new Error(result.error);
    message('Đã nhận thao tác. Đang chờ kết quả thực tế…');await poll();return true;
  } catch(error) { message('Không thực hiện được: '+error.message,true);return false; }
}
function renderEvidence() {
  const root=$('evidence-content');root.replaceChildren();const a=state.artifacts;
  if(tab==='device') {
    if(a.baseline) {
      const c=card('Mẫu thiết bị thu tại baseline');const events=a.baseline.device_events||[];
      const latest=[...events].reverse().find(e=>e.event_type==='telemetry')||events.at(-1);
      if(latest){detail(c,'Thiết bị / loại',`${latest.device_id} · ${latest.event_type}`);detail(c,'Thu lúc',latest.collected_at);raw(c,latest,'Xem telemetry gốc (đã lưu, không phải live liên tục)');}
      detail(c,'Publish hợp lệ',JSON.stringify(a.baseline.control_probe));root.append(c);
    }
    if(a.authentication) { const c=card('Kết quả hai lần đăng nhập giả');for(const [i,attempt] of a.authentication.attempts.entries())detail(c,'Lần '+(i+1),`CONNACK ${attempt.ack.connack} · ${timeLabel(attempt.timestamp)}`);c.append(el('p','Danh tính chưa xác thực không được coi là actor đáng tin.','muted'));raw(c,a.authentication);root.append(c); }
    if(a.denied_publish) { const c=card('Yêu cầu ngoài quyền và phản hồi thật');detail(c,'Topic',a.denied_publish.topic);detail(c,'Lệnh',JSON.stringify(a.denied_publish.payload));detail(c,'Broker PUBACK',a.denied_publish.ack.puback);raw(c,a.denied_publish);root.append(c); }
    if(a.device_observation){const c=card('Thiết bị có thực thi lệnh thử không?');detail(c,'Execution khớp ID',a.device_observation.matching_execution_count);detail(c,'Kết thúc quan sát',a.device_observation.observation_ended);c.append(el('p','Kết luận chỉ áp dụng trong cửa sổ quan sát; denial của Broker là bằng chứng ngăn chặn chính.','muted'));raw(c,a.device_observation);root.append(c);}
  } else if(tab==='wazuh') {
    if(a.wazuh){for(const hit of [...a.wazuh.authentication,...a.wazuh.denial]){const s=hit._source,c=card('Rule '+s.rule.id+' · '+s.rule.description);detail(c,'Cảnh báo / lúc',`${hit._id} · ${s.timestamp}`);detail(c,'Source event_id',s.data?.event_id);detail(c,'Sự kiện',s.data?.event_type);detail(c,'Actor từ nguồn',s.data?.payload?.actor_id??'Chưa xác thực / không xác định');raw(c,hit);root.append(c);}root.append(el('p','Rule110101 còn mô tả SC02 lịch sử; trong bộ master mới được dùng cho SC01.','muted'));}
    if(a.collector){const c=card('Sự kiện Collector làm nguồn đối chiếu');raw(c,a.collector,'Xem event_id, raw_sha256 và offset log');root.append(c);}
  } else if(tab==='ai') {
    if(a.ai_analysis){const report=a.ai_analysis.report,c=card('Phân tích tư vấn');detail(c,'Backend thực tế',a.ai_analysis.metadata.backend);c.append(el('p',report.summary));list(c,'Nguyên nhân có thể',report.suspected_causes);list(c,'Bằng chứng',report.supporting_evidence);list(c,'Điểm chưa chắc chắn',report.uncertainty);list(c,'Khuyến nghị',report.recommended_actions);detail(c,'Công cụ đã gọi',a.ai_analysis.metadata.tools_called?.join(' → '));c.append(el('p','AI không phê duyệt hoặc thực thi. Các auth failures chưa được chứng minh cùng nguồn với ACL denial.','muted'));raw(c,a.ai_analysis);root.append(c);}
    else if(state.events.some(e=>e.event_type==='analysis_started'))root.append(empty('Đang chờ phân tích thực tế. Ollama chạy CPU có thể cần vài phút.'));
  } else if(tab==='response') {
    if(a.response_proposal){const c=card('Đề xuất trước phê duyệt');raw(c,a.response_proposal);root.append(c);}
    if(a.response_verification){const c=card('Bằng chứng chặn và phục hồi');const r=a.response_verification;detail(c,'Người phê duyệt',r.operator);detail(c,'Chặn đã kiểm chứng',r.containment_verified===undefined?'Chưa có':String(r.containment_verified));detail(c,'ACL đã khôi phục',r.acl_restored===undefined?'Chưa có':String(r.acl_restored));detail(c,'Recovery đã kiểm chứng',r.recovery_verified===undefined?'Chưa có':String(r.recovery_verified));raw(c,r);root.append(c);}
    if(a.source_logs){const c=card('Timeline SOAR và log nguồn');detail(c,'Log Broker khớp hash',`${a.source_logs.broker_hash_matches?.length} / ${a.source_logs.expected_broker_hash_count}`);raw(c,a.source_logs);root.append(c);}
  }
  if(!root.children.length)root.append(empty());
}
function render(s) {
  state=s;const run=s.run,active=s.job.active;
  $('check').disabled=active;$('start').disabled=active||s.health.status!=='READY';$('backend').disabled=active;
  $('stop').disabled=!active||s.job.kind!=='simulation'||!run;
  $('health').replaceChildren();const names={broker:'Broker / ACL',test_identities:'Identity lab',simulator_collector:'Plug / Collector',wazuh:'Wazuh Indexer',ai:'Ollama',suricata:'Suricata live',dashboard:'Dashboard chung 5 kịch bản',tls_lan:'TLS LAN'};
  for(const [key,value] of Object.entries(s.health.checks||{})){const node=el('div',undefined,'health-item');node.append(el('span',undefined,'dot '+(value.status==='READY'?'good':'bad')),document.createTextNode((names[key]||key)+': '+value.status));node.title=value.reason||value.scope||'';$('health').append(node);}
  $('run-state').replaceWith(Object.assign(badge(run?.state||'CHƯA CHẠY'),{id:'run-state'}));$('result').replaceWith(Object.assign(badge(run?.result||'NOT_RUN'),{id:'result'}));
  $('mode').textContent=run?(active?'ĐANG THỰC HIỆN · ':'LẦN CHẠY ĐÃ LƯU · ')+`Bắt đầu ${new Date(run.timestamp).toLocaleString('vi-VN')}. Chỉ dùng plug-01 mô phỏng.`:'Chưa chạy. Chỉ dùng plug-01 mô phỏng; không gửi lệnh tới quạt ESP32.';
  $('run-id').textContent=run?'Run: '+run.run_id:'Chưa chọn run';
  const gate=run?.presentation?.status==='WAITING_OPERATOR'?run.presentation.gate:null;
  $('gate-box').hidden=!gate||!active;
  if(gate&&gates[gate]){$('gate-description').textContent=gates[gate][0];$('advance').textContent=gates[gate][1];}
  const current=stages.find(key=>!run?.steps[key]||run.steps[key].result==='NOT_RUN');
  $('flow').replaceChildren();for(const [index,key] of stages.entries()){const value=run?.steps[key];let status=value?.result||'NOT_RUN';const pending=active&&key===current;const row=el('div',undefined,'flow-step '+(status==='PASS'?'pass':status==='FAIL'?'fail':pending?'active':''));const body=el('div');body.append(el('div',labels[key][0],'step-title'),el('div',labels[key][1],'step-description'));row.append(el('span',status==='PASS'?'✓':index+1,'step-number'),body,badge(pending?'PENDING':status));$('flow').append(row);}
  $('broker-decision').textContent=s.artifacts.denied_publish?'PUBACK '+s.artifacts.denied_publish.ack.puback+(s.artifacts.denied_publish.ack.puback===135?' · ĐÃ TỪ CHỐI':' · CẦN KIỂM TRA'):'Chưa có kết quả';
  const alertTime=s.artifacts.wazuh?.denial?.[0]?._source.timestamp;
  const expired=alertTime&&(Date.now()-Date.parse(alertTime)>600000);
  $('approve').disabled=active||expired||run?.state!=='AWAITING_APPROVAL'||run?.steps.ai.result!=='PASS';
  $('approval-help').textContent=run?.state==='CLOSED'?'Lần chạy này đã hoàn tất. Xem bằng chứng chặn và phục hồi ở khung bên cạnh.':'Chỉ phê duyệt sau khi đọc cảnh báo và phân tích. Chặn và phục hồi được thực hiện ngay trong cùng lượt.';
  if(expired&&run?.state==='AWAITING_APPROVAL')$('approval-help').textContent='Cảnh báo đã quá hạn phản ứng 10 phút. Cần một lần kiểm tra mới; không sửa timestamp để bỏ giới hạn.';
  $('download').classList.toggle('disabled',!run||active);$('download').setAttribute('aria-disabled',String(!run||active));if(run)$('download').href='/api/export?run='+run.run_id;
  const h=$('history'),newHistoryKey=JSON.stringify(s.history);if(newHistoryKey!==historyKey){const selected=h.value;h.replaceChildren(el('option','Chọn lịch sử…'));h.firstChild.value='';for(const r of s.history){const option=el('option',`${new Date(r.timestamp).toLocaleString('vi-VN')} · ${r.result} · ${r.run_id.slice(0,8)}`);option.value=r.run_id;h.append(option);}h.value=selected;historyKey=newHistoryKey;}h.disabled=active;
  const listNode=$('timeline'),atBottom=listNode.scrollHeight-listNode.scrollTop-listNode.clientHeight<35;listNode.replaceChildren();
  for(const event of s.events){const row=el('div',undefined,'event-row');let description=event.details?.reason||'';if(event.event_type==='authentication_result')description=`Lần ${event.details.attempt} · CONNACK ${event.details.connack}`;if(event.event_type==='command_acknowledged')description=`${event.details.topic} · PUBACK ${event.details.ack.puback}`;if(event.details?.gate)description=event.details.gate;row.append(el('time',timeLabel(event.timestamp)),el('strong',labels[event.event_type]?.[0]||eventNames[event.event_type]||event.event_type),el('span',description,'event-detail'),badge(event.result));listNode.append(row);}if(!s.events.length)listNode.append(empty('Chưa có sự kiện.'));if(atBottom)listNode.scrollTop=listNode.scrollHeight;
  const key=JSON.stringify([s.selected,s.artifacts,tab]);if(key!==snapshotKey){renderEvidence();snapshotKey=key;}
  if(s.job.error)message('Thao tác kết thúc với lỗi: '+s.job.error+'. Xem các bước và bằng chứng đã lưu.',true);
  else if(active)message(gate?'Đang chờ bạn bấm tiếp tục để trình diễn chặng kế tiếp.':s.job.kind==='check'?'Đang kiểm tra các dịch vụ thực tế…':s.job.kind==='response'?'Đang thực hiện phản ứng đã phê duyệt và khôi phục ngay. Không đóng tiến trình máy chủ.':'Đang thực hiện bước kiểm tra; kết quả cập nhật từ bằng chứng thật.');
  else if(run)message(run.state==='CLOSED'?'Lần chạy đã đóng. Có thể xem lại từng nguồn bằng chứng hoặc xuất ZIP.':'Lần chạy đã dừng ở trạng thái '+run.state+'. Xem checkpoint trước khi quyết định bước tiếp theo.');
  else if(s.health.status==='READY')message('Các phụ thuộc SC01 đã sẵn sàng. Bấm “Bắt đầu lần chạy mới” để trình diễn từng chặng.');
  else if(s.health.checked_at)message('SC01 chưa đủ điều kiện. Xem các thành phần NOT_READY; chưa chạy mô phỏng.',true);
}
async function poll(){if(polling)return;polling=true;try{const response=await fetch('/api/state');if(!response.ok)throw new Error('HTTP '+response.status);render(await response.json());}catch(error){message('Mất kết nối máy chủ dashboard: '+error.message,true);}finally{polling=false;}}
$('check').onclick=()=>action('check');$('start').onclick=()=>action('start',{ai:$('backend').value});
$('advance').onclick=()=>action('advance',{run_id:state.selected,gate:state.run.presentation.gate});$('stop').onclick=()=>action('stop',{run_id:state.selected});
$('history').onchange=()=>{if($('history').value)action('select',{run_id:$('history').value});};
document.querySelectorAll('[data-tab]').forEach(button=>button.onclick=()=>{tab=button.dataset.tab;document.querySelectorAll('[data-tab]').forEach(b=>{b.classList.toggle('selected',b===button);b.setAttribute('aria-selected',String(b===button));});snapshotKey='';if(state)renderEvidence();});
$('approve').onclick=()=>{$('consent').checked=false;$('operator').value='';$('confirm').disabled=true;$('consent-dialog').showModal();};
const consentReady=()=>{$('confirm').disabled=!$('consent').checked||!$('operator').value.trim();};$('consent').onchange=consentReady;$('operator').oninput=consentReady;
$('confirm').onclick=async()=>{const accepted=await action('respond',{run_id:state.selected,consent:$('consent').checked,operator:$('operator').value.trim()});if(accepted)$('consent-dialog').close();};
poll();setInterval(poll,1200);
