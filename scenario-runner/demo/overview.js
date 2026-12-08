'use strict';
// Shared incident names, status labels and health model come from console.js.
// This page starts no actions or incident analysis.

// BEGIN PURE MODEL
function overviewMetrics(journal) {
  return [
    ['Sự cố trong 24 giờ', journal && journal.incidents_24h],
    ['Hồ sơ đang mở', journal && journal.in_progress],
    ['Chờ phê duyệt', journal && journal.waiting_approval]
  ].map(([label, value]) => ({label, value: Number.isFinite(value) ? value : '—'}));
}
function recentIncidents(snapshot) {
  return ((snapshot && snapshot.incidents) || []).slice(0, 4).map(i => ({
    title: SCENARIO[i.rule_id] || 'Cảnh báo ' + i.rule_id,
    status: INCIDENT_STATUS[i.status] || 'Cần xem hồ sơ',
    time: new Date(i.alert_time * 1000).toLocaleString('vi-VN', {hour12: false, timeZone: 'Asia/Ho_Chi_Minh'}),
    defender: '/defender?incident=' + encodeURIComponent(i.id)
  }));
}
// END PURE MODEL

let overviewBusy = false;
async function pollOverview() {
  if (overviewBusy) return;
  overviewBusy = true;
  const button = $('overview-refresh'); button.disabled = true;
  try {
    const [snapshot, journal] = await Promise.allSettled([
      getJson('/api/phys/state'), getJson('/api/soar/overview')
    ]);
    const data = snapshot.status === 'fulfilled' && !snapshot.value.error ? snapshot.value : null;
    const counts = journal.status === 'fulfilled' && !journal.value.error ? journal.value : null;
    const warnings = [];
    if (!data) warnings.push('Chưa lấy được trạng thái và danh sách sự cố.');
    if (!counts) warnings.push('Chưa lấy được số liệu từ nhật ký SOAR.');
    const msg = $('overview-message'); msg.hidden = !warnings.length; msg.textContent = warnings.join(' ');
    S.state = data; renderHealth();
    const metrics = $('metrics'); metrics.replaceChildren();
    overviewMetrics(counts).forEach(m => {
      const card = el('div', undefined, 'summary-metric'); card.append(el('strong', m.value), el('span', m.label)); metrics.append(card);
    });
    const recent = $('recent-incidents'); recent.replaceChildren();
    const incidents = recentIncidents(data);
    incidents.forEach(i => {
      const row = el('article', undefined, 'recent-incident');
      const info = el('div'); info.append(el('h3', i.title), el('p', i.time, 'muted'));
      const links = el('div', undefined, 'recent-links');
      const investigate = el('a', 'Điều tra →'); investigate.href = i.defender;
      const respond = el('a', 'Xử lý →'); respond.href = i.defender;
      links.append(investigate, respond);
      row.append(info, el('span', i.status, 'tag'), links); recent.append(row);
    });
    if (!incidents.length) recent.append(el('p', data ? 'Chưa có sự cố được ghi nhận.' : 'Danh sách sự cố tạm thời chưa tải được.', 'muted'));
    $('updated').textContent = counts ? 'Cập nhật ' + hhmmss(counts.server_time) : 'Chưa có số liệu cập nhật';
    $('overview-data').textContent = counts ? JSON.stringify(counts, null, 2) : 'Nhật ký xử lý tạm thời chưa tải được.';
  } finally {
    overviewBusy = false; button.disabled = false;
  }
}
$('overview-refresh').onclick = pollOverview;
pollOverview(); setInterval(pollOverview, 5000);
