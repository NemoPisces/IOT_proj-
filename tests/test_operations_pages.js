// Full-script integration with an in-memory DOM and API fixtures. No browser,
// live server, model, MQTT, SIEM or device is accessed.
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const shared = fs.readFileSync('scenario-runner/demo/console.js', 'utf8');
const overview = fs.readFileSync('scenario-runner/demo/overview.js', 'utf8');
class Element {
  constructor(tag = 'div') { this.tag = tag; this.children = []; this.dataset = {}; this.className = ''; this.textContent = ''; this.hidden = false; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  addEventListener() {}
  setAttribute(key, value) { this[key] = value; }
  querySelector() { return this.small ||= new Element('small'); }
  get classList() { return {toggle() {}, contains() { return false; }}; }
}
const iid = 'a'.repeat(32), older = 'b'.repeat(32);
const incident = {id: iid, rule_id: '110190', status: 'review_required', alert_time: 1800000000};
const snapshot = {incidents: [incident], server_time: '2026-11-13T12:00:00Z', device: {}, ai_job: {}, job: {}};
const journal = {incidents_24h: 0, in_progress: 1, waiting_approval: 0, server_time: snapshot.server_time};
const run = {incident, nodes: [], timeline: [], ai_report: null};
const settle = () => new Promise(resolve => setImmediate(resolve));
function page(name, query = '') {
  const html = fs.readFileSync('scenario-runner/demo/' + ({overview: 'index', defender: 'console'}[name]) + '.html', 'utf8');
  const ids = Object.fromEntries([...html.matchAll(/id="([^"]+)"/g)].map(m => [m[1], new Element()]));
  const nav = ['/', '/defender'].map(path => {
    const anchor = new Element('a'); let href = 'http://localhost' + path;
    Object.defineProperty(anchor, 'href', {get: () => href, set: value => { href = new URL(value, 'http://localhost').href; }});
    return anchor;
  });
  const calls = [], timers = [], changes = [];
  const responses = {'/api/phys/state': snapshot, '/api/soar/overview': journal,
    '/api/soar/runs': {runs: [{...incident, alert_time: snapshot.server_time}]}, ['/api/soar/run?incident=' + iid]: run};
  const location = {pathname: name === 'overview' ? '/' : '/' + name, search: query};
  const box = {URL, URLSearchParams, Date, location,
    history: {replaceState(a, b, url) { changes.push(url); location.search = new URL(url, 'http://localhost').search; }},
    document: {body: {dataset: {page: name}}, getElementById: id => ids[id] || null,
      createElement: tag => new Element(tag), querySelector: () => ({content: 'test-token'}), querySelectorAll: () => nav},
    fetch: async (path, options = {}) => {
      calls.push({path, method: options.method || 'GET'});
      const key = path.startsWith('/api/phys/state?') ? '/api/phys/state' : path;
      if (responses[key] instanceof Error) throw responses[key];
      assert.ok(key in responses, 'Unexpected request: ' + path);
      return {ok: true, json: async () => responses[key]};
    },
    clearTimeout() {}, setTimeout: fn => { timers.push(fn); return timers.length; }, setInterval: fn => { timers.push(fn); }};
  vm.createContext(box); vm.runInContext(shared, box);
  if (name === 'overview') vm.runInContext(overview, box);
  return {box, ids, calls, timers, changes, nav, responses};
}
(async () => {
  const home = page('overview'); await settle();
  assert.equal(home.calls.length, 2, 'Overview must not start the incident polling loop');
  assert.ok(home.calls.every(c => c.method === 'GET'));
  assert.equal(home.ids.metrics.children.length, 3);
  assert.equal(home.ids.metrics.children[0].children[0].textContent, '0', 'A recorded zero remains zero');
  assert.equal(home.ids['recent-incidents'].children.length, 1);
  const link = home.ids['recent-incidents'].children[0].children[2].children[0];
  assert.equal(link.href, '/defender?incident=' + iid);
  assert.match(home.ids['recent-incidents'].children[0].children[0].children[0].textContent, /Phát lại/);

  home.responses['/api/soar/overview'] = new Error('offline');
  await vm.runInContext('pollOverview()', home.box);
  assert.equal(home.ids.metrics.children[0].children[0].textContent, '—', 'Missing data must not appear as zero or stale success');
  assert.equal(home.ids['overview-message'].hidden, false);
  assert.equal(home.ids['recent-incidents'].children.length, 1, 'One unavailable API must not hide the available incident list');

  home.responses['/api/phys/state'] = new Error('offline');
  await vm.runInContext('pollOverview()', home.box);
  assert.match(home.ids['recent-incidents'].children[0].textContent, /chưa tải được/);

  for (const name of ['defender']) {
    const p = page(name, '?incident=' + iid); await settle();
    assert.equal(p.calls.filter(c => c.path.startsWith('/api/soar/run')).length, 1,
      JSON.stringify({page: name, calls: p.calls, banner: p.ids.banner.textContent}));
    assert.ok(p.nav.filter(a => new URL(a.href).pathname === '/defender').every(a => a.href.endsWith(iid)));
    assert.equal(p.ids['wf-steps'].children.length, 5, 'Five SOAR steps inside Defender');
    assert.equal(p.ids.actions.children.filter(c => /Xác nhận chặn|Từ chối/.test(c.textContent)).length, 0, 'No approval without a waiting decision');
    assert.match(p.ids.json.textContent, /workflow/);
    assert.ok(p.calls.every(c => c.method === 'GET'), 'Viewing a page cannot execute a response');
    // Newer alerts must not silently replace an explicitly selected incident.
    p.responses['/api/phys/state'] = {...snapshot, incidents: [{...incident, id: older}, incident]};
    await vm.runInContext('refresh()', p.box);
    assert.equal(p.calls.at(-1).path, '/api/soar/run?incident=' + iid);
  }
  console.log('Operations pages: shared scripts, navigation, partial failures and read-only loading passed.');
})().catch(e => { console.error(e); process.exitCode = 1; });
