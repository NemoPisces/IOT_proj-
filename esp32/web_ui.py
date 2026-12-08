<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#203b30">
  <title>Nhà của tôi · Smart Home</title>
  <style>
    :root {
      --bg:#f5f4f0; --ink:#23362f; --muted:#75817a;
      --green:#237351; --line:#e3e7df; --danger:#ad492e;
    }
    * { box-sizing:border-box }
    body {
      margin:0; background:var(--bg); color:var(--ink);
      font:15px system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;
    }
    button { font:inherit; cursor:pointer }
    button:disabled { opacity:.48; cursor:not-allowed }
    button:focus-visible { outline:3px solid #d2ac53; outline-offset:3px }
    .layout { display:grid; grid-template-columns:220px minmax(0,1fr); min-height:100vh }
    aside {
      background:#203b30; color:#fff; padding:35px 25px;
      display:flex; flex-direction:column; gap:32px;
    }
    .brand { font-size:24px; font-weight:750; letter-spacing:-1px }
    .brand span { color:#b7d9bd }
    .nav { padding:13px 15px; border-radius:10px; background:#ffffff15 }
    .side-note { margin-top:auto; color:#c3d2c7; font-size:12px; line-height:1.9 }
    main { padding:36px 44px; max-width:1260px; width:100%; margin:auto }
    header,.heading,.row {
      display:flex; justify-content:space-between; align-items:center; gap:16px;
    }
    .eyebrow {
      text-transform:uppercase; letter-spacing:2px; font-size:10px;
      font-weight:750; color:var(--muted); margin:0 0 10px;
    }
    h1 { font-size:31px; letter-spacing:-1px; margin:0 }
    h2 { font-size:19px; letter-spacing:-.4px; margin:0 }
    .connection { display:flex; gap:9px; align-items:center; font-size:12px }
    .dot { width:8px; height:8px; border-radius:50%; background:#a3aaa6 }
    .dot.online { background:#23815b; box-shadow:0 0 0 4px #23815b15 }
    .dot.waiting { background:#c18b32; box-shadow:0 0 0 4px #c18b3218 }
    .hero {
      margin:28px 0; background:#e8eddf; border-radius:20px; padding:28px 30px;
      display:flex; justify-content:space-between; align-items:center; gap:20px;
    }
    .hero h2 { font-size:24px }
    .hero p { margin:10px 0 0; max-width:520px; font-size:13px; color:#53654e; line-height:1.8 }
    .hero-mark { font-size:58px; color:#557453 }
    .heading { margin:26px 0 17px }
    .heading > span { font-size:12px; color:var(--muted) }
    .devices { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:18px }
    .card { background:#fff; border:1px solid var(--line); border-radius:17px; padding:23px; min-width:0 }
    .card.on { border-color:#b9d4bf }
    .icon {
      width:46px; height:46px; background:#f2f4ee; border-radius:13px;
      display:grid; place-items:center; color:#6b7c68; font-size:25px;
    }
    .on .icon { background:#e7f1e7; color:var(--green) }
    .pill {
      font-size:10px; padding:5px 9px; border-radius:20px;
      background:#f1f3ef; color:#748171; white-space:nowrap;
    }
    .on .pill { background:#e7f1e7; color:var(--green) }
    .name { font-size:18px; font-weight:700; margin-top:23px }
    .caption { font-size:12px; color:var(--muted); margin:6px 0 20px; min-height:18px }
    .device-state { font-size:13px; color:var(--muted) }
    .toggle {
      width:48px; height:28px; flex-shrink:0; border:0; background:#dce2d9;
      border-radius:30px; padding:4px; transition:background .18s;
    }
    .toggle:before {
      content:""; width:20px; height:20px; background:#fff; display:block;
      border-radius:50%; box-shadow:0 1px 4px #243c2a20; transition:transform .18s;
    }
    .toggle[aria-pressed="true"] { background:var(--green) }
    .toggle[aria-pressed="true"]:before { transform:translateX(20px) }
    .mode { display:flex; background:#f1f3ed; border-radius:9px; padding:3px; margin:17px 0; gap:3px }
    .mode button {
      flex:1; border:0; border-radius:7px; background:transparent;
      color:#748171; padding:9px 4px; font-size:11px;
    }
    .mode button[aria-pressed="true"] {
      background:#fff; color:var(--ink); box-shadow:0 1px 4px #18362610;
    }
    .sensors { display:grid; grid-template-columns:1fr 1fr; gap:18px }
    .sensor-info { margin:12px 0 0; font-size:12px; color:var(--muted); line-height:1.8 }
    .buttons { display:flex; gap:10px }
    .button {
      border:1px solid var(--line); border-radius:9px; background:#fff;
      padding:10px 15px; font-size:12px; color:var(--ink);
    }
    .button.primary { background:var(--green); color:#fff; border-color:var(--green) }
    #message { margin:18px 0 0; min-height:22px; font-size:12px; color:var(--muted) }
    #message.error { color:var(--danger) }
    #message.success { color:var(--green) }
    .preview { padding:12px 20px; text-align:center; background:#fff0ce; color:#795623; font-size:12px }
    .guide {
      padding:17px 20px; background:#eeeee7; border-radius:12px; margin:19px 0;
      font-size:12px; color:#64705f; line-height:1.9;
    }
    .guide strong { color:var(--ink) }
    footer { font-size:11px; color:var(--muted); margin-top:25px; line-height:1.9 }
    [hidden] { display:none!important }
    @media(max-width:1100px) {
      .layout { grid-template-columns:165px minmax(0,1fr) }
      aside { padding:30px 18px } main { padding:30px }
      .devices { gap:12px } .card { padding:18px }
    }
    @media(max-width:850px) {
      .layout { display:block } aside { padding:18px 24px; flex-direction:row }
      .side-note,.nav { display:none } main { padding:24px }
      .devices { grid-template-columns:1fr 1fr }
      .devices .card:last-child { grid-column:1/-1 }
    }
    @media(max-width:520px) {
      main { padding:20px } header { align-items:flex-start }
      h1 { font-size:26px } .hero { padding:23px } .hero-mark { display:none }
      .devices,.sensors { grid-template-columns:1fr }
      .devices .card:last-child { grid-column:auto }
      .heading { align-items:flex-start; flex-wrap:wrap }
      .buttons { flex-wrap:wrap } .connection { max-width:120px }
      .card { padding:22px }
    }
  </style>
</head>
<body>
  <div id="preview-note" class="preview" hidden>
    Xem trước · dữ liệu đọc trực tiếp từ ESP32 · điều khiển đang khóa
  </div>

  <div class="layout">
    <aside>
      <div class="brand">⌂ smart<span>home.</span></div>
      <div class="nav">⌂ &nbsp; Nhà của tôi</div>
      <div class="side-note">
        ESP32-S3<br>Điều khiển trong mạng nội bộ<br>PIR · PAJ7620U2
        <br><br>Kết nối trực tiếp với thiết bị.<br>Không dùng dữ liệu mẫu.
      </div>
    </aside>

    <main>
      <header>
        <div>
          <p class="eyebrow">Không gian thông minh</p>
          <h1>Nhà của tôi</h1>
        </div>
        <div class="connection" role="status">
          <span id="dot" class="dot waiting"></span>
          <span id="connection">Đang kết nối…</span>
        </div>
      </header>

      <section class="hero">
        <div>
          <p class="eyebrow">Điều khiển tại nhà</p>
          <h2>Mọi thứ, trong tầm tay.</h2>
          <p>Quản lý hai quạt, đèn tự động và theo dõi cảm biến từ thiết bị ESP32 của bạn.</p>
        </div>
        <div class="hero-mark" aria-hidden="true">⌂</div>
      </section>

      <div class="heading">
        <h2>Thiết bị của bạn</h2>
        <span>2 quạt · 1 đèn</span>
      </div>

      <section class="devices" aria-label="Thiết bị">
        <article class="card" id="fan-card-1">
          <div class="row">
            <div class="icon" aria-hidden="true">✣</div>
            <span class="pill" id="fan-pill-1">Chưa có dữ liệu</span>
          </div>
          <div class="name">Quạt 1</div>
          <p class="caption">Điều khiển riêng hoặc bằng cử chỉ</p>
          <div class="row">
            <span class="device-state" id="fan-state-1">—</span>
            <button class="toggle control" id="fan-1" type="button"
              aria-label="Bật hoặc tắt quạt 1" aria-pressed="false" disabled></button>
          </div>
        </article>

        <article class="card" id="fan-card-2">
          <div class="row">
            <div class="icon" aria-hidden="true">✣</div>
            <span class="pill" id="fan-pill-2">Chưa có dữ liệu</span>
          </div>
          <div class="name">Quạt 2</div>
          <p class="caption">Điều khiển riêng hoặc bằng cử chỉ</p>
          <div class="row">
            <span class="device-state" id="fan-state-2">—</span>
            <button class="toggle control" id="fan-2" type="button"
              aria-label="Bật hoặc tắt quạt 2" aria-pressed="false" disabled></button>
          </div>
        </article>

        <article class="card" id="light-card">
          <div class="row">
            <div class="icon" aria-hidden="true">☼</div>
            <span class="pill" id="light-pill">Chưa có dữ liệu</span>
          </div>
          <div class="name">Đèn chuyển động</div>
          <p class="caption" id="light-caption">Đang đọc chế độ điều khiển…</p>
          <div class="mode" aria-label="Chế độ đèn">
            <button class="control" id="mode-auto" type="button"
              aria-pressed="false" disabled>Tự động</button>
            <button class="control" id="mode-manual" type="button"
              aria-pressed="false" disabled>Thủ công</button>
          </div>
          <div class="row">
            <span class="device-state" id="light-state">—</span>
            <button class="toggle control" id="light-toggle" type="button"
              aria-label="Bật hoặc tắt đèn thủ công" aria-pressed="false" disabled></button>
          </div>
        </article>
      </section>

      <div class="heading">
        <h2>Cảm biến & cử chỉ</h2>
        <span id="received">Chưa nhận trạng thái</span>
      </div>

      <section class="sensors">
        <article class="card">
          <div class="row">
            <strong>Chuyển động PIR</strong>
            <span id="pir" class="pill">Chưa có dữ liệu</span>
          </div>
          <p class="sensor-info">Dữ liệu chuyển động dùng cho đèn ở chế độ tự động.</p>
        </article>
        <article class="card">
          <div class="row">
            <strong>Cử chỉ PAJ7620U2</strong>
            <span id="paj" class="pill">Chưa có dữ liệu</span>
          </div>
          <p class="sensor-info">
            Quạt đang chọn: <strong id="selected">—</strong> ·
            Cử chỉ gần nhất: <strong id="gesture">—</strong>
          </p>
        </article>
      </section>

      <div class="guide">
        <strong>Điều khiển không chạm</strong><br>
        Trái / phải: chọn quạt · Lên / xuống: bật / tắt quạt đang chọn.<br>
        Đưa tay gần (NEAR): bật hai quạt · Đưa tay xa (FAR): tắt hai quạt.
      </div>

      <div class="heading">
        <h2>Điều khiển nhanh</h2>
        <div class="buttons">
          <button class="button primary control" id="fans-on" type="button" disabled>Bật hai quạt</button>
          <button class="button control" id="fans-off" type="button" disabled>Tắt hai quạt</button>
        </div>
      </div>

      <p id="message" role="status" aria-live="polite">Đang đọc trạng thái thiết bị…</p>

      <footer>
        Trạng thái bật/tắt phản ánh đầu ra điều khiển GPIO, không phải cảm biến xác nhận quạt quay hoặc đèn sáng.<br>
        Khi mất kết nối, điều khiển bị khóa và dữ liệu được đánh dấu chưa xác định.
      </footer>
    </main>
  </div>

  <script>
    'use strict';

    const $ = id => document.getElementById(id);
    const preview = document.body.dataset.preview === 'true';

    const CONFIG = {
      statusUrl: '/status',
      pollInterval: 2000,
      requestTimeout: 5000
    };

    let state = null;
    let online = false;
    let busy = false;
    let polling = false;
    let pollTimer = null;
    let consecutiveFailures = 0;
    let commandSequence = 0;

    function notice(message, type = 'normal') {
      const element = $('message');
      element.textContent = message;
      element.classList.toggle('error', type === 'error');
      element.classList.toggle('success', type === 'success');
    }

    // Polling chỉ đọc dữ liệu, không được dùng làm điều kiện khóa nút.
    function updateControls() {
      document.querySelectorAll('.control').forEach(button => {
        button.disabled = !online || busy || preview;
      });

      $('light-toggle').disabled =
        !online || busy || preview || state?.light_mode !== 'manual';
    }

    function validate(data) {
      return Boolean(
        data &&
        Array.isArray(data.fans) &&
        data.fans.length === 2 &&
        data.fans.every(value => typeof value === 'boolean') &&
        typeof data.light === 'boolean' &&
        typeof data.motion === 'boolean' &&
        typeof data.sensor === 'boolean' &&
        ['auto', 'manual'].includes(data.light_mode) &&
        [1, 2].includes(data.selected) &&
        typeof data.gesture === 'string'
      );
    }

    function render(data) {
      for (let i = 1; i <= 2; i++) {
        const isOn = data.fans[i - 1];

        $('fan-card-' + i).classList.toggle('on', isOn);
        $('fan-pill-' + i).textContent = isOn ? 'Đang bật' : 'Đang tắt';
        $('fan-state-' + i).textContent = isOn ? 'Đã cấp đầu ra' : 'Đã tắt đầu ra';
        $('fan-' + i).setAttribute('aria-pressed', String(isOn));
      }

      $('light-card').classList.toggle('on', data.light);
      $('light-pill').textContent = data.light ? 'Đang bật' : 'Đang tắt';
      $('light-state').textContent = data.light ? 'Đã cấp đầu ra' : 'Đã tắt đầu ra';
      $('light-toggle').setAttribute('aria-pressed', String(data.light));

      $('mode-auto').setAttribute('aria-pressed', String(data.light_mode === 'auto'));
      $('mode-manual').setAttribute('aria-pressed', String(data.light_mode === 'manual'));
      $('light-caption').textContent = data.light_mode === 'auto'
        ? 'PIR tự điều khiển đèn'
        : 'Bạn đang điều khiển đèn bằng tay';

      $('pir').textContent = data.pir_warmup
        ? 'Đang khởi động'
        : data.motion ? 'Có chuyển động' : 'Không có chuyển động';

      $('paj').textContent = data.sensor ? 'Sẵn sàng' : 'Chưa sẵn sàng';
      $('selected').textContent = 'Quạt ' + data.selected;
      $('gesture').textContent = data.gesture;
      $('received').textContent = 'Nhận lúc ' +
        new Date().toLocaleTimeString('vi-VN', { hour12: false });

      $('dot').classList.remove('waiting');
      $('dot').classList.add('online');
      $('connection').textContent = 'Đã kết nối';
      updateControls();
    }

    function markOffline(error) {
      online = false;
      state = null;

      $('dot').classList.remove('online', 'waiting');
      $('connection').textContent = 'Mất kết nối';

      for (const id of [
        'fan-pill-1', 'fan-pill-2', 'light-pill', 'pir', 'paj'
      ]) $(id).textContent = 'Chưa xác định';

      for (const id of [
        'fan-state-1', 'fan-state-2', 'light-state', 'selected', 'gesture'
      ]) $(id).textContent = '—';

      for (const id of ['fan-card-1', 'fan-card-2', 'light-card']) {
        $(id).classList.remove('on');
      }

      for (const id of [
        'fan-1', 'fan-2', 'light-toggle', 'mode-auto', 'mode-manual'
      ]) {
        $(id).setAttribute('aria-pressed', 'false');
      }

      $('light-caption').textContent = 'Không có trạng thái hiện tại';
      $('received').textContent = 'Không có dữ liệu hiện tại';

      notice('Không đọc được thiết bị: ' + error, 'error');
      updateControls();
    }

    async function fetchStatus() {
      const response = await fetch(CONFIG.statusUrl, {
        method: 'GET',
        cache: 'no-store',
        headers: { 'Accept': 'application/json' },
        signal: AbortSignal.timeout(CONFIG.requestTimeout)
      });

      if (!response.ok) {
        throw new Error('HTTP ' + response.status);
      }

      const data = await response.json();

      if (!validate(data)) {
        throw new Error('JSON trạng thái không đầy đủ hoặc sai kiểu dữ liệu');
      }

      return data;
    }

    // Chỉ cho phép một request polling chạy tại một thời điểm.
    // Polling không khóa nút thao tác.
    async function refreshStatus(options = {}) {
      const { silent = false } = options;

      if (polling || busy) return false;

      polling = true;
      const currentSequence = commandSequence;

      try {
        const data = await fetchStatus();

        // Bỏ qua kết quả cũ nếu đã có thao tác điều khiển mới.
        if (currentSequence !== commandSequence || busy) return false;

        state = data;
        online = true;
        consecutiveFailures = 0;
        render(data);

        if (!busy && !silent) {
          notice(
            preview
              ? 'Xem trước chỉ đọc · dữ liệu trực tiếp từ ESP32.'
              : 'Đã đồng bộ trạng thái với ESP32-S3.'
          );
        }

        return true;
      } catch (error) {
        consecutiveFailures++;

        // Một lỗi đọc ngắn hạn không lập tức làm UI mất kết nối.
        // Sau 2 lần lỗi liên tiếp mới chuyển sang trạng thái offline.
        if (consecutiveFailures >= 2 || !online) {
          markOffline(error.message);
        } else if (!silent) {
          notice('Đang thử kết nối lại: ' + error.message, 'error');
        }

        return false;
      } finally {
        polling = false;
        updateControls();
      }
    }

    async function command(path) {
      if (!online || busy || preview) return;

      busy = true;
      commandSequence++;
      updateControls();
      notice('Đang gửi yêu cầu đến ESP32…');

      let commandError = null;

      try {
        const response = await fetch(path, {
          method: 'POST',
          cache: 'no-store',
          headers: { 'Accept': 'application/json' },
          signal: AbortSignal.timeout(CONFIG.requestTimeout)
        });

        if (!response.ok) {
          if (response.status === 409) {
            throw new Error('Thao tác không hợp lệ ở chế độ hiện tại.');
          }
          throw new Error('HTTP ' + response.status);
        }
      } catch (error) {
        commandError = error;
      }

      // Đọc lại trạng thái sau khi POST kết thúc, kể cả khi POST lỗi/timeout.
      // Việc này giúp UI không tự suy đoán GPIO đã đổi trạng thái.
      try {
        const data = await fetchStatus();
        state = data;
        online = true;
        consecutiveFailures = 0;
        render(data);

        if (commandError) {
          notice(
            'Không xác nhận được kết quả lệnh: ' + commandError.message +
            '. Trạng thái hiện tại đã được đọc lại.',
            'error'
          );
        } else {
          notice('Đã nhận trạng thái mới từ ESP32.', 'success');
        }
      } catch (statusError) {
        consecutiveFailures++;
        if (consecutiveFailures >= 2) {
          markOffline(statusError.message);
        }
        notice(
          'Chưa xác nhận được trạng thái thiết bị. Hãy kiểm tra kết nối ESP32.',
          'error'
        );
      } finally {
        busy = false;
        updateControls();
      }
    }

    // Lấy trạng thái mới nhất tại thời điểm click để tránh dùng state cũ.
    for (let i = 1; i <= 2; i++) {
      $('fan-' + i).addEventListener('click', () => {
        if (!state) return;
        const action = state.fans[i - 1] ? 'off' : 'on';
        command('/fan/' + i + '/' + action);
      });
    }

    $('mode-auto').addEventListener('click', () => command('/light/mode/auto'));
    $('mode-manual').addEventListener('click', () => command('/light/mode/manual'));

    $('light-toggle').addEventListener('click', () => {
      if (!state || state.light_mode !== 'manual') return;
      command('/light/' + (state.light ? 'off' : 'on'));
    });

    $('fans-on').addEventListener('click', () => command('/all/on'));
    $('fans-off').addEventListener('click', () => command('/all/off'));

    function startPolling() {
      if (pollTimer) clearInterval(pollTimer);

      refreshStatus();
      pollTimer = setInterval(() => {
        if (!busy && !polling) refreshStatus({ silent: true });
      }, CONFIG.pollInterval);
    }

    if (preview) {
      $('preview-note').hidden = false;
      notice('Chế độ xem trước: chỉ đọc dữ liệu, không gửi lệnh điều khiển.');
    }

    startPolling();
  </script>
</body>
</html>
