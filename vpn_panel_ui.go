package nebula

import "strings"

const vpnPanelTokenPlaceholder = "__NEBULA_VPN_PANEL_TOKEN__"

func renderVpnPanelHTML(csrfToken string) string {
	return strings.Replace(vpnPanelUIHTML, vpnPanelTokenPlaceholder, csrfToken, 1)
}

const vpnPanelUIHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="nebula-token" content="__NEBULA_VPN_PANEL_TOKEN__">
<title>Nebula VPN — Локальная панель управления</title>
<style>
:root{--bg:#0f1419;--panel:#171f27;--panel2:#121920;--line:#26323e;--txt:#e6edf3;--muted:#8b949e;--ok:#2ea043;--warn:#d29922;--bad:#f85149;--accent:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{position:sticky;top:0;z-index:10;display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:12px 18px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:15px;font-weight:600;white-space:nowrap}
.pill{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:12px;font-size:12px;background:#222d38;color:var(--txt);white-space:nowrap}
.pill.ok{background:rgba(46,160,67,.22);color:#7ee787}
.pill.warn{background:rgba(210,153,34,.22);color:#f2cc60}
.pill.bad{background:rgba(248,81,73,.25);color:#ff7b72}
.pill.info{background:rgba(88,166,255,.2);color:#a5d6ff}
.spacer{margin-left:auto}
.top-actions{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
button,input,select,textarea{background:#202b36;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:5px 10px;font:inherit}
button{cursor:pointer;font-weight:500}
button:hover:not(:disabled){border-color:var(--accent)}
button:disabled{opacity:.5;cursor:not-allowed}
button.primary{background:rgba(88,166,255,.22);border-color:var(--accent);color:#fff}
button.on{background:rgba(46,160,67,.3);border-color:var(--ok);color:#aff5b4;font-weight:600}
button.danger{background:rgba(248,81,73,.22);border-color:var(--bad);color:#ffa198}
button.sm{padding:2px 7px;font-size:12px}
#toast{position:fixed;right:18px;bottom:18px;z-index:50;max-width:420px;padding:10px 14px;border-radius:8px;border:1px solid var(--line);background:var(--panel);display:none;box-shadow:0 8px 24px rgba(0,0,0,.45)}
#toast.err{border-color:var(--bad);color:#ffa198}
#toast.ok{border-color:var(--ok);color:#aff5b4}
main{display:grid;grid-template-columns:repeat(12,1fr);gap:14px;padding:16px;max-width:1520px;margin:0 auto}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px;min-width:0}
.span-7{grid-column:span 7}.span-5{grid-column:span 5}.span-6{grid-column:span 6}.span-12{grid-column:span 12}
@media(max-width:1080px){.span-7,.span-5,.span-6{grid-column:span 12}}
.card h2{margin:0;font-size:14px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.sub{font-size:12px;color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.scroll{overflow:auto;max-height:320px;border:1px solid var(--line);border-radius:6px;background:var(--panel2)}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:5px 8px;border-bottom:1px solid #1e2832;text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:#161e26;color:var(--muted);font-weight:600;font-size:12px}
tr.active-row{background:rgba(46,160,67,.12)}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.field{display:flex;flex-direction:column;gap:4px;flex:1;min-width:180px}
.field label{font-size:12px;color:var(--muted)}
textarea{min-height:60px;resize:vertical;width:100%}
.check{display:inline-flex;align-items:center;gap:6px;cursor:pointer;user-select:none}
.check input{margin:0}
.queue-item{display:flex;align-items:center;gap:6px;padding:5px 8px;background:var(--panel2);border:1px solid var(--line);border-radius:6px}
.queue-list{display:flex;flex-direction:column;gap:6px}
.tabs{display:flex;gap:6px;flex-wrap:wrap}
.tabs button.active{background:rgba(88,166,255,.22);border-color:var(--accent);color:#fff}
.kpi{display:flex;flex-wrap:wrap;gap:8px}
.empty{padding:14px;text-align:center;color:var(--muted)}
</style>
</head>
<body>
<header>
  <h1>Nebula VPN</h1>
  <button id="vpnToggleBtn" class="primary">VPN: ВЫКЛ</button>
  <span id="ksBadge" class="pill">Запрет выхода мимо Nebula: ВЫКЛ</span>
  <span id="activeExitBadge" class="pill info">Активный выход: —</span>
  <span id="gwBadge" class="pill">Физ. шлюз: —</span>
  <div class="spacer"></div>
  <div class="top-actions">
    <span id="extIpRes" class="pill mono">Внешний IP: —</span>
    <button id="extIpBtn">Проверить внешний IP</button>
    <span id="stamp" class="sub">загрузка…</span>
  </div>
</header>

<main>
  <section class="card span-7">
    <h2>
      <span>1. Выбор exit_nat и очередь Active-Standby</span>
      <span id="switchMeta" class="sub"></span>
    </h2>
    <div class="sub">Строго один активный exit-узел (без ECMP), остальные в очереди работают как резервные (standby).</div>
    <div class="scroll">
      <table>
        <thead>
          <tr><th>Узел</th><th>VPN IP</th><th>Путь</th><th>RTT</th><th>Потери</th><th>Bulk</th><th>Статус</th><th>Действия</th></tr>
        </thead>
        <tbody id="availExitsBody"><tr><td colspan="8" class="empty">Нет обнаруженных узлов exit_nat</td></tr></tbody>
      </table>
    </div>
    <div class="row" style="align-items:flex-start">
      <div style="flex:1;min-width:260px">
        <div class="sub" style="margin-bottom:6px">Очередь приоритета (сверху — основной):</div>
        <div id="queueList" class="queue-list"></div>
        <div class="row" style="margin-top:8px">
          <input id="customExitIp" class="mono" placeholder="192.168.110.3" style="flex:1">
          <button id="addCustomExitBtn">+ Добавить IP</button>
        </div>
      </div>
      <div style="min-width:230px;display:flex;flex-direction:column;gap:8px">
        <label class="check"><input type="checkbox" id="autoFailover"> Авто-переключение (auto-failover)</label>
        <label class="check"><input type="checkbox" id="autoFailback"> Авто-возврат (auto-failback)</label>
        <button id="saveExitsBtn" class="primary">Применить очередь</button>
      </div>
    </div>
  </section>

  <section class="card span-5">
    <h2>
      <span>2. Защита и сетевые настройки ОС</span>
      <span id="osCapBadge" class="pill">ОС: —</span>
    </h2>
    <label class="check"><input type="checkbox" id="optAlwaysOn"> Always-On (сохранять Killswitch при перезапуске)</label>
    <label class="check"><input type="checkbox" id="optKillswitch"> Запрет выхода мимо Nebula (PF Killswitch)</label>
    <label class="check"><input type="checkbox" id="optBlockIPv6"> Блокировать IPv6</label>
    <label class="check"><input type="checkbox" id="optManageDNS"> Переключать DNS через VPN</label>
    <div class="field">
      <label for="optDNS">DNS-серверы (через запятую или с новой строки)</label>
      <input id="optDNS" class="mono" placeholder="1.1.1.1, 8.8.8.8">
    </div>
    <div class="field">
      <label for="optBypass">Bypass CIDRs — подсети в обход VPN (через запятую или с новой строки)</label>
      <textarea id="optBypass" class="mono" placeholder="192.168.0.0/24, 172.20.0.0/16"></textarea>
    </div>
    <div class="row">
      <button id="saveProtectBtn" class="primary">Применить защиту</button>
      <span id="osDetail" class="sub"></span>
    </div>
    <div class="sub">Аварийный сброс Always-On Killswitch: <span class="mono">sudo nebula -vpn-restore</span></div>
  </section>

  <section class="card span-6">
    <h2><span>3. Split-маршрутизация</span><span class="sub">Переопределяет общий режим VPN по префиксу (LPM)</span></h2>
    <div class="scroll">
      <table>
        <thead><tr><th>CIDR</th><th>Маршрут</th><th>Комментарий</th><th></th></tr></thead>
        <tbody id="splitBody"><tr><td colspan="4" class="empty">Правил нет</td></tr></tbody>
      </table>
    </div>
    <div class="row">
      <input id="splitCidr" class="mono" placeholder="203.0.113.0/24" style="width:150px">
      <select id="splitMode">
        <option value="exit">Через exit_nat</option>
        <option value="direct">Напрямую (обход VPN)</option>
      </select>
      <input id="splitVia" class="mono" placeholder="IP exit_nat" style="width:140px">
      <input id="splitComment" placeholder="Комментарий" style="flex:1;min-width:120px">
      <button id="addSplitBtn" class="primary">Добавить</button>
    </div>
  </section>

  <section class="card span-6">
    <h2><span>4. Статистика каналов</span><span id="selfMeta" class="sub mono"></span></h2>
    <div class="kpi" id="peerSummary"></div>
    <div class="sub">Аплинки (listen.uplinks):</div>
    <div class="scroll" style="max-height:130px">
      <table>
        <thead><tr><th>#</th><th>Имя</th><th>Локальный</th><th>Mark</th><th>Наблюдаемый</th></tr></thead>
        <tbody id="uplinksBody"><tr><td colspan="5" class="empty">Обычный сокет (uplinks не заданы)</td></tr></tbody>
      </table>
    </div>
    <div class="sub">Маяки (Lighthouses):</div>
    <div class="scroll" style="max-height:130px">
      <table>
        <thead><tr><th>VPN IP</th><th>Источник</th><th>Статус</th><th>Адреса</th></tr></thead>
        <tbody id="lhBody"><tr><td colspan="4" class="empty">Нет данных</td></tr></tbody>
      </table>
    </div>
    <div id="localExitNatBox" class="sub" style="display:none"></div>
  </section>

  <section class="card span-12">
    <h2>
      <span>5. Хосты напрямую</span>
      <div class="tabs">
        <button id="tabDirect" class="active">Прямые пиры Nebula (direct)</button>
        <button id="tabRelayed">Через релей (relayed)</button>
        <button id="tabBypass">Подсети и underlay в обход VPN</button>
      </div>
    </h2>
    <div id="paneDirect" class="scroll">
      <table>
        <thead><tr><th>Имя</th><th>VPN IP</th><th>Remote (underlay)</th><th>Аплинк</th><th>RTT</th><th>Потери</th><th>Bulk</th></tr></thead>
        <tbody id="directPeersBody"><tr><td colspan="7" class="empty">Нет прямых пиров</td></tr></tbody>
      </table>
    </div>
    <div id="paneRelayed" class="scroll" style="display:none">
      <table>
        <thead><tr><th>Имя</th><th>VPN IP</th><th>Релей / цепочка</th><th>RTT</th><th>Потери</th><th>Bulk</th></tr></thead>
        <tbody id="relayedPeersBody"><tr><td colspan="6" class="empty">Нет пиров через релей</td></tr></tbody>
      </table>
    </div>
    <div id="paneBypass" class="scroll" style="display:none">
      <table>
        <thead><tr><th>CIDR / IP</th><th>Источник</th><th>Примечание</th></tr></thead>
        <tbody id="bypassRoutesBody"><tr><td colspan="3" class="empty">Список пуст</td></tr></tbody>
      </table>
    </div>
  </section>
</main>

<div id="toast"></div>

<script>
(() => {
  const token = document.querySelector('meta[name="nebula-token"]').content;
  let state = null;
  let draftExits = [];
  let queueDirty = false;
  let protectDirty = false;
  let activeTab = 'direct';

  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  function toast(msg, kind) {
    const el = $('toast');
    el.textContent = msg;
    el.className = kind || '';
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 4000);
  }

  async function api(method, path, body) {
    const opts = { method, headers: { 'X-Nebula-Token': token } };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
    return data;
  }

  function splitList(text) {
    return text.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  }

  function isEditing(ids) {
    const a = document.activeElement;
    return a && ids.includes(a.id);
  }

  function renderHeader(s) {
    const on = !!(s.exitClient && s.exitClient.defaultEnabled);
    const btn = $('vpnToggleBtn');
    btn.textContent = on ? 'VPN: ВКЛ' : 'VPN: ВЫКЛ';
    btn.className = on ? 'on' : 'primary';

    const ks = $('ksBadge');
    const ksOn = !!(s.osStatus && s.osStatus.killswitchActive);
    ks.textContent = 'Запрет выхода мимо Nebula: ' + (ksOn ? 'АКТИВЕН' : (s.killswitch ? 'ВКЛ' : 'ВЫКЛ'));
    ks.className = 'pill ' + (ksOn ? 'ok' : (s.killswitch ? 'warn' : ''));

    const active = (s.exitClient && s.exitClient.activeExit) || '—';
    const actBadge = $('activeExitBadge');
    actBadge.textContent = 'Активный выход: ' + active;
    actBadge.className = 'pill ' + (on && active !== '—' ? 'ok' : 'info');

    const gw = (s.osStatus && s.osStatus.activeGW) || '—';
    const ifc = (s.osStatus && s.osStatus.activeIface) ? ' (' + s.osStatus.activeIface + ')' : '';
    $('gwBadge').textContent = 'Физ. шлюз: ' + gw + ifc;

    const selfBits = [s.selfName, s.self, s.tunDev].filter(Boolean);
    $('selfMeta').textContent = selfBits.join(' • ');
  }

  function renderExits(s) {
    const ec = s.exitClient || {};
    const meta = [];
    if (ec.lastSwitchReason) meta.push('Последнее переключение: ' + ec.lastSwitchReason);
    if (ec.lastSwitchAt) meta.push(ec.lastSwitchAt);
    $('switchMeta').textContent = meta.join(' • ');

    const rows = ec.availableExits || [];
    const tbody = $('availExitsBody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">Нет обнаруженных узлов exit_nat</td></tr>';
    } else {
      tbody.innerHTML = rows.map(r => {
        const path = r.direct ? ('direct' + (r.uplink ? ' u' + r.uplink : '')) : (r.via ? 'relay ' + r.via : (r.hasTunnel ? 'tunnel' : 'cold'));
        const rtt = r.rttMs ? r.rttMs + ' ms' : '—';
        const loss = r.hasTunnel ? (r.lossPct + '%') : '—';
        const bulk = r.bulkState || '—';
        const tags = [];
        if (r.active) tags.push('<span class="pill ok">активен</span>');
        if (!r.healthy) tags.push('<span class="pill bad">нездоров</span>');
        if (r.lowMtu) tags.push('<span class="pill warn">lowMTU</span>');
        if (r.discovered) tags.push('<span class="pill info">карта</span>');
        return '<tr class="' + (r.active ? 'active-row' : '') + '">' +
          '<td>' + esc(r.name || '—') + '</td>' +
          '<td class="mono">' + esc(r.vpnIp) + '</td>' +
          '<td class="mono">' + esc(path) + '</td>' +
          '<td class="mono">' + esc(rtt) + '</td>' +
          '<td class="mono">' + esc(loss) + '</td>' +
          '<td class="mono">' + esc(bulk) + '</td>' +
          '<td>' + (tags.join(' ') || '<span class="sub">готов</span>') + '</td>' +
          '<td><button class="sm primary" data-sel="' + esc(r.vpnIp) + '">Выбрать</button> ' +
          '<button class="sm" data-enq="' + esc(r.vpnIp) + '">+ В очередь</button></td></tr>';
      }).join('');
    }

    if (!queueDirty) {
      draftExits = (ec.exits || []).slice();
      $('autoFailover').checked = !!ec.autoFailover;
      $('autoFailback').checked = !!ec.autoFailback;
    }
    renderQueue();
  }

  function renderQueue() {
    const box = $('queueList');
    if (!draftExits.length) {
      box.innerHTML = '<div class="sub">Очередь пуста — добавьте узел из таблицы или по IP.</div>';
      return;
    }
    box.innerHTML = draftExits.map((ip, i) =>
      '<div class="queue-item">' +
      '<span class="pill">' + (i === 0 ? 'Основной' : 'Резерв #' + i) + '</span>' +
      '<span class="mono" style="flex:1">' + esc(ip) + '</span>' +
      '<button class="sm" data-up="' + i + '"' + (i === 0 ? ' disabled' : '') + '>↑</button>' +
      '<button class="sm" data-dn="' + i + '"' + (i === draftExits.length - 1 ? ' disabled' : '') + '>↓</button>' +
      '<button class="sm danger" data-rm="' + i + '">×</button>' +
      '</div>'
    ).join('');
  }

  function renderProtect(s) {
    const os = s.osStatus || {};
    const cap = $('osCapBadge');
    cap.textContent = os.supported ? 'ОС: macOS PF/DNS' : 'ОС: только userspace (без PF/DNS)';
    cap.className = 'pill ' + (os.supported ? 'ok' : 'warn');

    $('optKillswitch').disabled = !os.killswitchSupported;
    $('optManageDNS').disabled = !os.dnsSupported;

    const details = [];
    if (os.activeService) details.push(os.activeService);
    if (os.dnsActive && os.appliedDNS && os.appliedDNS.length) details.push('DNS: ' + os.appliedDNS.join(', '));
    if (os.lastError) details.push('Ошибка: ' + os.lastError);
    $('osDetail').textContent = details.join(' • ');

    if (!protectDirty && !isEditing(['optAlwaysOn', 'optDNS', 'optBypass', 'optKillswitch', 'optBlockIPv6', 'optManageDNS'])) {
      $('optAlwaysOn').checked = !!s.alwaysOn;
      $('optKillswitch').checked = !!s.killswitch;
      $('optBlockIPv6').checked = !!s.blockIPv6;
      $('optManageDNS').checked = !!s.manageDNS;
      $('optDNS').value = (s.dnsServers || []).join(', ');
      $('optBypass').value = (s.bypassCIDRs || []).join(', ');
    }
  }

  function renderSplit(s) {
    const list = s.splitRoutes || [];
    const tbody = $('splitBody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty">Правил нет</td></tr>';
    } else {
      tbody.innerHTML = list.map((r, i) =>
        '<tr>' +
        '<td class="mono">' + esc(r.cidr) + '</td>' +
        '<td>' + (r.direct ? '<span class="pill warn">Напрямую (обход)</span>' : '<span class="pill info mono">exit ' + esc(r.via) + '</span>') + '</td>' +
        '<td>' + esc(r.comment || '') + '</td>' +
        '<td><button class="sm danger" data-del-split="' + i + '">Удалить</button></td>' +
        '</tr>'
      ).join('');
    }
    if (!isEditing(['splitVia']) && !$('splitVia').value && s.exitClient && s.exitClient.activeExit) {
      $('splitVia').placeholder = s.exitClient.activeExit;
    }
  }

  function renderChannels(s) {
    const ps = s.peerSummary || {};
    $('peerSummary').innerHTML =
      '<span class="pill">Всего пиров: ' + (ps.total || 0) + '</span>' +
      '<span class="pill ok">Напрямую: ' + (ps.direct || 0) + '</span>' +
      '<span class="pill info">Через релей: ' + (ps.relayed || 0) + '</span>' +
      '<span class="pill ' + (ps.lossy ? 'warn' : '') + '">С потерями: ' + (ps.lossy || 0) + '</span>' +
      '<span class="pill ' + (ps.bulkCut ? 'bad' : '') + '">Bulk cut: ' + (ps.bulkCut || 0) + '</span>';

    const ups = s.uplinks || [];
    $('uplinksBody').innerHTML = ups.length ? ups.map(u =>
      '<tr><td class="mono">' + u.index + '</td><td>' + esc(u.name) + '</td><td class="mono">' + esc(u.local) + '</td><td class="mono">' + esc(u.mark || '—') + '</td><td class="mono">' + esc((u.observed || []).join(', ') || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="5" class="empty">Обычный сокет (uplinks не заданы)</td></tr>';

    const lhs = s.lighthouses || [];
    $('lhBody').innerHTML = lhs.length ? lhs.map(l =>
      '<tr><td class="mono">' + esc(l.vpn) + '</td><td>' + esc(l.source) + '</td><td>' + esc(l.state) + '</td><td class="mono">' + esc((l.addrs || []).join(', ') || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="4" class="empty">Нет данных о маяках</td></tr>';

    const natBox = $('localExitNatBox');
    if (s.localExitNat && s.localExitNat.enabled) {
      const n = s.localExitNat;
      natBox.style.display = 'block';
      natBox.textContent = 'Локальный exit_nat: MTU ' + n.mtu + ' • TCP: ' + n.tcpActive + ' • UDP: ' + n.udpActive + ' • RX/TX: ' + n.rxPackets + '/' + n.txPackets;
    } else {
      natBox.style.display = 'none';
    }
  }

  function renderDirectHosts(s) {
    const dp = s.directPeers || [];
    $('directPeersBody').innerHTML = dp.length ? dp.map(p =>
      '<tr><td>' + esc(p.name || '—') + '</td><td class="mono">' + esc(p.vpnIP) + '</td><td class="mono">' + esc(p.remote || '—') + '</td><td class="mono">' + (p.uplink || 0) + '</td><td class="mono">' + (p.rttMs != null ? p.rttMs + ' ms' : '—') + '</td><td class="mono">' + (p.lossPct != null ? p.lossPct + '%' : '—') + '</td><td class="mono">' + esc(p.bulk || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="7" class="empty">Нет прямых пиров</td></tr>';

    const rp = s.relayedPeers || [];
    $('relayedPeersBody').innerHTML = rp.length ? rp.map(p =>
      '<tr><td>' + esc(p.name || '—') + '</td><td class="mono">' + esc(p.vpnIP) + '</td><td class="mono">' + esc((p.via || '—') + (p.chain ? ' → ' + p.chain : '')) + '</td><td class="mono">' + (p.rttMs != null ? p.rttMs + ' ms' : '—') + '</td><td class="mono">' + (p.lossPct != null ? p.lossPct + '%' : '—') + '</td><td class="mono">' + esc(p.bulk || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="6" class="empty">Нет пиров через релей</td></tr>';

    const srcName = { bypass: 'Обход (bypass)', split_direct: 'Split напрямую', underlay_peer: 'Underlay пир Nebula' };
    const br = s.directBypassRoutes || [];
    $('bypassRoutesBody').innerHTML = br.length ? br.map(r =>
      '<tr><td class="mono">' + esc(r.cidr) + '</td><td>' + esc(srcName[r.source] || r.source) + '</td><td>' + esc(r.comment || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="3" class="empty">Список пуст</td></tr>';
  }

  function renderAll(s) {
    state = s;
    renderHeader(s);
    renderExits(s);
    renderProtect(s);
    renderSplit(s);
    renderChannels(s);
    renderDirectHosts(s);
    $('stamp').textContent = 'обновлено ' + new Date().toLocaleTimeString();
  }

  async function refresh() {
    try {
      const s = await api('GET', '/api/state');
      renderAll(s);
    } catch (e) {
      $('stamp').textContent = 'ошибка: ' + e.message;
    }
  }

  $('vpnToggleBtn').onclick = async () => {
    if (!state) return;
    const nextOn = !(state.exitClient && state.exitClient.defaultEnabled);
    try {
      const payload = { defaultEnabled: nextOn };
      if (!nextOn && state.killswitch) payload.killswitch = false;
      const s = await api('POST', '/api/vpn', payload);
      queueDirty = false; protectDirty = false;
      renderAll(s);
      toast(nextOn ? 'VPN включён' : 'VPN выключен', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('extIpBtn').onclick = async () => {
    const btn = $('extIpBtn');
    btn.disabled = true;
    $('extIpRes').textContent = 'Проверка…';
    try {
      const r = await api('POST', '/api/external-ip', {});
      $('extIpRes').textContent = r.ip ? ('Внешний IP: ' + r.ip + ' (' + r.elapsedMs + ' ms)') : ('Ошибка: ' + (r.error || '?'));
    } catch (e) {
      $('extIpRes').textContent = 'Ошибка: ' + e.message;
    } finally { btn.disabled = false; }
  };

  $('availExitsBody').onclick = async e => {
    const sel = e.target.getAttribute('data-sel');
    if (sel) {
      try {
        const s = await api('POST', '/api/exit/select', { exit: sel });
        queueDirty = false;
        renderAll(s);
        toast('Активный выход: ' + sel, 'ok');
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    const enq = e.target.getAttribute('data-enq');
    if (enq && !draftExits.includes(enq)) {
      draftExits.push(enq);
      queueDirty = true;
      renderQueue();
    }
  };

  $('queueList').onclick = e => {
    const up = e.target.getAttribute('data-up');
    const dn = e.target.getAttribute('data-dn');
    const rm = e.target.getAttribute('data-rm');
    if (up != null) { const i = +up; [draftExits[i-1], draftExits[i]] = [draftExits[i], draftExits[i-1]]; queueDirty = true; renderQueue(); }
    if (dn != null) { const i = +dn; [draftExits[i], draftExits[i+1]] = [draftExits[i+1], draftExits[i]]; queueDirty = true; renderQueue(); }
    if (rm != null) { draftExits.splice(+rm, 1); queueDirty = true; renderQueue(); }
  };

  $('addCustomExitBtn').onclick = () => {
    const ip = $('customExitIp').value.trim();
    if (!ip) return;
    if (!draftExits.includes(ip)) draftExits.push(ip);
    $('customExitIp').value = '';
    queueDirty = true;
    renderQueue();
  };

  $('autoFailover').onchange = $('autoFailback').onchange = () => { queueDirty = true; };

  $('saveExitsBtn').onclick = async () => {
    try {
      const s = await api('POST', '/api/vpn', {
        exits: draftExits,
        autoFailover: $('autoFailover').checked,
        autoFailback: $('autoFailback').checked
      });
      queueDirty = false;
      renderAll(s);
      toast('Очередь Active-Standby применена', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  ['optAlwaysOn','optKillswitch','optBlockIPv6','optManageDNS','optDNS','optBypass'].forEach(id => {
    $(id).oninput = $(id).onchange = () => { protectDirty = true; };
  });

  $('saveProtectBtn').onclick = async () => {
    try {
      const s = await api('POST', '/api/vpn', {
        alwaysOn: $('optAlwaysOn').checked,
        killswitch: $('optKillswitch').checked,
        blockIPv6: $('optBlockIPv6').checked,
        manageDNS: $('optManageDNS').checked,
        dnsServers: splitList($('optDNS').value),
        bypassCIDRs: splitList($('optBypass').value)
      });
      protectDirty = false;
      renderAll(s);
      toast('Настройки защиты применены', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('splitMode').onchange = () => {
    $('splitVia').style.display = $('splitMode').value === 'direct' ? 'none' : '';
  };

  $('addSplitBtn').onclick = async () => {
    if (!state) return;
    const cidr = $('splitCidr').value.trim();
    const direct = $('splitMode').value === 'direct';
    const via = direct ? '' : ($('splitVia').value.trim() || (state.exitClient && state.exitClient.activeExit) || '');
    const comment = $('splitComment').value.trim();
    const next = (state.splitRoutes || []).map(r => ({ cidr: r.cidr, via: r.via || '', direct: !!r.direct, comment: r.comment || '' }));
    next.push({ cidr, via, direct, comment });
    try {
      const s = await api('POST', '/api/split', { splitRoutes: next });
      $('splitCidr').value = ''; $('splitComment').value = '';
      renderAll(s);
      toast('Split-правило добавлено', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('splitBody').onclick = async e => {
    const idx = e.target.getAttribute('data-del-split');
    if (idx == null || !state) return;
    const next = (state.splitRoutes || []).filter((_, i) => i !== +idx).map(r => ({ cidr: r.cidr, via: r.via || '', direct: !!r.direct, comment: r.comment || '' }));
    try {
      const s = await api('POST', '/api/split', { splitRoutes: next });
      renderAll(s);
      toast('Split-правило удалено', 'ok');
    } catch (err) { toast(err.message, 'err'); }
  };

  function setTab(t) {
    activeTab = t;
    $('tabDirect').className = t === 'direct' ? 'active' : '';
    $('tabRelayed').className = t === 'relayed' ? 'active' : '';
    $('tabBypass').className = t === 'bypass' ? 'active' : '';
    $('paneDirect').style.display = t === 'direct' ? '' : 'none';
    $('paneRelayed').style.display = t === 'relayed' ? '' : 'none';
    $('paneBypass').style.display = t === 'bypass' ? '' : 'none';
  }
  $('tabDirect').onclick = () => setTab('direct');
  $('tabRelayed').onclick = () => setTab('relayed');
  $('tabBypass').onclick = () => setTab('bypass');

  refresh();
  setInterval(refresh, 3000);
})();
</script>
</body>
</html>
`
