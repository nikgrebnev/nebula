package nebula

import "strings"

const vpnPanelTokenPlaceholder = "__NEBULA_VPN_PANEL_TOKEN__"

func renderVpnPanelHTML(csrfToken string) string {
	return strings.Replace(vpnPanelUIHTML, vpnPanelTokenPlaceholder, csrfToken, 1)
}

const vpnPanelUIHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="nebula-token" content="__NEBULA_VPN_PANEL_TOKEN__">
<title>Nebula VPN — Local Control Panel</title>
<style>
:root{--bg:#0f1419;--panel:#171f27;--panel2:#121920;--line:#26323e;--txt:#e6edf3;--muted:#8b949e;--ok:#2ea043;--warn:#d29922;--bad:#f85149;--accent:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{position:sticky;top:0;z-index:10;display:flex;flex-wrap:wrap;align-items:center;gap:8px;padding:12px 16px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:15px;font-weight:600;white-space:nowrap}
.pill{display:inline-flex;align-items:center;gap:5px;padding:3px 9px;border-radius:12px;font-size:12px;background:#222d38;color:var(--txt);white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis}
.pill.ok{background:rgba(46,160,67,.22);color:#7ee787}
.pill.warn{background:rgba(210,153,34,.22);color:#f2cc60}
.pill.bad{background:rgba(248,81,73,.25);color:#ff7b72}
.pill.info{background:rgba(88,166,255,.2);color:#a5d6ff}
.spacer{margin-left:auto}
.top-actions{display:flex;flex-wrap:wrap;align-items:center;gap:8px;max-width:100%}
button,input,select,textarea{background:#202b36;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:5px 10px;font:inherit;max-width:100%}
button{cursor:pointer;font-weight:500}
button:hover:not(:disabled){border-color:var(--accent)}
button:disabled{opacity:.5;cursor:not-allowed}
button.primary{background:rgba(88,166,255,.22);border-color:var(--accent);color:#fff}
button.on{background:rgba(46,160,67,.3);border-color:var(--ok);color:#aff5b4;font-weight:600}
button.warn{background:rgba(210,153,34,.22);border-color:var(--warn);color:#f2cc60;font-weight:600}
button.danger{background:rgba(248,81,73,.22);border-color:var(--bad);color:#ffa198}
button.sm{padding:2px 7px;font-size:12px}
#toast{position:fixed;right:18px;bottom:18px;z-index:50;max-width:min(420px,calc(100vw - 36px));padding:10px 14px;border-radius:8px;border:1px solid var(--line);background:var(--panel);display:none;box-shadow:0 8px 24px rgba(0,0,0,.45)}
#toast.err{border-color:var(--bad);color:#ffa198}
#toast.warn{border-color:var(--warn);color:#f2cc60}
#toast.ok{border-color:var(--ok);color:#aff5b4}
main{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px;padding:16px;max-width:1520px;margin:0 auto}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;display:flex;flex-direction:column;gap:10px;min-width:0}
.span-7{grid-column:span 7}.span-5{grid-column:span 5}.span-6{grid-column:span 6}.span-12{grid-column:span 12}
@media(max-width:1080px){.span-7,.span-5,.span-6{grid-column:span 12}}
.card h2{margin:0;font-size:14px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.sub{font-size:12px;color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
.scroll{overflow:auto;max-height:320px;border:1px solid var(--line);border-radius:6px;background:var(--panel2);max-width:100%}
@media(max-width:720px){
  header{padding:10px 12px;gap:6px}
  .top-actions{width:100%}
  main{padding:10px;gap:10px}
  .card{padding:10px}
  button,input:not([type="checkbox"]):not([type="radio"]),select,.tabs button{min-height:44px}
  .check{min-height:44px}
  .row{align-items:stretch}
  .row > input:not([type="checkbox"]):not([type="radio"]),.row > select,.row > button{width:100%;min-width:0}
  #phoneQrBox{flex-direction:column;align-items:flex-start}
}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:5px 8px;border-bottom:1px solid #1e2832;text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:#161e26;color:var(--muted);font-weight:600;font-size:12px}
tr.active-row{background:rgba(46,160,67,.12)}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;min-width:0}
.field{display:flex;flex-direction:column;gap:4px;flex:1;min-width:min(180px,100%)}
.field label{font-size:12px;color:var(--muted)}
textarea{min-height:60px;resize:vertical;width:100%}
.check{display:inline-flex;align-items:center;gap:6px;cursor:pointer;user-select:none}
.check input{margin:0}
.queue-item{display:flex;align-items:center;gap:6px;padding:5px 8px;background:var(--panel2);border:1px solid var(--line);border-radius:6px;min-width:0}
.queue-list{display:flex;flex-direction:column;gap:6px}
.tabs{display:flex;gap:6px;flex-wrap:wrap}
.tabs button.active{background:rgba(88,166,255,.22);border-color:var(--accent);color:#fff}
.kpi{display:flex;flex-wrap:wrap;gap:8px}
.empty{padding:14px;text-align:center;color:var(--muted)}
.actions{display:flex;gap:6px;align-items:center;flex-wrap:nowrap}
dialog{background:var(--panel);color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:16px;width:min(400px,calc(100vw - 24px));max-width:100%;margin:auto;box-shadow:0 12px 36px rgba(0,0,0,.6)}
dialog::backdrop{background:rgba(0,0,0,.65)}
dialog h3{margin:0 0 6px;font-size:15px}
dialog .field-err{color:#ff7b72;font-size:12px;margin-top:6px;display:none}
#phoneQrImg{background:#fff;padding:16px;border-radius:10px;display:block;max-width:420px;width:100%;height:auto;cursor:zoom-in}
#phoneQrZoomDialog{width:fit-content;max-width:min(94vw,720px);padding:0;overflow:visible}
#phoneQrZoomDialog::backdrop{background:rgba(0,0,0,.78)}
.qr-zoom-body{padding:16px;display:flex;flex-direction:column;gap:10px}
#phoneQrZoomCard{background:#fff;padding:20px;border-radius:12px;display:flex;justify-content:center;align-items:center}
#phoneQrZoomImg{display:block;width:min(85vmin,640px);max-width:100%;height:auto}
</style>
</head>
<body>
<header>
  <h1>Nebula VPN</h1>
  <button id="vpnToggleBtn" class="primary" type="button">VPN: OFF</button>
  <button id="ksToggleBtn" type="button" title="Toggle fail-closed PF Killswitch">Killswitch: OFF</button>
  <span id="activeExitBadge" class="pill info">Active exit: —</span>
  <span id="gwBadge" class="pill">Physical GW: —</span>
  <div class="spacer"></div>
  <div class="top-actions">
    <span id="extIpRes" class="pill mono">External IP: —</span>
    <button id="extIpBtn" type="button">Check external IP</button>
    <span id="stamp" class="sub">loading…</span>
  </div>
</header>

<main>
  <section class="card span-7">
    <h2>
      <span>1. Exit Nodes &amp; Active-Standby Queue</span>
      <span id="switchMeta" class="sub"></span>
    </h2>
    <div class="sub">Strictly one active exit node (no ECMP); remaining queued exits act as warm standby.</div>
    <div class="scroll table-wrap">
      <table>
        <thead>
          <tr>
            <th>Node</th>
            <th>VPN IP</th>
            <th>Path</th>
            <th>RTT</th>
            <th>Loss</th>
            <th>Bulk</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody id="availExitsBody"><tr><td colspan="8" class="empty">No exit_nat nodes discovered</td></tr></tbody>
      </table>
    </div>
    <div class="row" style="align-items:flex-start">
      <div style="flex:1;min-width:min(260px,100%)">
        <div class="sub" style="margin-bottom:6px">Priority queue (top = primary):</div>
        <div id="queueList" class="queue-list"></div>
        <div class="row" style="margin-top:8px">
          <input id="customExitIp" class="mono" placeholder="10.100.0.1" style="flex:1;min-width:120px">
          <button id="addCustomExitBtn" type="button">+ Add IP</button>
        </div>
      </div>
      <div style="min-width:min(220px,100%);display:flex;flex-direction:column;gap:8px">
        <label class="check"><input type="checkbox" id="autoFailover"> <span>Auto-failover</span></label>
        <label class="check"><input type="checkbox" id="autoFailback"> <span>Auto-failback</span></label>
        <button id="saveExitsBtn" class="primary" type="button">Apply queue</button>
      </div>
    </div>
  </section>

  <section class="card span-5">
    <h2>
      <span>2. Protection &amp; Host OS Settings</span>
      <span id="osCapBadge" class="pill">OS: —</span>
    </h2>
    <label class="check"><input type="checkbox" id="optAlwaysOn"> <span>Always-On (preserve Killswitch across restarts)</span></label>
    <label class="check"><input type="checkbox" id="optKillswitch"> <span>Block non-Nebula traffic (PF Killswitch)</span></label>
    <label class="check"><input type="checkbox" id="optBlockIPv6"> <span>Block IPv6</span></label>
    <label class="check"><input type="checkbox" id="optManageDNS"> <span>Route DNS through VPN</span></label>
    <div class="field">
      <label for="optDNS">DNS servers (comma or newline separated)</label>
      <input id="optDNS" class="mono" placeholder="1.1.1.1, 8.8.8.8">
    </div>
    <div class="field">
      <label for="optBypass">Bypass CIDRs — subnets bypassing VPN (comma or newline separated)</label>
      <textarea id="optBypass" class="mono" placeholder="192.168.0.0/24, 172.20.0.0/16"></textarea>
    </div>
    <div class="row">
      <button id="saveProtectBtn" class="primary" type="button">Apply protection</button>
      <span id="osDetail" class="sub"></span>
    </div>
    <div class="sub"><span>Emergency reset for Always-On Killswitch:</span> <span class="mono">sudo nebula -vpn-restore</span></div>
  </section>

  <section class="card span-6">
    <h2><span>3. Split Routing</span><span class="sub">Overrides default VPN mode by longest-prefix match (LPM)</span></h2>
    <div class="scroll table-wrap">
      <table>
        <thead><tr><th>CIDR</th><th>Route</th><th>Comment</th><th></th></tr></thead>
        <tbody id="splitBody"><tr><td colspan="4" class="empty">No rules</td></tr></tbody>
      </table>
    </div>
    <div class="row">
      <input id="splitCidr" class="mono" placeholder="203.0.113.0/24" style="width:150px">
      <select id="splitMode">
        <option value="exit">Via exit_nat</option>
        <option value="direct">Direct (bypass VPN)</option>
      </select>
      <input id="splitVia" class="mono" placeholder="exit_nat IP" style="width:140px">
      <input id="splitComment" placeholder="Comment" style="flex:1;min-width:120px">
      <button id="addSplitBtn" class="primary" type="button">Add</button>
    </div>
  </section>

  <section class="card span-6">
    <h2><span>4. Channel Telemetry</span><span id="selfMeta" class="sub mono"></span></h2>
    <div class="kpi" id="peerSummary"></div>
    <div class="sub">Uplinks (listen.uplinks):</div>
    <div class="scroll table-wrap" style="max-height:130px">
      <table>
        <thead><tr><th>#</th><th>Name</th><th>Local</th><th>Mark</th><th>Observed</th></tr></thead>
        <tbody id="uplinksBody"><tr><td colspan="5" class="empty">Single socket (uplinks not configured)</td></tr></tbody>
      </table>
    </div>
    <div class="sub">Lighthouses:</div>
    <div class="scroll table-wrap" style="max-height:130px">
      <table>
        <thead><tr><th>VPN IP</th><th>Source</th><th>State</th><th>Addresses</th></tr></thead>
        <tbody id="lhBody"><tr><td colspan="4" class="empty">No lighthouse data</td></tr></tbody>
      </table>
    </div>
    <div id="localExitNatBox" class="sub" style="display:none"></div>
  </section>

  <section class="card span-12">
    <h2>
      <span>5. Direct Hosts</span>
      <div class="tabs">
        <button id="tabDirect" class="active" type="button">Direct Nebula peers</button>
        <button id="tabRelayed" type="button">Relayed peers</button>
        <button id="tabBypass" type="button">Bypass subnets &amp; underlay</button>
      </div>
    </h2>
    <div id="paneDirect" class="scroll table-wrap">
      <table>
        <thead><tr><th>Name</th><th>VPN IP</th><th>Remote (underlay)</th><th>Uplink</th><th>RTT</th><th>Loss</th><th>Bulk</th></tr></thead>
        <tbody id="directPeersBody"><tr><td colspan="7" class="empty">No direct peers</td></tr></tbody>
      </table>
    </div>
    <div id="paneRelayed" class="scroll table-wrap" style="display:none">
      <table>
        <thead><tr><th>Name</th><th>VPN IP</th><th>Relay / chain</th><th>RTT</th><th>Loss</th><th>Bulk</th></tr></thead>
        <tbody id="relayedPeersBody"><tr><td colspan="6" class="empty">No relayed peers</td></tr></tbody>
      </table>
    </div>
    <div id="paneBypass" class="scroll table-wrap" style="display:none">
      <table>
        <thead><tr><th>CIDR / IP</th><th>Source</th><th>Note</th></tr></thead>
        <tbody id="bypassRoutesBody"><tr><td colspan="3" class="empty">Empty</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card span-12" id="phonesCard" style="display:none">
    <h2>
      <span class="row" style="gap:8px">
        <span>Phones (VPN)</span>
        <span id="phonesBadge" class="pill">0 active</span>
        <span id="phonesPoolBadge" class="pill mono" style="display:none"></span>
      </span>
      <span class="row" style="gap:6px">
        <button id="phonesSyncBtn" type="button">Refresh</button>
        <button id="killAllPhonesBtn" class="danger" type="button">Kill ALL Phones</button>
      </span>
    </h2>
    <div id="phoneIssueBar" class="row" style="display:none">
      <button id="issuePhoneBtn" class="primary" type="button">Authorize Phone</button>
    </div>
    <div id="phoneQrBox" class="row" style="display:none;align-items:flex-start;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--panel2);gap:14px">
      <img id="phoneQrImg" alt="Phone VPN QR" tabindex="0" role="button" aria-label="Enlarge Phone VPN QR code" title="Click to enlarge QR code">
      <div style="flex:1;min-width:min(260px,100%);display:flex;flex-direction:column;gap:8px">
        <div id="phoneQrMeta" class="mono"></div>
        <details>
          <summary style="cursor:pointer;color:var(--accent)">Bootstrap text payload (dabula1:...)</summary>
          <pre id="phoneQrText" class="mono" style="white-space:pre-wrap;word-break:break-all;margin:8px 0;padding:8px;background:#0b1015;border:1px solid var(--line);border-radius:6px;max-width:100%"></pre>
          <div class="row">
            <button id="copyPhoneQrBtn" class="sm" type="button">Copy payload</button>
            <button id="copyPhoneLinkBtn" class="sm" type="button">Copy dabula:// link</button>
          </div>
        </details>
        <div class="row">
          <button id="enlargePhoneQrBtn" type="button">Enlarge QR</button>
          <button id="renamePhoneQrBtn" type="button">Rename</button>
          <button id="hidePhoneQrBtn" type="button">Hide QR</button>
        </div>
      </div>
    </div>
    <div id="phoneIssuersBar" class="row" style="display:none;gap:6px"></div>
    <div class="scroll table-wrap">
      <table id="phonesTable">
        <thead>
          <tr>
            <th>Name</th>
            <th>IP</th>
            <th>Issuer</th>
            <th>Status</th>
            <th>Created / Expires</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="phonesBody"><tr><td colspan="6" class="empty">No phones registered</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card span-12" id="desktopImportCard">
    <details id="desktopImportDetails">
      <summary style="cursor:pointer;font-size:14px;font-weight:600">Import Desktop Profile (dabula1: / dabula://)</summary>
      <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px">
        <div class="sub">Paste a <span class="mono">dabula1:...</span> payload or <span class="mono">dabula://import?p=...</span> link, inspect the parsed endpoints, then confirm to save a <span class="mono">0600</span> YAML config.</div>
        <textarea id="desktopImportInput" class="mono" placeholder="dabula1:... or dabula://import?p=dabula1:..."></textarea>
        <div class="row">
          <input id="desktopImportName" class="mono" maxlength="48" placeholder="Optional profile name override (e.g. laptop-home)" style="flex:1;min-width:200px">
          <button id="desktopImportInspectBtn" class="primary" type="button">Inspect</button>
        </div>
        <div id="desktopImportErr" class="sub" style="color:#ff7b72;display:none" role="alert"></div>
        <div id="desktopImportPreview" style="display:none;flex-direction:column;gap:8px;padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--panel2)">
          <div id="desktopImportSummary" class="mono" style="white-space:pre-wrap"></div>
          <pre id="desktopImportYaml" class="mono" style="max-height:220px;overflow:auto;margin:0;padding:8px;background:#0b1015;border:1px solid var(--line);border-radius:6px"></pre>
          <div class="row">
            <button id="desktopImportConfirmBtn" class="on" type="button">Confirm &amp; Save Config</button>
          </div>
          <div id="desktopImportSaved" class="mono sub" style="display:none;color:#7ee787;white-space:pre-wrap"></div>
        </div>
      </div>
    </details>
  </section>
</main>

<dialog id="phoneNameDialog" aria-labelledby="phoneNameDialogTitle">
  <form id="phoneNameForm" novalidate>
    <h3 id="phoneNameDialogTitle">Authorize Phone</h3>
    <div id="phoneNameDialogSub" class="sub" style="margin-bottom:10px"></div>
    <input id="phoneNameDialogInput" type="text" maxlength="48" autocomplete="off" aria-label="Phone name" placeholder="e.g. Pixel 9, Work phone" style="width:100%;min-height:44px">
    <div id="phoneNameDialogErr" class="field-err" role="alert"></div>
    <div class="row" style="justify-content:flex-end;margin-top:14px">
      <button id="phoneNameCancelBtn" type="button" style="min-height:44px">Cancel</button>
      <button id="phoneNameSubmitBtn" class="primary" type="submit" style="min-height:44px">Authorize</button>
    </div>
  </form>
</dialog>

<dialog id="phoneQrZoomDialog" aria-labelledby="phoneQrZoomTitle">
  <div class="qr-zoom-body">
    <div class="row" style="justify-content:space-between;align-items:center">
      <h3 id="phoneQrZoomTitle" style="margin:0">Phone VPN QR</h3>
      <button id="phoneQrZoomCloseBtn" type="button" style="min-height:44px">Close</button>
    </div>
    <div id="phoneQrZoomMeta" class="sub mono"></div>
    <div id="phoneQrZoomCard">
      <img id="phoneQrZoomImg" alt="Enlarged Phone VPN QR">
    </div>
  </div>
</dialog>

<div id="toast"></div>

<script>
(() => {
  const token = document.querySelector('meta[name="nebula-token"]').content;
  let state = null;
  let draftExits = [];
  let queueDirty = false;
  let protectDirty = false;
  let activeTab = 'direct';
  let phonesEnabled = false;
  let phonesPollInFlight = false;
  let activePhoneQrFp = '';
  let activePhoneQrIssuerFp = '';
  let activePhoneQrRec = null;
  let phoneDialogState = null;
  let phoneDialogBusy = false;
  let phoneDialogSeq = 0;

  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  function toast(msg, kind) {
    const el = $('toast');
    el.textContent = msg;
    el.className = kind || '';
    el.style.display = 'block';
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.style.display = 'none'; }, 4500);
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
    btn.textContent = on ? 'VPN: ON' : 'VPN: OFF';
    btn.className = on ? 'on' : 'primary';

    const ksBtn = $('ksToggleBtn');
    const os = s.osStatus || {};
    const ksOn = !!os.killswitchActive;
    ksBtn.textContent = ksOn ? 'Killswitch: ACTIVE' : (s.killswitch ? 'Killswitch: ON' : 'Killswitch: OFF');
    ksBtn.className = ksOn ? 'on' : (s.killswitch ? 'warn' : '');
    ksBtn.disabled = !os.killswitchSupported;

    const active = (s.exitClient && s.exitClient.activeExit) || '—';
    const actBadge = $('activeExitBadge');
    actBadge.textContent = 'Active exit: ' + active;
    actBadge.className = 'pill ' + (on && active !== '—' ? 'ok' : 'info');

    const gw = os.activeGW || '—';
    const ifc = os.activeIface ? ' (' + os.activeIface + ')' : '';
    $('gwBadge').textContent = 'Physical GW: ' + gw + ifc;

    const selfBits = [s.selfName, s.self, s.tunDev].filter(Boolean);
    $('selfMeta').textContent = selfBits.join(' • ');
  }

  function renderExits(s) {
    const ec = s.exitClient || {};
    const meta = [];
    if (ec.lastSwitchReason) meta.push('Last switch: ' + ec.lastSwitchReason);
    if (ec.lastSwitchAt) meta.push(ec.lastSwitchAt);
    $('switchMeta').textContent = meta.join(' • ');

    const rows = ec.availableExits || [];
    const tbody = $('availExitsBody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">No exit_nat nodes discovered</td></tr>';
    } else {
      tbody.innerHTML = rows.map(r => {
        const path = r.direct ? ('direct' + (r.uplink ? ' u' + r.uplink : '')) : (r.via ? 'relay ' + r.via : (r.hasTunnel ? 'tunnel' : 'cold'));
        const rtt = r.rttMs ? r.rttMs + ' ms' : '—';
        const loss = r.hasTunnel ? (r.lossPct + '%') : '—';
        const bulk = r.bulkState || '—';
        const tags = [];
        if (r.active) tags.push('<span class="pill ok">active</span>');
        if (!r.healthy) tags.push('<span class="pill bad">unhealthy</span>');
        if (r.lowMtu) tags.push('<span class="pill warn">lowMTU</span>');
        if (r.discovered) tags.push('<span class="pill info">map</span>');
        return '<tr class="' + (r.active ? 'active-row' : '') + '">' +
          '<td>' + esc(r.name || '—') + '</td>' +
          '<td class="mono">' + esc(r.vpnIp) + '</td>' +
          '<td class="mono">' + esc(path) + '</td>' +
          '<td class="mono">' + esc(rtt) + '</td>' +
          '<td class="mono">' + esc(loss) + '</td>' +
          '<td class="mono">' + esc(bulk) + '</td>' +
          '<td>' + (tags.join(' ') || '<span class="sub">ready</span>') + '</td>' +
          '<td><button class="sm primary" type="button" data-sel="' + esc(r.vpnIp) + '">Select</button> ' +
          '<button class="sm" type="button" data-enq="' + esc(r.vpnIp) + '">+ Queue</button></td></tr>';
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
      box.innerHTML = '<div class="sub">Queue is empty — add a node from the table or by IP.</div>';
      return;
    }
    box.innerHTML = draftExits.map((ip, i) =>
      '<div class="queue-item">' +
      '<span class="pill">' + (i === 0 ? 'Primary' : 'Standby #' + i) + '</span>' +
      '<span class="mono" style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis">' + esc(ip) + '</span>' +
      '<button class="sm" type="button" data-up="' + i + '"' + (i === 0 ? ' disabled' : '') + '>↑</button>' +
      '<button class="sm" type="button" data-dn="' + i + '"' + (i === draftExits.length - 1 ? ' disabled' : '') + '>↓</button>' +
      '<button class="sm danger" type="button" data-rm="' + i + '">×</button>' +
      '</div>'
    ).join('');
  }

  function renderProtect(s) {
    const os = s.osStatus || {};
    const cap = $('osCapBadge');
    cap.textContent = os.supported ? 'OS: macOS PF/DNS' : 'OS: userspace only (no PF/DNS)';
    cap.className = 'pill ' + (os.supported ? 'ok' : 'warn');

    $('optKillswitch').disabled = !os.killswitchSupported;
    $('optManageDNS').disabled = !os.dnsSupported;

    const details = [];
    if (os.activeService) details.push(os.activeService);
    if (os.dnsActive && os.appliedDNS && os.appliedDNS.length) details.push('DNS: ' + os.appliedDNS.join(', '));
    if (os.lastError) details.push('Error: ' + os.lastError);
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
      tbody.innerHTML = '<tr><td colspan="4" class="empty">No rules</td></tr>';
    } else {
      tbody.innerHTML = list.map((r, i) =>
        '<tr>' +
        '<td class="mono">' + esc(r.cidr) + '</td>' +
        '<td>' + (r.direct ? '<span class="pill warn">Direct (bypass)</span>' : '<span class="pill info mono">exit ' + esc(r.via) + '</span>') + '</td>' +
        '<td>' + esc(r.comment || '') + '</td>' +
        '<td><button class="sm danger" type="button" data-del-split="' + i + '">Delete</button></td>' +
        '</tr>'
      ).join('');
    }
    if (!isEditing(['splitVia']) && !$('splitVia').value) {
      $('splitVia').placeholder = (s.exitClient && s.exitClient.activeExit) ? s.exitClient.activeExit : 'exit_nat IP';
    }
  }

  function renderChannels(s) {
    const ps = s.peerSummary || {};
    $('peerSummary').innerHTML =
      '<span class="pill">Total peers: ' + (ps.total || 0) + '</span>' +
      '<span class="pill ok">Direct: ' + (ps.direct || 0) + '</span>' +
      '<span class="pill info">Relayed: ' + (ps.relayed || 0) + '</span>' +
      '<span class="pill ' + (ps.lossy ? 'warn' : '') + '">Lossy: ' + (ps.lossy || 0) + '</span>' +
      '<span class="pill ' + (ps.bulkCut ? 'bad' : '') + '">Bulk cut: ' + (ps.bulkCut || 0) + '</span>';

    const ups = s.uplinks || [];
    $('uplinksBody').innerHTML = ups.length ? ups.map(u =>
      '<tr><td class="mono">' + u.index + '</td><td>' + esc(u.name) + '</td><td class="mono">' + esc(u.local) + '</td><td class="mono">' + esc(u.mark || '—') + '</td><td class="mono">' + esc((u.observed || []).join(', ') || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="5" class="empty">Single socket (uplinks not configured)</td></tr>';

    const lhs = s.lighthouses || [];
    $('lhBody').innerHTML = lhs.length ? lhs.map(l =>
      '<tr><td class="mono">' + esc(l.vpn) + '</td><td>' + esc(l.source) + '</td><td>' + esc(l.state) + '</td><td class="mono">' + esc((l.addrs || []).join(', ') || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="4" class="empty">No lighthouse data</td></tr>';

    const natBox = $('localExitNatBox');
    if (s.localExitNat && s.localExitNat.enabled) {
      const n = s.localExitNat;
      natBox.style.display = 'block';
      natBox.textContent = 'Local exit_nat: MTU ' + n.mtu + ' • TCP: ' + n.tcpActive + ' • UDP: ' + n.udpActive + ' • RX/TX: ' + n.rxPackets + '/' + n.txPackets;
    } else {
      natBox.style.display = 'none';
    }
  }

  function renderDirectHosts(s) {
    const dp = s.directPeers || [];
    $('directPeersBody').innerHTML = dp.length ? dp.map(p =>
      '<tr><td>' + esc(p.name || '—') + '</td><td class="mono">' + esc(p.vpnIP) + '</td><td class="mono">' + esc(p.remote || '—') + '</td><td class="mono">' + (p.uplink || 0) + '</td><td class="mono">' + (p.rttMs != null ? p.rttMs + ' ms' : '—') + '</td><td class="mono">' + (p.lossPct != null ? p.lossPct + '%' : '—') + '</td><td class="mono">' + esc(p.bulk || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="7" class="empty">No direct peers</td></tr>';

    const rp = s.relayedPeers || [];
    $('relayedPeersBody').innerHTML = rp.length ? rp.map(p =>
      '<tr><td>' + esc(p.name || '—') + '</td><td class="mono">' + esc(p.vpnIP) + '</td><td class="mono">' + esc((p.via || '—') + (p.chain ? ' → ' + p.chain : '')) + '</td><td class="mono">' + (p.rttMs != null ? p.rttMs + ' ms' : '—') + '</td><td class="mono">' + (p.lossPct != null ? p.lossPct + '%' : '—') + '</td><td class="mono">' + esc(p.bulk || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="6" class="empty">No relayed peers</td></tr>';

    const srcName = { bypass: 'Bypass', split_direct: 'Split direct', underlay_peer: 'Nebula underlay peer' };
    const br = s.directBypassRoutes || [];
    $('bypassRoutesBody').innerHTML = br.length ? br.map(r =>
      '<tr><td class="mono">' + esc(r.cidr) + '</td><td>' + esc(srcName[r.source] || r.source) + '</td><td>' + esc(r.comment || '—') + '</td></tr>'
    ).join('') : '<tr><td colspan="3" class="empty">Empty</td></tr>';
  }

  function fmtTs(sec) {
    if (!sec) return '—';
    const d = new Date(sec * 1000);
    const pad = n => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  function fmtDurationShort(sec) {
    if (!sec || sec <= 0) return '0h';
    if (sec < 86400) return Math.max(1, Math.round(sec / 3600)) + 'h';
    return Math.max(1, Math.round(sec / 86400)) + 'd';
  }

  function fmtValidUntil(expiresSec, createdSec) {
    if (!expiresSec) return '—';
    const nowSec = Math.floor(Date.now() / 1000);
    const remSec = expiresSec - nowSec;
    if (remSec <= 0) {
      return 'expired (' + fmtTs(expiresSec) + ')';
    }
    const spanSec = (createdSec && expiresSec > createdSec && remSec >= (expiresSec - createdSec) - 60)
      ? (expiresSec - createdSec)
      : remSec;
    if (spanSec < 86400) {
      const hrs = Math.max(1, Math.round(spanSec / 3600));
      return 'valid ' + hrs + ' ' + (hrs === 1 ? 'hour' : 'hours') + ' (until ' + fmtTs(expiresSec) + ')';
    }
    const days = Math.max(1, Math.round(spanSec / 86400));
    return 'valid ' + days + ' ' + (days === 1 ? 'day' : 'days') + ' (until ' + fmtTs(expiresSec) + ')';
  }

  function renderPhoneQrMeta(rec) {
    if (!rec) {
      $('phoneQrMeta').textContent = '';
      return;
    }
    const name = rec.n || rec.name || 'phone';
    const ip = rec.ip || '—';
    const ea = rec.ea || rec.expires_at || 0;
    const ca = rec.ca || rec.created_at || 0;
    $('phoneQrMeta').textContent = name + ' • ' + ip + ' • ' + fmtValidUntil(ea, ca);
  }

  function renderPhonesSummary(s) {
    const pv = s.phoneVpn;
    const enabled = !!(pv && pv.enabled);
    const wasEnabled = phonesEnabled;
    phonesEnabled = enabled;
    $('phonesCard').style.display = enabled ? '' : 'none';
    if (!enabled) {
      $('phoneIssueBar').style.display = 'none';
      return;
    }
    $('phoneIssueBar').style.display = pv.canIssue ? '' : 'none';
    if (!wasEnabled) {
      const badge = $('phonesBadge');
      badge.textContent = (pv.activeCount || 0) + ' active / ' + (pv.totalCount || 0) + ' total';
      badge.className = 'pill ' + (pv.activeCount ? 'ok' : '');
      const poolEl = $('phonesPoolBadge');
      if (pv.poolCidr) {
        poolEl.textContent = 'Pool: ' + pv.poolCidr;
        poolEl.style.display = '';
      } else {
        poolEl.style.display = 'none';
      }
      refreshPhones();
    }
  }

  function renderPhonesData(d) {
    if (!d || !d.enabled) return;
    $('phoneIssueBar').style.display = d.canIssue ? '' : 'none';
    const list = d.phones || [];
    const activePhones = list.filter(p => p.active);
    const badge = $('phonesBadge');
    badge.textContent = activePhones.length + ' active / ' + list.length + ' total';
    badge.className = 'pill ' + (activePhones.length ? 'ok' : '');

    const poolEl = $('phonesPoolBadge');
    if (d.poolCidr) {
      poolEl.textContent = 'Pool: ' + d.poolCidr;
      poolEl.style.display = '';
    } else {
      poolEl.style.display = 'none';
    }

    const issuers = new Map();
    for (const p of activePhones) {
      if (!p.issuer_fingerprint) continue;
      if (!issuers.has(p.issuer_fingerprint)) {
        issuers.set(p.issuer_fingerprint, p.issuer_name || p.issuer_fingerprint.slice(0, 8));
      }
    }
    const issuersBar = $('phoneIssuersBar');
    if (issuers.size > 0) {
      issuersBar.style.display = 'flex';
      issuersBar.innerHTML = '<span class="sub">Active issuers:</span> ' + Array.from(issuers.entries()).map(([fp, label]) =>
        '<button class="sm danger" type="button" data-kill-issuer="' + esc(fp) + '" data-issuer-label="' + esc(label) + '">Kill all from ' + esc(label) + '</button>'
      ).join('');
    } else {
      issuersBar.style.display = 'none';
      issuersBar.innerHTML = '';
    }

    if (activePhoneQrFp) {
      const shown = list.find(p => (p.fingerprint || '') === activePhoneQrFp);
      if (shown && shown.revoked) {
        clearPhoneQr();
      } else if (shown && activePhoneQrRec) {
        if ((shown.name || '') !== (activePhoneQrRec.n || activePhoneQrRec.name || '')) {
          activePhoneQrRec = Object.assign({}, activePhoneQrRec, { n: shown.name, name: shown.name });
        }
        renderPhoneQrMeta(activePhoneQrRec);
      }
    }

    const tbody = $('phonesBody');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No phones registered</td></tr>';
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    tbody.innerHTML = list.map(p => {
      const fp = p.fingerprint || '';
      const issuer = p.issuer_name || (p.issuer_fingerprint ? p.issuer_fingerprint.slice(0, 8) : '—');
      let statusHtml = '';
      if (p.revoked) {
        statusHtml = '<span class="pill bad">Revoked</span>';
      } else if (p.expired) {
        statusHtml = '<span class="pill warn">Expired</span>';
      } else if (p.online) {
        statusHtml = '<span class="pill ok">Online</span> <span class="pill info">Active</span>';
      } else {
        statusHtml = '<span class="pill info">Active</span>';
      }
      const isExpired = !!p.expired || (p.expires_at > 0 && p.expires_at <= nowSec);
      const durSuffix = isExpired ? ' (expired)' : ((p.expires_at > 0 && p.created_at > 0 && p.expires_at > p.created_at) ? (' (' + fmtDurationShort(p.expires_at - p.created_at) + ')') : '');
      const dates = fmtTs(p.created_at) + ' → ' + fmtTs(p.expires_at) + durSuffix;
      const reissueBtn = (d.canIssue && !p.revoked && !p.expired) ? '<button class="sm" type="button" data-reissue-phone="' + esc(fp) + '" data-phone-label="' + esc(p.name || p.ip || fp.slice(0, 8)) + '">New QR</button>' : '';
      const renameBtn = '<button class="sm" type="button" data-rename-phone="' + esc(fp) + '" data-phone-name="' + esc(p.name || '') + '"' + (p.revoked ? ' disabled' : '') + '>Rename</button>';
      const killBtn = '<button class="sm danger" type="button" data-kill-phone="' + esc(fp) + '" data-phone-label="' + esc(p.name || p.ip || fp.slice(0, 8)) + '"' + (p.revoked ? ' disabled' : '') + '>Kill</button>';
      return '<tr class="' + (p.online ? 'active-row' : '') + '">' +
        '<td>' + esc(p.name || '—') + '</td>' +
        '<td class="mono">' + esc(p.ip || '—') + '</td>' +
        '<td>' + esc(issuer) + '</td>' +
        '<td>' + statusHtml + '</td>' +
        '<td class="mono">' + esc(dates) + '</td>' +
        '<td><div class="actions">' + reissueBtn + renameBtn + killBtn + '</div></td>' +
        '</tr>';
    }).join('');
  }

  async function refreshPhones() {
    if (!phonesEnabled || phonesPollInFlight) return;
    phonesPollInFlight = true;
    try {
      const d = await api('GET', '/api/phones');
      renderPhonesData(d);
    } catch (e) {
      toast('Phones load error: ' + e.message, 'err');
    } finally {
      phonesPollInFlight = false;
    }
  }

  function clearPhoneQr() {
    closePhoneQrZoomDialog();
    activePhoneQrFp = '';
    activePhoneQrIssuerFp = '';
    activePhoneQrRec = null;
    $('phoneQrBox').style.display = 'none';
    $('phoneQrImg').removeAttribute('src');
    $('phoneQrZoomImg').removeAttribute('src');
    $('phoneQrMeta').textContent = '';
    $('phoneQrZoomMeta').textContent = '';
    $('phoneQrText').textContent = '';
  }

  function openPhoneQrZoomDialog() {
    const src = $('phoneQrImg').getAttribute('src') || '';
    if (!src) return;
    $('phoneQrZoomImg').src = src;
    $('phoneQrZoomMeta').textContent = $('phoneQrMeta').textContent || '';
    const dlg = $('phoneQrZoomDialog');
    if (dlg.showModal) {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute('open', '');
    }
  }

  function closePhoneQrZoomDialog() {
    const dlg = $('phoneQrZoomDialog');
    if (!dlg) return;
    if (dlg.close) {
      if (dlg.open) dlg.close();
    } else {
      dlg.removeAttribute('open');
    }
  }

  function renderState(s) {
    renderHeader(s);
    renderExits(s);
    renderProtect(s);
    renderSplit(s);
    renderChannels(s);
    renderDirectHosts(s);
    renderPhonesSummary(s);
  }

  function renderAll(s) {
    state = s;
    renderState(s);
    $('stamp').textContent = 'updated ' + new Date().toLocaleTimeString();
  }

  async function refresh() {
    try {
      const s = await api('GET', '/api/state');
      renderAll(s);
    } catch (e) {
      $('stamp').textContent = 'error: ' + e.message;
    }
  }

  $('vpnToggleBtn').onclick = async () => {
    if (!state) return;
    const nextOn = !(state.exitClient && state.exitClient.defaultEnabled);
    const payload = { defaultEnabled: nextOn };
    let submittedProtect = false;
    if (nextOn && protectDirty) {
      payload.alwaysOn = $('optAlwaysOn').checked;
      payload.killswitch = $('optKillswitch').checked;
      payload.blockIPv6 = $('optBlockIPv6').checked;
      payload.manageDNS = $('optManageDNS').checked;
      payload.dnsServers = splitList($('optDNS').value);
      payload.bypassCIDRs = splitList($('optBypass').value);
      submittedProtect = true;
    }
    try {
      const s = await api('POST', '/api/vpn', payload);
      if (submittedProtect) protectDirty = false;
      renderAll(s);
      if (nextOn) {
        toast('VPN enabled', 'ok');
      } else if (s.killswitch) {
        toast('VPN disabled — Killswitch stays active until turned off explicitly', 'warn');
      } else {
        toast('VPN disabled', 'ok');
      }
    } catch (e) { toast(e.message, 'err'); }
  };

  $('ksToggleBtn').onclick = async () => {
    if (!state) return;
    const nextKS = !state.killswitch;
    try {
      const s = await api('POST', '/api/vpn', { killswitch: nextKS });
      if (protectDirty) {
        $('optKillswitch').checked = !!s.killswitch;
      }
      renderAll(s);
      toast(nextKS ? 'Killswitch enabled' : 'Killswitch disabled', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('extIpBtn').onclick = async () => {
    const btn = $('extIpBtn');
    btn.disabled = true;
    $('extIpRes').textContent = 'Checking…';
    try {
      const r = await api('POST', '/api/external-ip', {});
      $('extIpRes').textContent = r.ip ? ('External IP: ' + r.ip + ' (' + r.elapsedMs + ' ms)') : ('Error: ' + (r.error || '?'));
    } catch (e) {
      $('extIpRes').textContent = 'Error: ' + e.message;
    } finally { btn.disabled = false; }
  };

  $('availExitsBody').onclick = async e => {
    const sel = e.target.getAttribute('data-sel');
    if (sel) {
      try {
        const s = await api('POST', '/api/exit/select', { exit: sel });
        queueDirty = false;
        renderAll(s);
        toast('Active exit: ' + sel, 'ok');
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
      toast('Active-Standby queue applied', 'ok');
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
      toast('Protection settings applied', 'ok');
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
      toast('Split route added', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };

  $('splitBody').onclick = async e => {
    const idx = e.target.getAttribute('data-del-split');
    if (idx == null || !state) return;
    const next = (state.splitRoutes || []).filter((_, i) => i !== +idx).map(r => ({ cidr: r.cidr, via: r.via || '', direct: !!r.direct, comment: r.comment || '' }));
    try {
      const s = await api('POST', '/api/split', { splitRoutes: next });
      renderAll(s);
      toast('Split route removed', 'ok');
    } catch (err) { toast(err.message, 'err'); }
  };

  function setTab(tName) {
    activeTab = tName;
    $('tabDirect').className = tName === 'direct' ? 'active' : '';
    $('tabRelayed').className = tName === 'relayed' ? 'active' : '';
    $('tabBypass').className = tName === 'bypass' ? 'active' : '';
    $('paneDirect').style.display = tName === 'direct' ? '' : 'none';
    $('paneRelayed').style.display = tName === 'relayed' ? '' : 'none';
    $('paneBypass').style.display = tName === 'bypass' ? '' : 'none';
  }
  $('tabDirect').onclick = () => setTab('direct');
  $('tabRelayed').onclick = () => setTab('relayed');
  $('tabBypass').onclick = () => setTab('bypass');

  $('phonesSyncBtn').onclick = async () => {
    const btn = $('phonesSyncBtn');
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/sync', {});
      await refreshPhones();
      toast('Phone registry sync requested', 'ok');
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      btn.disabled = false;
    }
  };

  function openPhoneNameDialog(mode, fp, currentName) {
    phoneDialogSeq++;
    phoneDialogBusy = false;
    phoneDialogState = { mode, fp: fp || '' };
    const dlg = $('phoneNameDialog');
    const inp = $('phoneNameDialogInput');
    const errEl = $('phoneNameDialogErr');
    const cancelBtn = $('phoneNameCancelBtn');
    const submitBtn = $('phoneNameSubmitBtn');
    cancelBtn.disabled = false;
    submitBtn.disabled = false;
    errEl.textContent = '';
    errEl.style.display = 'none';
    if (mode === 'rename') {
      $('phoneNameDialogTitle').textContent = 'Rename Phone';
      $('phoneNameDialogSub').textContent = 'Enter a new display name for this phone.';
      $('phoneNameSubmitBtn').textContent = 'Save name';
      inp.value = currentName || '';
    } else {
      $('phoneNameDialogTitle').textContent = 'Authorize Phone';
      $('phoneNameDialogSub').textContent = 'Enter a display name for this phone certificate.';
      $('phoneNameSubmitBtn').textContent = 'Authorize';
      inp.value = '';
    }
    if (dlg.showModal) {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute('open', '');
    }
    inp.focus();
    if (mode === 'rename' && inp.value) inp.select();
  }

  function closePhoneNameDialog() {
    if (phoneDialogBusy) return;
    const dlg = $('phoneNameDialog');
    phoneDialogState = null;
    if (dlg.close) {
      if (dlg.open) dlg.close();
    } else {
      dlg.removeAttribute('open');
    }
  }

  $('phoneNameCancelBtn').onclick = () => {
    if (!phoneDialogBusy) closePhoneNameDialog();
  };
  $('phoneNameDialog').addEventListener('cancel', e => {
    if (phoneDialogBusy) {
      e.preventDefault();
      return;
    }
    phoneDialogState = null;
  });
  $('phoneNameDialogInput').oninput = () => {
    $('phoneNameDialogErr').style.display = 'none';
  };

  $('issuePhoneBtn').onclick = () => openPhoneNameDialog('issue', '', '');

  $('renamePhoneQrBtn').onclick = () => {
    if (!activePhoneQrFp) return;
    const curName = activePhoneQrRec ? (activePhoneQrRec.n || activePhoneQrRec.name || '') : '';
    openPhoneNameDialog('rename', activePhoneQrFp, curName);
  };

  $('phoneNameForm').onsubmit = async e => {
    e.preventDefault();
    if (!phoneDialogState || phoneDialogBusy) return;
    const inp = $('phoneNameDialogInput');
    const errEl = $('phoneNameDialogErr');
    const cancelBtn = $('phoneNameCancelBtn');
    const submitBtn = $('phoneNameSubmitBtn');
    const name = inp.value.trim();
    if (!name) {
      errEl.textContent = 'Phone name is required.';
      errEl.style.display = 'block';
      inp.focus();
      return;
    }
    phoneDialogBusy = true;
    const seq = ++phoneDialogSeq;
    cancelBtn.disabled = true;
    submitBtn.disabled = true;
    errEl.style.display = 'none';
    const mode = phoneDialogState.mode;
    const fp = phoneDialogState.fp;
    try {
      if (mode === 'rename') {
        const res = await api('POST', '/api/phones/rename', { fingerprint: fp, name });
        if (seq !== phoneDialogSeq) return;
        const rec = res.phone || {};
        if (activePhoneQrFp && activePhoneQrFp === fp) {
          activePhoneQrRec = Object.assign({}, activePhoneQrRec || {}, rec);
          renderPhoneQrMeta(activePhoneQrRec);
        }
        phoneDialogBusy = false;
        cancelBtn.disabled = false;
        submitBtn.disabled = false;
        closePhoneNameDialog();
        toast('Phone renamed: ' + (rec.n || name), 'ok');
        await refreshPhones();
      } else {
        const res = await api('POST', '/api/phones/issue', { name });
        if (seq !== phoneDialogSeq) return;
        const rec = res.phone || {};
        activePhoneQrRec = rec;
        activePhoneQrFp = rec.fp || '';
        activePhoneQrIssuerFp = rec.ifp || '';
        $('phoneQrImg').src = res.qrPngDataUrl || '';
        renderPhoneQrMeta(activePhoneQrRec);
        $('phoneQrText').textContent = res.qrText || '';
        $('phoneQrBox').style.display = 'flex';
        phoneDialogBusy = false;
        cancelBtn.disabled = false;
        submitBtn.disabled = false;
        closePhoneNameDialog();
        toast('Phone authorized: ' + (rec.n || rec.ip || ''), 'ok');
        await refreshPhones();
      }
    } catch (err) {
      if (seq !== phoneDialogSeq) return;
      errEl.textContent = err.message;
      errEl.style.display = 'block';
      inp.focus();
    } finally {
      if (seq === phoneDialogSeq) {
        phoneDialogBusy = false;
        cancelBtn.disabled = false;
        submitBtn.disabled = false;
      }
    }
  };

  $('hidePhoneQrBtn').onclick = clearPhoneQr;
  $('enlargePhoneQrBtn').onclick = openPhoneQrZoomDialog;
  $('phoneQrImg').onclick = openPhoneQrZoomDialog;
  $('phoneQrImg').onkeydown = e => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      openPhoneQrZoomDialog();
    }
  };
  $('phoneQrZoomCloseBtn').onclick = closePhoneQrZoomDialog;
  $('phoneQrZoomDialog').addEventListener('click', e => {
    if (e.target === $('phoneQrZoomDialog')) closePhoneQrZoomDialog();
  });

  async function copyTextToClipboard(txt, okMsg) {
    if (!txt) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(txt);
      } else {
        const ta = document.createElement('textarea');
        ta.value = txt;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      toast(okMsg, 'ok');
    } catch (e) {
      toast('Copy failed: ' + e.message, 'err');
    }
  }

  $('copyPhoneQrBtn').onclick = () => copyTextToClipboard($('phoneQrText').textContent, 'Bootstrap payload copied');

  $('copyPhoneLinkBtn').onclick = () => {
    const qrText = $('phoneQrText').textContent.trim();
    if (!qrText) return;
    copyTextToClipboard('dabula://import?p=' + encodeURIComponent(qrText), 'dabula:// link copied');
  };

  let inspectedDesktopPayload = '';

  $('desktopImportInput').oninput = () => {
    inspectedDesktopPayload = '';
    $('desktopImportPreview').style.display = 'none';
    $('desktopImportSaved').style.display = 'none';
    $('desktopImportErr').style.display = 'none';
  };

  $('desktopImportInspectBtn').onclick = async () => {
    const raw = $('desktopImportInput').value.trim();
    const errEl = $('desktopImportErr');
    errEl.style.display = 'none';
    $('desktopImportSaved').style.display = 'none';
    if (!raw) {
      errEl.textContent = 'Paste a dabula1: payload or dabula:// link first.';
      errEl.style.display = 'block';
      return;
    }
    const btn = $('desktopImportInspectBtn');
    btn.disabled = true;
    try {
      const res = await api('POST', '/api/desktop/import/inspect', { payload: raw });
      inspectedDesktopPayload = raw;
      const lhs = (res.lighthouses || []).map(l => (l.vpn_ip || '') + ((l.endpoints && l.endpoints.length) ? ' [' + l.endpoints.join(', ') + ']' : '')).join('; ') || 'none';
      const exits = (res.exits || []).map(x => (x.name ? x.name + ' (' + x.vpn_ip + ')' : x.vpn_ip)).join(', ') || 'none';
      const relays = (res.relays || []).join(', ') || 'none';
      $('desktopImportSummary').textContent =
        'Name: ' + (res.name || '') +
        '\nVPN IP: ' + (res.cidr || res.vpn_ip || '') +
        '\nCert Expires: ' + (res.cert_not_after || '') +
        '\nLighthouses: ' + lhs +
        '\nExits: ' + exits +
        '\nRelays: ' + relays;
      $('desktopImportYaml').textContent = res.config_yaml || '';
      if (!$('desktopImportName').value.trim() && res.name) {
        $('desktopImportName').value = res.name;
      }
      $('desktopImportPreview').style.display = 'flex';
      toast('Profile inspected (not saved yet)', 'ok');
    } catch (e) {
      inspectedDesktopPayload = '';
      $('desktopImportPreview').style.display = 'none';
      errEl.textContent = e.message;
      errEl.style.display = 'block';
    } finally {
      btn.disabled = false;
    }
  };

  $('desktopImportConfirmBtn').onclick = async () => {
    const raw = inspectedDesktopPayload || $('desktopImportInput').value.trim();
    const errEl = $('desktopImportErr');
    errEl.style.display = 'none';
    if (!raw) return;
    const btn = $('desktopImportConfirmBtn');
    btn.disabled = true;
    try {
      const res = await api('POST', '/api/desktop/import/save', {
        payload: raw,
        name: $('desktopImportName').value.trim(),
        confirm: true,
      });
      const savedEl = $('desktopImportSaved');
      savedEl.textContent = 'Saved: ' + (res.saved_path || '') + '\nLaunch: ' + (res.launch_command || '');
      savedEl.style.display = 'block';
      toast('Desktop config saved: ' + (res.name || ''), 'ok');
    } catch (e) {
      errEl.textContent = e.message;
      errEl.style.display = 'block';
    } finally {
      btn.disabled = false;
    }
  };

  $('phonesBody').onclick = async e => {
    const reissueBtn = e.target.closest('button[data-reissue-phone]');
    if (reissueBtn) {
      const fp = reissueBtn.getAttribute('data-reissue-phone') || '';
      const label = reissueBtn.getAttribute('data-phone-label') || fp;
      if (!fp || reissueBtn.disabled || !window.confirm('Issue a new QR for "' + label + '" with the same IP & name and revoke the old QR?')) return;
      reissueBtn.disabled = true;
      try {
        const res = await api('POST', '/api/phones/reissue', { fingerprint: fp });
        const rec = res.phone || {};
        activePhoneQrRec = rec;
        activePhoneQrFp = rec.fp || '';
        activePhoneQrIssuerFp = rec.ifp || '';
        $('phoneQrImg').src = res.qrPngDataUrl || '';
        renderPhoneQrMeta(activePhoneQrRec);
        $('phoneQrText').textContent = res.qrText || '';
        $('phoneQrBox').style.display = 'flex';
        toast('New QR issued: ' + (rec.n || rec.ip || label), 'ok');
        await refreshPhones();
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        reissueBtn.disabled = false;
      }
      return;
    }
    const renameBtn = e.target.closest('button[data-rename-phone]');
    if (renameBtn) {
      const fp = renameBtn.getAttribute('data-rename-phone') || '';
      const curName = renameBtn.getAttribute('data-phone-name') || '';
      if (fp) openPhoneNameDialog('rename', fp, curName);
      return;
    }
    const btn = e.target.closest('button[data-kill-phone]');
    if (!btn) return;
    const fp = btn.getAttribute('data-kill-phone');
    const label = btn.getAttribute('data-phone-label') || fp;
    if (!fp || !window.confirm('Revoke phone "' + label + '" immediately?')) return;
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/revoke', { scope: 'phone', target: fp });
      if (activePhoneQrFp && activePhoneQrFp === fp) {
        clearPhoneQr();
      }
      toast('Phone revoked: ' + label, 'ok');
      await refreshPhones();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, 'err');
    }
  };

  $('phoneIssuersBar').onclick = async e => {
    const btn = e.target.closest('button[data-kill-issuer]');
    if (!btn) return;
    const fp = btn.getAttribute('data-kill-issuer');
    const label = btn.getAttribute('data-issuer-label') || fp;
    if (!fp || !window.confirm('Kill ALL phones issued by "' + label + '"?')) return;
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/revoke', { scope: 'issuer', target: fp });
      if (activePhoneQrIssuerFp && activePhoneQrIssuerFp === fp) {
        clearPhoneQr();
      }
      toast('Issuer revoked: ' + label, 'warn');
      await refreshPhones();
    } catch (err) {
      btn.disabled = false;
      toast(err.message, 'err');
    }
  };

  $('killAllPhonesBtn').onclick = async () => {
    if (!window.confirm('Kill ALL authorized phones across the mesh?')) return;
    const btn = $('killAllPhonesBtn');
    btn.disabled = true;
    try {
      await api('POST', '/api/phones/revoke', { scope: 'all' });
      clearPhoneQr();
      toast('All phones revoked', 'warn');
      await refreshPhones();
    } catch (e) {
      toast(e.message, 'err');
    } finally {
      btn.disabled = false;
    }
  };

  refresh();
  setInterval(refresh, 3000);
  setInterval(() => { if (phonesEnabled) refreshPhones(); }, 5000);
})();
</script>
</body>
</html>
`
