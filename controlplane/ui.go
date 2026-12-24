package controlplane

import (
	"html"
	"net/http"
	"strings"
)

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", uiContentSecurityPol)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	metaToken := ""
	if isLoopbackRequest(r) {
		metaToken = s.adminToken
	}

	page := strings.Replace(uiHTMLTemplate, "__DABULA_ADMIN_TOKEN__", html.EscapeString(metaToken), 1)
	_, _ = w.Write([]byte(page))
}

const uiHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="dabula-admin-token" content="__DABULA_ADMIN_TOKEN__">
<title>Dabula Control Plane</title>
<style>
:root {
  --bg: #0b1118;
  --bg-elev: #111923;
  --bg-card: #15202e;
  --bg-input: #0e1620;
  --border: #243346;
  --border-hi: #36506e;
  --text: #e2e8f0;
  --text-dim: #94a3b8;
  --accent: #38bdf8;
  --accent-bg: rgba(56, 189, 248, 0.14);
  --ok: #22c55e;
  --ok-bg: rgba(34, 197, 94, 0.14);
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.15);
  --err: #ef4444;
  --err-bg: rgba(239, 68, 68, 0.15);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html, body {
  margin: 0; padding: 0; height: 100%;
  background: var(--bg); color: var(--text);
  font-family: var(--sans); font-size: 13px; line-height: 1.45;
}
button, input, select, textarea {
  font-family: inherit; font-size: 12.5px; color: var(--text);
  background: var(--bg-input); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px 9px;
}
input:focus, select:focus, textarea:focus {
  outline: none; border-color: var(--accent);
}
button {
  cursor: pointer; background: var(--bg-card); border-color: var(--border-hi);
  font-weight: 500; transition: background 0.12s, border-color 0.12s;
}
button:hover { background: #1d2c3f; border-color: var(--accent); }
button.primary {
  background: #0284c7; border-color: #38bdf8; color: #f8fafc;
}
button.primary:hover { background: #0369a1; }
button.danger {
  background: rgba(239, 68, 68, 0.18); border-color: rgba(239, 68, 68, 0.55); color: #fecaca;
}
button.danger:hover { background: rgba(239, 68, 68, 0.3); }
button.sm { padding: 4px 8px; font-size: 11.5px; }
code, pre, .mono { font-family: var(--mono); }

.app-shell { display: flex; flex-direction: column; min-height: 100vh; }
.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; padding: 10px 18px;
  background: var(--bg-elev); border-bottom: 1px solid var(--border);
}
.brand-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.brand-title { font-weight: 700; font-size: 15px; letter-spacing: 0.02em; color: #f8fafc; }
.pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--border); background: var(--bg-card); color: var(--text-dim);
}
.pill.ok { color: #86efac; background: var(--ok-bg); border-color: rgba(34, 197, 94, 0.4); }
.pill.warn { color: #fde68a; background: var(--warn-bg); border-color: rgba(245, 158, 11, 0.4); }
.pill.err { color: #fca5a5; background: var(--err-bg); border-color: rgba(239, 68, 68, 0.4); }
.pill.accent { color: #7dd3fc; background: var(--accent-bg); border-color: rgba(56, 189, 248, 0.4); }

.top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.token-banner {
  display: none; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 10px 18px; background: rgba(245, 158, 11, 0.12);
  border-bottom: 1px solid rgba(245, 158, 11, 0.38);
}
.token-banner.visible { display: flex; }

.tabs {
  display: flex; gap: 4px; padding: 0 18px;
  background: var(--bg-elev); border-bottom: 1px solid var(--border);
  overflow-x: auto;
}
.tab-btn {
  background: transparent; border: none; border-bottom: 2px solid transparent;
  border-radius: 0; padding: 10px 14px; color: var(--text-dim); font-weight: 600;
}
.tab-btn:hover { background: rgba(255, 255, 255, 0.03); color: var(--text); }
.tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }

.main-wrap { flex: 1; padding: 16px 18px; max-width: 1680px; width: 100%; margin: 0 auto; }
.tab-panel { display: none; }
.tab-panel.active { display: block; }

.card {
  background: var(--bg-elev); border: 1px solid var(--border);
  border-radius: 8px; padding: 14px; min-width: 0;
}
.card-title {
  margin: 0 0 10px 0; font-size: 13.5px; font-weight: 700;
  color: #f1f5f9; display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
}
.grid-2 { display: grid; grid-template-columns: 1fr 380px; gap: 14px; }
.grid-2-yaml { display: grid; grid-template-columns: 1.25fr 1fr; gap: 16px; }
.grid-2 > *, .grid-2-yaml > * { min-width: 0; }
@media (max-width: 1060px) { .grid-2, .grid-2-yaml { grid-template-columns: 1fr; } }
.grid-policies { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px; }
.dr-row {
  display: grid; grid-template-columns: minmax(0, 1.3fr) auto minmax(0, 1fr) minmax(0, 1fr) auto;
  gap: 6px; align-items: center; margin-bottom: 6px;
}
.dr-row input, .dr-row select { min-width: 0; width: 100%; }
@media (max-width: 600px) { .dr-row { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); } }

.topo-canvas-wrap {
  position: relative; background: radial-gradient(circle at 50% 45%, #122031 0%, #0b1118 75%);
  border: 1px solid var(--border); border-radius: 8px; overflow: hidden;
}
svg#topo-svg { width: 100%; height: auto; aspect-ratio: 900 / 540; max-height: 560px; min-height: 260px; display: block; }
.legend {
  display: flex; flex-wrap: wrap; gap: 10px; padding: 8px 12px;
  border-top: 1px solid var(--border); background: var(--bg-elev); font-size: 11.5px; color: var(--text-dim);
}
.legend-item { display: inline-flex; align-items: center; gap: 5px; }
.dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; }

table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td {
  text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border);
  vertical-align: middle;
}
th { color: var(--text-dim); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.04em; }
tr:hover td { background: rgba(255, 255, 255, 0.02); }
.table-wrap { overflow-x: auto; }

.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
.field { display: flex; flex-direction: column; gap: 4px; }
.field label { font-size: 11.5px; color: var(--text-dim); font-weight: 600; }
.checks-row { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 6px; }
.check-lbl { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; cursor: pointer; }
.check-lbl input { width: auto; }

.yaml-editor {
  width: 100%; min-height: 460px; font-family: var(--mono); font-size: 12px;
  line-height: 1.5; tab-size: 2; resize: vertical;
}
.diff-box {
  font-family: var(--mono); font-size: 11.5px; line-height: 1.45;
  background: var(--bg-input); border: 1px solid var(--border); border-radius: 6px;
  padding: 8px; overflow-x: auto; max-height: 360px; overflow-y: auto;
}
.diff-line { white-space: pre; padding: 0 4px; }
.diff-add { background: rgba(34, 197, 94, 0.16); color: #86efac; }
.diff-del { background: rgba(239, 68, 68, 0.16); color: #fca5a5; }
.diff-hdr { color: #7dd3fc; font-weight: 600; }

.drawer {
  margin-top: 14px; border: 1px solid var(--border-hi);
  background: var(--bg-card); border-radius: 8px; padding: 14px;
}
.kv-list { display: grid; grid-template-columns: 125px 1fr; gap: 6px 10px; font-size: 12px; }
.kv-k { color: var(--text-dim); }
.kv-v { word-break: break-word; }

.modal-backdrop {
  position: fixed; inset: 0; background: rgba(5, 8, 13, 0.78);
  display: none; align-items: center; justify-content: center; padding: 20px; z-index: 50;
}
.modal-backdrop.open { display: flex; }
.modal-box {
  width: min(920px, 100%); max-height: 88vh; display: flex; flex-direction: column;
  background: var(--bg-elev); border: 1px solid var(--border-hi); border-radius: 10px; padding: 16px;
}
.modal-pre {
  flex: 1; overflow: auto; background: var(--bg-input); border: 1px solid var(--border);
  border-radius: 6px; padding: 12px; font-family: var(--mono); font-size: 12px; white-space: pre;
}
.toast-area { margin-bottom: 12px; }
.alert {
  padding: 9px 12px; border-radius: 6px; border: 1px solid var(--border);
  background: var(--bg-card); margin-bottom: 8px; font-size: 12.5px;
}
.alert.err { background: var(--err-bg); border-color: rgba(239, 68, 68, 0.5); color: #fecaca; }
.alert.ok { background: var(--ok-bg); border-color: rgba(34, 197, 94, 0.5); color: #bbf7d0; }
.alert.warn { background: var(--warn-bg); border-color: rgba(245, 158, 11, 0.5); color: #fde68a; }
.row-flex { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.spacer { flex: 1; }
.muted { color: var(--text-dim); }
</style>
</head>
<body>
<div class="app-shell">
  <header class="topbar">
    <div class="brand-row">
      <span class="brand-title">Dabula Control Plane</span>
      <span id="hdr-network" class="pill accent">network: -</span>
      <span id="hdr-rev" class="pill">rev #0</span>
      <span id="hdr-online" class="pill">0 / 0 online</span>
      <span id="hdr-draft" class="pill ok">Synced</span>
    </div>
    <div class="top-actions">
      <button id="btn-refresh" type="button">Refresh</button>
      <button id="btn-quick-publish" type="button" class="primary">Validate &amp; Publish</button>
      <button id="btn-clear-token" type="button" class="sm" style="display:none;">Clear Token</button>
    </div>
  </header>

  <div id="token-banner" class="token-banner">
    <strong>Admin Token Required:</strong>
    <input id="token-input" type="password" placeholder="Paste X-Dabula-Admin-Token" style="min-width:260px;">
    <button id="btn-save-token" type="button" class="primary sm">Authenticate</button>
    <span id="token-msg" class="muted"></span>
  </div>

  <nav class="tabs" role="tablist">
    <button class="tab-btn active" data-tab="topology" type="button">1. Topology &amp; Fleet</button>
    <button class="tab-btn" data-tab="nodes" type="button">2. Nodes &amp; Profiles</button>
    <button class="tab-btn" data-tab="policies" type="button">3. Groups, Domains &amp; Policies</button>
    <button class="tab-btn" data-tab="yaml" type="button">4. Raw YAML, Diff &amp; History</button>
  </nav>

  <main class="main-wrap">
    <div id="toast-area" class="toast-area"></div>

    <!-- TAB 1: TOPOLOGY & FLEET -->
    <section id="tab-topology" class="tab-panel active">
      <div class="grid-2">
        <div class="card" style="padding:0; overflow:hidden;">
          <div style="padding:10px 14px; border-bottom:1px solid var(--border); display:flex; align-items:center; justify-content:space-between; gap:8px;">
            <strong>Mesh Graph</strong>
            <span class="muted" style="font-size:11.5px;">Solid: relay_chains &middot; Dashed: pair_mtu &middot; Dotted: explicit relays</span>
          </div>
          <div class="topo-canvas-wrap">
            <svg id="topo-svg" viewBox="0 0 900 540"></svg>
          </div>
          <div id="topo-legend" class="legend"></div>
        </div>

        <div class="card">
          <h3 class="card-title">
            <span>Node Inspector</span>
            <span id="insp-badge" class="pill">Select a node</span>
          </h3>
          <div id="inspector-body" class="muted">Click any node in the graph to inspect telemetry, certificate expiry, force rotation, or view compiled Nebula YAML.</div>
        </div>
      </div>

      <div class="card" style="margin-top:14px;">
        <h3 class="card-title"><span>Live Fleet Telemetry</span><span id="fleet-count" class="muted"></span></h3>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Node</th><th>VPN IP</th><th>Role</th><th>DC</th><th>Status</th><th>Rev</th><th>Binary</th><th>Cert Expires</th><th>Rollback / Flags</th><th>Actions</th>
              </tr>
            </thead>
            <tbody id="fleet-tbody"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 2: NODES & PROFILES -->
    <section id="tab-nodes" class="tab-panel">
      <div class="card">
        <div class="card-title">
          <div class="row-flex">
            <span>Nodes</span>
            <input id="node-search" type="search" placeholder="Search id, name, IP, role, dc, group..." style="min-width:250px;">
          </div>
          <button id="btn-add-node" type="button" class="primary sm">+ Add Node</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>Name</th><th>VPN IP</th><th>Role</th><th>Profiles</th><th>DC</th><th>Flags</th><th>Actions</th></tr>
            </thead>
            <tbody id="nodes-tbody"></tbody>
          </table>
        </div>

        <div id="node-drawer" class="drawer" style="display:none;">
          <h3 class="card-title">
            <span id="node-drawer-title">Edit Node</span>
            <div class="row-flex">
              <button id="btn-node-preview-yaml" type="button" class="sm">Preview Compiled YAML</button>
              <button id="btn-node-delete" type="button" class="danger sm">Delete Node</button>
              <button id="btn-node-close" type="button" class="sm">Close</button>
            </div>
          </h3>
          <div class="form-grid">
            <div class="field"><label>ID *</label><input id="nf-id" type="text"></div>
            <div class="field"><label>Name *</label><input id="nf-name" type="text"></div>
            <div class="field"><label>VPN IP *</label><input id="nf-vpn-ip" type="text" placeholder="10.100.0.10"></div>
            <div class="field">
              <label>Role</label>
              <select id="nf-role">
                <option value="">(from profile)</option>
                <option value="lighthouse">lighthouse</option>
                <option value="front">front</option>
                <option value="relay">relay</option>
                <option value="exit">exit</option>
                <option value="server">server</option>
                <option value="desktop">desktop</option>
                <option value="phone">phone</option>
                <option value="container">container</option>
                <option value="worker">worker</option>
              </select>
            </div>
            <div class="field"><label>Profiles (comma-separated)</label><input id="nf-profiles" type="text" placeholder="server, base"></div>
            <div class="field"><label>DC</label><input id="nf-dc" type="text" placeholder="dc1"></div>
            <div class="field"><label>Groups (comma-separated)</label><input id="nf-groups" type="text" placeholder="servers, admins"></div>
            <div class="field"><label>Platform</label><input id="nf-platform" type="text" placeholder="linux/amd64"></div>
            <div class="field"><label>Public Endpoints (comma-separated)</label><input id="nf-pub-eps" type="text" placeholder="203.0.113.10:4242"></div>
            <div class="field"><label>LAN Endpoints (comma-separated)</label><input id="nf-lan-eps" type="text" placeholder="192.0.2.10:4242"></div>
            <div class="field"><label>NoDirect CIDRs (comma-separated)</label><input id="nf-nodirect" type="text" placeholder="192.168.0.0/16"></div>
            <div class="field">
              <label>Exit NAT Mode</label>
              <select id="nf-exit-nat">
                <option value="">(none)</option>
                <option value="internet">internet</option>
                <option value="lan">lan</option>
              </select>
            </div>
            <div class="field"><label>Egress Proxy Port</label><input id="nf-egress-port" type="number" min="0" max="65535" placeholder="4289"></div>
            <div class="field"><label>Proxy Router</label><input id="nf-proxy-router" type="text" placeholder="dc-egress"></div>
            <div class="field"><label>Exit Group (exit_client)</label><input id="nf-exit-group" type="text" placeholder="eu-exits"></div>
            <div class="field"><label>Firewall Policies (comma-separated)</label><input id="nf-fw-policies" type="text" placeholder="base-mesh"></div>
            <div class="field"><label>Cert Subnets (comma-separated)</label><input id="nf-cert-subnets" type="text" placeholder="0.0.0.0/0"></div>
          </div>

          <div class="checks-row">
            <label class="check-lbl"><input id="nf-am-lh" type="checkbox"> am_lighthouse</label>
            <label class="check-lbl"><input id="nf-am-relay" type="checkbox"> am_relay</label>
            <label class="check-lbl"><input id="nf-low-mtu" type="checkbox"> low_mtu</label>
            <label class="check-lbl"><input id="nf-hide-priv" type="checkbox"> hide_private</label>
            <label class="check-lbl"><input id="nf-phone-issuer" type="checkbox"> phone_issuer</label>
            <label class="check-lbl"><input id="nf-offline" type="checkbox"> offline</label>
            <label class="check-lbl"><input id="nf-revoked" type="checkbox"> revoked</label>
          </div>

          <div style="margin-top:12px;">
            <div class="row-flex" style="margin-bottom:6px;">
              <strong style="font-size:12px;">Multi-Uplink Listeners</strong>
              <button id="btn-add-uplink" type="button" class="sm">+ Add Uplink</button>
            </div>
            <div id="uplinks-container"></div>
          </div>

          <div class="row-flex" style="margin-top:12px;">
            <button id="btn-save-node" type="button" class="primary">Save Node to Draft</button>
          </div>
        </div>
      </div>
    </section>

    <!-- TAB 3: GROUPS, DOMAINS & POLICIES -->
    <section id="tab-policies" class="tab-panel">
      <div class="grid-policies">
        <div class="card">
          <h3 class="card-title"><span>Exit Groups</span><button id="btn-add-eg" type="button" class="sm">+ Add</button></h3>
          <div id="eg-editor"></div>
        </div>
        <div class="card">
          <h3 class="card-title"><span>Domain Routes</span><button id="btn-add-dr" type="button" class="sm">+ Add</button></h3>
          <div id="dr-editor"></div>
        </div>
        <div class="card">
          <h3 class="card-title"><span>Firewall Policies</span><button id="btn-add-fw" type="button" class="sm">+ Add</button></h3>
          <div id="fw-editor"></div>
        </div>
        <div class="card">
          <h3 class="card-title"><span>Pair MTU</span><button id="btn-add-pmtu" type="button" class="sm">+ Add</button></h3>
          <div id="pmtu-editor"></div>
        </div>
        <div class="card">
          <h3 class="card-title"><span>Relay Chains</span><button id="btn-add-chain" type="button" class="sm">+ Add</button></h3>
          <div id="chain-editor"></div>
        </div>
        <div class="card">
          <h3 class="card-title"><span>Proxy Routers</span><button id="btn-add-pr" type="button" class="sm">+ Add</button></h3>
          <div id="pr-editor"></div>
        </div>
        <div class="card">
          <h3 class="card-title"><span>Profiles</span><button id="btn-add-prof" type="button" class="sm">+ Add</button></h3>
          <div id="prof-editor"></div>
        </div>
      </div>
    </section>

    <!-- TAB 4: RAW YAML, DIFF & HISTORY -->
    <section id="tab-yaml" class="tab-panel">
      <div class="grid-2-yaml">
        <div class="card">
          <div class="card-title">
            <span>topology.yaml</span>
            <div class="row-flex">
              <label class="sm" style="cursor:pointer; border:1px solid var(--border-hi); border-radius:6px; padding:4px 8px; background:var(--bg-card);">
                Upload .yaml <input id="file-upload-yaml" type="file" accept=".yaml,.yml,text/yaml" style="display:none;">
              </label>
              <button id="btn-download-yaml" type="button" class="sm">Download .yaml</button>
              <button id="btn-sync-from-yaml" type="button" class="sm">Sync YAML to Visual</button>
              <button id="btn-preview-diff" type="button" class="sm">Preview Diff</button>
              <button id="btn-publish-yaml" type="button" class="primary sm">Validate &amp; Publish</button>
            </div>
          </div>
          <textarea id="raw-yaml-editor" class="yaml-editor" spellcheck="false"></textarea>
        </div>

        <div style="display:flex; flex-direction:column; gap:14px;">
          <div class="card">
            <h3 class="card-title"><span>Diff Preview</span><span id="diff-rev-badge" class="pill">-</span></h3>
            <div id="diff-output" class="muted">Click "Preview Diff" to inspect validation errors, affected nodes, and per-node compiled YAML line diffs before publishing.</div>
          </div>
          <div class="card">
            <h3 class="card-title"><span>Revision History</span><button id="btn-reload-history" type="button" class="sm">Reload</button></h3>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Rev</th><th>Updated</th><th>Size</th><th>Actions</th></tr></thead>
                <tbody id="history-tbody"></tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </section>
  </main>
</div>

<div id="modal-backdrop" class="modal-backdrop">
  <div class="modal-box">
    <div class="card-title">
      <span id="modal-title">Compiled YAML</span>
      <div class="row-flex">
        <button id="btn-modal-copy" type="button" class="sm">Copy</button>
        <button id="btn-modal-close" type="button" class="sm">Close</button>
      </div>
    </div>
    <pre id="modal-pre" class="modal-pre"></pre>
  </div>
</div>

<script>
(function() {
  "use strict";

  var ROLE_COLORS = {
    lighthouse: "#38bdf8",
    front: "#818cf8",
    relay: "#c084fc",
    exit: "#f59e0b",
    server: "#22c55e",
    desktop: "#14b8a6",
    phone: "#ec4899",
    container: "#60a5fa",
    worker: "#a3e635",
    offline: "#64748b"
  };

  var state = {
    rev: 0,
    topology: null,
    draft: null,
    rawYAML: "",
    yamlDirty: false,
    draftDirty: false,
    fleet: [],
    history: [],
    selectedNodeId: null,
    editingNodeIdx: -1,
    activeTab: "topology"
  };

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function(k) {
        if (k === "className") { node.className = attrs[k]; }
        else if (k === "textContent") { node.textContent = attrs[k]; }
        else if (k === "value") { node.value = attrs[k]; }
        else if (k === "checked") { node.checked = !!attrs[k]; }
        else if (k === "selected") { node.selected = !!attrs[k]; }
        else if (k.slice(0, 2) === "on" && typeof attrs[k] === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), attrs[k]);
        } else {
          node.setAttribute(k, attrs[k]);
        }
      });
    }
    if (children !== undefined && children !== null) {
      var list = Array.isArray(children) ? children : [children];
      list.forEach(function(ch) {
        if (ch === null || ch === undefined) { return; }
        if (typeof ch === "string" || typeof ch === "number") {
          node.appendChild(document.createTextNode(String(ch)));
        } else {
          node.appendChild(ch);
        }
      });
    }
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      Object.keys(attrs).forEach(function(k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    return node;
  }

  function getAdminToken() {
    var meta = document.querySelector('meta[name="dabula-admin-token"]');
    var embedded = meta ? (meta.getAttribute("content") || "").trim() : "";
    if (embedded) { return embedded; }
    return (sessionStorage.getItem("dabula_admin_token") || "").trim();
  }

  function hasEmbeddedToken() {
    var meta = document.querySelector('meta[name="dabula-admin-token"]');
    return !!(meta && (meta.getAttribute("content") || "").trim());
  }

  function updateTokenBanner(msg) {
    var banner = document.getElementById("token-banner");
    var clearBtn = document.getElementById("btn-clear-token");
    var msgEl = document.getElementById("token-msg");
    var tok = getAdminToken();
    clearBtn.style.display = (!hasEmbeddedToken() && tok) ? "inline-block" : "none";
    if (!tok || msg) {
      banner.classList.add("visible");
      msgEl.textContent = msg || (hasEmbeddedToken() ? "" : "Mesh access requires admin token (stored in sessionStorage only).");
    } else {
      banner.classList.remove("visible");
      msgEl.textContent = "";
    }
  }

  function showToast(kind, text) {
    var area = document.getElementById("toast-area");
    var box = el("div", { className: "alert " + kind }, [
      el("span", { textContent: text }),
      el("button", {
        type: "button",
        className: "sm",
        style: "float:right;",
        textContent: "x",
        onclick: function() { box.remove(); }
      })
    ]);
    area.replaceChildren(box);
  }

  function apiFetch(path, opts) {
    opts = opts || {};
    var headers = Object.assign({}, opts.headers || {});
    var tok = getAdminToken();
    if (tok) { headers["X-Dabula-Admin-Token"] = tok; }
    if (opts.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    return fetch(path, {
      method: opts.method || "GET",
      headers: headers,
      body: opts.body
    }).then(function(resp) {
      return resp.text().then(function(txt) {
        var data = null;
        try { data = txt ? JSON.parse(txt) : null; } catch (_e) { data = { error: txt }; }
        if (resp.status === 401) {
          updateTokenBanner("Invalid or missing admin token (HTTP 401).");
        }
        if (!resp.ok) {
          var errMsg = (data && data.error) ? data.error : ("HTTP " + resp.status);
          var err = new Error(errMsg);
          err.status = resp.status;
          err.data = data;
          throw err;
        }
        return data;
      });
    });
  }

  function cloneObj(o) { return JSON.parse(JSON.stringify(o)); }

  function yamlScalar(v) {
    if (v === null || v === undefined) { return "null"; }
    if (typeof v === "boolean" || typeof v === "number") { return String(v); }
    var s = String(v);
    if (s === "" || /[:#\n\r\t{}[\],&*!|>'\"%@\x60]|^\s|\s$|^(true|false|null|yes|no|on|off)$/i.test(s) || /^[0-9.-]+$/.test(s)) {
      return JSON.stringify(s);
    }
    return s;
  }

  function toYAML(val, indent) {
    indent = indent || 0;
    var pad = "  ".repeat(indent);
    if (val === null || val === undefined) { return "null"; }
    if (typeof val !== "object") { return yamlScalar(val); }
    if (Array.isArray(val)) {
      if (val.length === 0) { return "[]"; }
      return val.map(function(item) {
        if (item !== null && typeof item === "object") {
          var inner = toYAML(item, indent + 1);
          if (inner === "{}" || inner === "[]") {
            return pad + "- " + inner;
          }
          if (Array.isArray(item)) {
            return pad + "-\n" + inner;
          }
          var lines = inner.split("\n");
          if (lines.length > 0 && lines[0].slice(0, (indent + 1) * 2) === "  ".repeat(indent + 1)) {
            lines[0] = pad + "- " + lines[0].slice((indent + 1) * 2);
            return lines.join("\n");
          }
          return pad + "- " + inner;
        }
        return pad + "- " + yamlScalar(item);
      }).join("\n");
    }
    var keys = Object.keys(val).filter(function(k) {
      var v = val[k];
      return v !== undefined && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0);
    });
    if (keys.length === 0) { return "{}"; }
    return keys.map(function(k) {
      var v = val[k];
      var keyStr = yamlScalar(k);
      if (v !== null && typeof v === "object") {
        var rendered = toYAML(v, indent + 1);
        if (rendered === "{}" || rendered === "[]") {
          return pad + keyStr + ": " + rendered;
        }
        return pad + keyStr + ":\n" + rendered;
      }
      return pad + keyStr + ": " + yamlScalar(v);
    }).join("\n");
  }

  function syncDraftToYAML() {
    if (!state.draft) { return; }
    state.rawYAML = toYAML(state.draft, 0) + "\n";
    state.yamlDirty = false;
    state.draftDirty = true;
    document.getElementById("raw-yaml-editor").value = state.rawYAML;
    updateHeader();
  }

  function updateHeader() {
    var net = (state.draft && state.draft.network) ? state.draft.network : {};
    document.getElementById("hdr-network").textContent = "network: " + (net.name || "-") + (net.cidr ? " (" + net.cidr + ")" : "");
    document.getElementById("hdr-rev").textContent = "rev #" + state.rev;
    var activeNodes = state.fleet.filter(function(n) { return n.active; });
    var onlineCount = activeNodes.filter(function(n) { return n.online; }).length;
    var onlineEl = document.getElementById("hdr-online");
    onlineEl.textContent = onlineCount + " / " + activeNodes.length + " online";
    onlineEl.className = "pill " + (onlineCount === activeNodes.length && activeNodes.length > 0 ? "ok" : "warn");

    var draftEl = document.getElementById("hdr-draft");
    if (state.draftDirty || state.yamlDirty) {
      draftEl.textContent = "Draft Modified";
      draftEl.className = "pill warn";
    } else {
      draftEl.textContent = "Synced";
      draftEl.className = "pill ok";
    }
  }

  function resolveNodeRole(n) {
    if (!n) { return "server"; }
    if (n.offline || n.revoked) { return "offline"; }
    if (n.role) { return n.role; }
    var profNames = [];
    if (n.profile) { profNames.push(n.profile); }
    if (Array.isArray(n.profiles)) { profNames = profNames.concat(n.profiles); }
    var role = "server";
    var profiles = (state.draft && state.draft.profiles) ? state.draft.profiles : {};
    profNames.forEach(function(p) {
      if (profiles[p] && profiles[p].role) { role = profiles[p].role; }
    });
    return role;
  }

  function renderGraph() {
    var svg = document.getElementById("topo-svg");
    var legend = document.getElementById("topo-legend");
    svg.replaceChildren();
    legend.replaceChildren();

    Object.keys(ROLE_COLORS).forEach(function(role) {
      legend.appendChild(el("span", { className: "legend-item" }, [
        el("span", { className: "dot", style: "background:" + ROLE_COLORS[role] }),
        role
      ]));
    });

    if (!state.draft || !Array.isArray(state.draft.nodes) || state.draft.nodes.length === 0) {
      var emptyTxt = svgEl("text", { x: 450, y: 270, "text-anchor": "middle", fill: "#94a3b8", "font-size": 14 });
      emptyTxt.textContent = "No nodes in topology";
      svg.appendChild(emptyTxt);
      return;
    }

    var fleetMap = {};
    state.fleet.forEach(function(f) { fleetMap[f.node_id] = f; });

    var ringOrder = { lighthouse: 0, front: 1, relay: 1, exit: 2, server: 2, container: 2, worker: 2, desktop: 3, phone: 3, offline: 4 };
    var rings = [[], [], [], [], []];
    state.draft.nodes.forEach(function(n) {
      var r = resolveNodeRole(n);
      var idx = ringOrder[r] !== undefined ? ringOrder[r] : 2;
      rings[idx].push(n);
    });

    var pos = {};
    var cx = 450, cy = 260;
    var radii = [0, 125, 205, 285, 330];
    var phaseOffsets = [0, 0.45, -0.35, 0.25, 0];
    rings.forEach(function(group, rIdx) {
      if (group.length === 0) { return; }
      if (rIdx === 0 && group.length === 1) {
        pos[group[0].id] = { x: cx, y: cy };
        return;
      }
      if (rIdx === 4) {
        var span = Math.min(680, Math.max(160, (group.length - 1) * 120));
        group.forEach(function(n, i) {
          var x = group.length === 1 ? cx : (cx - span / 2 + (span * i) / (group.length - 1));
          pos[n.id] = { x: x, y: 486 };
        });
        return;
      }
      var rx = rIdx === 0 ? 85 : radii[rIdx] * 1.25;
      var ry = rIdx === 0 ? 55 : radii[rIdx] * 0.68;
      var phase = phaseOffsets[rIdx] || 0;
      group.forEach(function(n, i) {
        var ang = (Math.PI * 2 * i) / group.length + phase;
        pos[n.id] = { x: cx + rx * Math.cos(ang), y: cy + ry * Math.sin(ang) };
      });
    });

    // Deterministic separation pass so circles and labels never overlap.
    var nodeIDs = Object.keys(pos);
    var minDist = 92;
    for (var iter = 0; iter < 28; iter++) {
      for (var i = 0; i < nodeIDs.length; i++) {
        for (var j = i + 1; j < nodeIDs.length; j++) {
          var a = pos[nodeIDs[i]], b = pos[nodeIDs[j]];
          var dx = b.x - a.x, dy = b.y - a.y;
          var dist = Math.hypot(dx, dy);
          if (dist < 0.01) { dx = (i + 1) * 1.7; dy = (j + 1) * 1.3; dist = Math.hypot(dx, dy); }
          if (dist < minDist) {
            var push = (minDist - dist) * 0.5;
            var ux = dx / dist, uy = dy / dist;
            a.x -= ux * push; a.y -= uy * push;
            b.x += ux * push; b.y += uy * push;
          }
        }
      }
      nodeIDs.forEach(function(id) {
        pos[id].x = Math.max(60, Math.min(840, pos[id].x));
        pos[id].y = Math.max(46, Math.min(494, pos[id].y));
      });
    }

    var edgeGroup = svgEl("g", {});
    svg.appendChild(edgeGroup);

    (state.draft.relay_chains || []).forEach(function(chain) {
      for (var i = 0; i < chain.length - 1; i++) {
        var a = pos[chain[i]], b = pos[chain[i + 1]];
        if (a && b) {
          edgeGroup.appendChild(svgEl("line", {
            x1: a.x, y1: a.y, x2: b.x, y2: b.y,
            stroke: "#c084fc", "stroke-width": 2, "stroke-opacity": 0.75
          }));
        }
      }
    });

    (state.draft.pair_mtu || []).forEach(function(pm) {
      if (!pm.nodes || pm.nodes.length !== 2) { return; }
      var a = pos[pm.nodes[0]], b = pos[pm.nodes[1]];
      if (a && b) {
        edgeGroup.appendChild(svgEl("line", {
          x1: a.x, y1: a.y, x2: b.x, y2: b.y,
          stroke: "#f59e0b", "stroke-width": 1.6, "stroke-dasharray": "6,4", "stroke-opacity": 0.8
        }));
      }
    });

    state.draft.nodes.forEach(function(n) {
      (n.relays || []).forEach(function(ref) {
        var target = state.draft.nodes.find(function(x) { return x.id === ref || x.vpn_ip === ref; });
        if (target && pos[n.id] && pos[target.id]) {
          edgeGroup.appendChild(svgEl("line", {
            x1: pos[n.id].x, y1: pos[n.id].y, x2: pos[target.id].x, y2: pos[target.id].y,
            stroke: "#38bdf8", "stroke-width": 1.3, "stroke-dasharray": "2,4", "stroke-opacity": 0.65
          }));
        }
      });
    });

    var nodeGroup = svgEl("g", {});
    svg.appendChild(nodeGroup);

    state.draft.nodes.forEach(function(n) {
      var p = pos[n.id];
      if (!p) { return; }
      var role = resolveNodeRole(n);
      var fill = ROLE_COLORS[role] || ROLE_COLORS.server;
      var fl = fleetMap[n.id];
      var ringColor = "#64748b";
      if (n.revoked || (fl && fl.rollback_reason)) { ringColor = "#ef4444"; }
      else if (fl && fl.online) { ringColor = "#22c55e"; }
      else if (fl && fl.last_seen) { ringColor = "#f59e0b"; }

      var g = svgEl("g", { transform: "translate(" + p.x.toFixed(1) + "," + p.y.toFixed(1) + ")", style: "cursor:pointer;" });
      g.addEventListener("click", function() {
        state.selectedNodeId = n.id;
        renderInspector();
        renderGraph();
      });

      var isSel = state.selectedNodeId === n.id;
      g.appendChild(svgEl("circle", {
        r: isSel ? 23 : 19, fill: "none", stroke: ringColor, "stroke-width": isSel ? 3.5 : 2.5
      }));
      g.appendChild(svgEl("circle", {
        r: 14, fill: fill, "fill-opacity": n.offline || n.revoked ? 0.35 : 0.92,
        stroke: isSel ? "#ffffff" : "#0b1118", "stroke-width": isSel ? 2 : 1.5
      }));

      var lbl = svgEl("text", {
        y: 32, "text-anchor": "middle", fill: "#e2e8f0", "font-size": 11, "font-weight": 600
      });
      lbl.textContent = n.id;
      g.appendChild(lbl);

      if (fl && fl.rev > 0) {
        var rBadge = svgEl("text", {
          y: -22, "text-anchor": "middle", fill: fl.rev === state.rev ? "#86efac" : "#fde68a",
          "font-size": 10, "font-family": "monospace"
        });
        rBadge.textContent = "r" + fl.rev;
        g.appendChild(rBadge);
      }
      nodeGroup.appendChild(g);
    });
  }

  function renderInspector() {
    var body = document.getElementById("inspector-body");
    var badge = document.getElementById("insp-badge");
    if (!state.selectedNodeId || !state.draft) {
      badge.textContent = "Select a node";
      badge.className = "pill";
      body.textContent = "Click any node in the graph to inspect telemetry, certificate expiry, force rotation, or view compiled Nebula YAML.";
      return;
    }
    var idx = state.draft.nodes.findIndex(function(n) { return n.id === state.selectedNodeId; });
    if (idx < 0) {
      badge.textContent = "Not found";
      body.textContent = "Node not present in draft.";
      return;
    }
    var n = state.draft.nodes[idx];
    var fl = state.fleet.find(function(x) { return x.node_id === n.id; }) || {};
    var role = resolveNodeRole(n);
    badge.textContent = role;
    badge.className = "pill " + (fl.online ? "ok" : (n.revoked || fl.rollback_reason ? "err" : "warn"));

    var rows = [
      ["ID", n.id],
      ["Name", n.name],
      ["VPN IP", n.vpn_ip],
      ["DC / Platform", (n.dc || fl.dc || "-") + " / " + (n.platform || "-")],
      ["Groups", (n.groups || []).join(", ") || "-"],
      ["Online", fl.online ? "Yes" : "No"],
      ["Reported Rev", (fl.rev || 0) + " / target " + state.rev],
      ["Binary", fl.binary_version || "-"],
      ["Cert Expires", fl.cert_not_after ? new Date(fl.cert_not_after).toISOString() : "-"],
      ["Force Rotate", fl.force_rotate ? "Pending" : "No"],
      ["Rollback", fl.rollback_reason || "-"]
    ];
    var kv = el("div", { className: "kv-list" });
    rows.forEach(function(pair) {
      kv.appendChild(el("div", { className: "kv-k", textContent: pair[0] }));
      kv.appendChild(el("div", { className: "kv-v mono", textContent: pair[1] }));
    });
    var actions = el("div", { className: "row-flex", style: "margin-top:12px;" }, [
      el("button", {
        type: "button", className: "sm", textContent: "View Compiled YAML",
        onclick: function() { openCompiledModal(n.id); }
      }),
      el("button", {
        type: "button", className: "sm", textContent: "Force Rotate Cert",
        onclick: function() { forceRotateNode(n.id); }
      }),
      el("button", {
        type: "button", className: "sm primary", textContent: "Edit Node",
        onclick: function() { switchTab("nodes"); openNodeDrawer(idx); }
      })
    ]);
    body.replaceChildren(kv, actions);
  }

  function renderFleetTable() {
    var tbody = document.getElementById("fleet-tbody");
    tbody.replaceChildren();
    document.getElementById("fleet-count").textContent = state.fleet.length + " nodes";
    state.fleet.forEach(function(f) {
      var statusPill = el("span", {
        className: "pill " + (f.revoked ? "err" : (f.offline ? "" : (f.online ? "ok" : "warn"))),
        textContent: f.revoked ? "revoked" : (f.offline ? "offline" : (f.online ? "online" : "stale"))
      });
      var flags = [];
      if (f.force_rotate) { flags.push("force_rotate"); }
      if (f.rollback_reason) { flags.push("rollback: " + f.rollback_reason); }

      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono", textContent: f.node_id }),
        el("td", { className: "mono", textContent: f.vpn_ip }),
        el("td", { textContent: f.role || "-" }),
        el("td", { textContent: f.dc || "-" }),
        el("td", {}, statusPill),
        el("td", { className: "mono", textContent: f.rev + " / " + f.target_rev }),
        el("td", { className: "mono", textContent: f.binary_version || "-" }),
        el("td", { className: "mono", textContent: f.cert_not_after ? f.cert_not_after.slice(0, 10) : "-" }),
        el("td", {}, f.rollback_reason ? el("span", { className: "pill err", textContent: flags.join(" | ") }) : el("span", { className: "muted", textContent: flags.join(" | ") || "-" })),
        el("td", {}, el("div", { className: "row-flex" }, [
          el("button", { type: "button", className: "sm", textContent: "YAML", onclick: function() { openCompiledModal(f.node_id); } }),
          el("button", { type: "button", className: "sm", textContent: "Rotate", onclick: function() { forceRotateNode(f.node_id); } })
        ]))
      ]));
    });
  }

  function renderNodesTable() {
    var q = (document.getElementById("node-search").value || "").trim().toLowerCase();
    var tbody = document.getElementById("nodes-tbody");
    tbody.replaceChildren();
    if (!state.draft || !Array.isArray(state.draft.nodes)) { return; }

    state.draft.nodes.forEach(function(n, idx) {
      var profs = [];
      if (n.profile) { profs.push(n.profile); }
      if (Array.isArray(n.profiles)) { profs = profs.concat(n.profiles); }
      var hay = [n.id, n.name, n.vpn_ip, resolveNodeRole(n), n.dc || "", profs.join(" "), (n.groups || []).join(" ")].join(" ").toLowerCase();
      if (q && hay.indexOf(q) < 0) { return; }

      var flags = [];
      if (n.am_lighthouse) { flags.push("lh"); }
      if (n.am_relay) { flags.push("relay"); }
      if (n.low_mtu) { flags.push("low_mtu"); }
      if (n.offline) { flags.push("offline"); }
      if (n.revoked) { flags.push("revoked"); }
      if (n.exit_nat && n.exit_nat.mode) { flags.push("nat:" + n.exit_nat.mode); }

      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono", textContent: n.id }),
        el("td", { textContent: n.name }),
        el("td", { className: "mono", textContent: n.vpn_ip }),
        el("td", { textContent: resolveNodeRole(n) }),
        el("td", { className: "mono", textContent: profs.join(", ") || "-" }),
        el("td", { textContent: n.dc || "-" }),
        el("td", { className: "mono", textContent: flags.join(", ") || "-" }),
        el("td", {}, el("button", {
          type: "button", className: "sm", textContent: "Edit",
          onclick: function() { openNodeDrawer(idx); }
        }))
      ]));
    });
  }

  function addUplinkRow(u) {
    u = u || { name: "", host: "", port: 4242, mark: "" };
    var wrap = document.getElementById("uplinks-container");
    var row = el("div", { className: "row-flex uplink-row", style: "margin-bottom:6px;" }, [
      el("input", { type: "text", placeholder: "name", className: "ul-name", value: u.name || "", style: "width:110px;" }),
      el("input", { type: "text", placeholder: "host (0.0.0.0)", className: "ul-host", value: u.host || "", style: "width:140px;" }),
      el("input", { type: "number", placeholder: "port", className: "ul-port", value: u.port || "", style: "width:90px;" }),
      el("input", { type: "text", placeholder: "mark (0x11)", className: "ul-mark", value: u.mark || "", style: "width:110px;" }),
      el("button", { type: "button", className: "danger sm", textContent: "Remove", onclick: function() { row.remove(); } })
    ]);
    wrap.appendChild(row);
  }

  function splitCSV(s) {
    return (s || "").split(",").map(function(x) { return x.trim(); }).filter(Boolean);
  }

  function openNodeDrawer(idx) {
    state.editingNodeIdx = idx;
    var drawer = document.getElementById("node-drawer");
    drawer.style.display = "block";
    var n = idx >= 0 ? state.draft.nodes[idx] : { id: "", name: "", vpn_ip: "" };
    document.getElementById("node-drawer-title").textContent = idx >= 0 ? ("Edit Node: " + n.id) : "Add New Node";

    var profs = [];
    if (n.profile) { profs.push(n.profile); }
    if (Array.isArray(n.profiles)) { profs = profs.concat(n.profiles); }

    document.getElementById("nf-id").value = n.id || "";
    document.getElementById("nf-name").value = n.name || "";
    document.getElementById("nf-vpn-ip").value = n.vpn_ip || "";
    document.getElementById("nf-role").value = n.role || "";
    document.getElementById("nf-profiles").value = profs.join(", ");
    document.getElementById("nf-dc").value = n.dc || "";
    document.getElementById("nf-groups").value = (n.groups || []).join(", ");
    document.getElementById("nf-platform").value = n.platform || "";
    document.getElementById("nf-pub-eps").value = (n.public_endpoints || []).join(", ");
    document.getElementById("nf-lan-eps").value = (n.lan_endpoints || []).join(", ");
    document.getElementById("nf-nodirect").value = (n.nodirect_cidrs || []).join(", ");
    document.getElementById("nf-exit-nat").value = (n.exit_nat && n.exit_nat.mode) || "";
    document.getElementById("nf-egress-port").value = (n.egress_proxy && n.egress_proxy.port) || "";
    document.getElementById("nf-proxy-router").value = n.proxy_router || "";
    document.getElementById("nf-exit-group").value = (n.exit_client && n.exit_client.exit_group) || "";
    document.getElementById("nf-fw-policies").value = (n.firewall_policies || []).join(", ");
    document.getElementById("nf-cert-subnets").value = (n.cert_subnets || []).join(", ");

    document.getElementById("nf-am-lh").checked = !!n.am_lighthouse;
    document.getElementById("nf-am-relay").checked = !!n.am_relay;
    document.getElementById("nf-low-mtu").checked = !!n.low_mtu;
    document.getElementById("nf-hide-priv").checked = !!n.hide_private;
    document.getElementById("nf-phone-issuer").checked = !!n.phone_issuer;
    document.getElementById("nf-offline").checked = !!n.offline;
    document.getElementById("nf-revoked").checked = !!n.revoked;

    var ulWrap = document.getElementById("uplinks-container");
    ulWrap.replaceChildren();
    (n.uplinks || []).forEach(addUplinkRow);
  }

  function saveNodeDrawer() {
    if (!state.draft) { return; }
    var id = document.getElementById("nf-id").value.trim();
    var name = document.getElementById("nf-name").value.trim();
    var vpnIP = document.getElementById("nf-vpn-ip").value.trim();
    if (!id || !name || !vpnIP) {
      showToast("err", "Node ID, Name, and VPN IP are required.");
      return;
    }

    var base = state.editingNodeIdx >= 0 ? cloneObj(state.draft.nodes[state.editingNodeIdx]) : {};
    base.id = id;
    base.name = name;
    base.vpn_ip = vpnIP;

    var role = document.getElementById("nf-role").value;
    if (role) { base.role = role; } else { delete base.role; }

    var profs = splitCSV(document.getElementById("nf-profiles").value);
    delete base.profile;
    delete base.profiles;
    if (profs.length === 1) { base.profile = profs[0]; }
    else if (profs.length > 1) { base.profiles = profs; }

    var setOptStr = function(k, val) { if (val) { base[k] = val; } else { delete base[k]; } };
    var setOptArr = function(k, arr) { if (arr.length > 0) { base[k] = arr; } else { delete base[k]; } };
    var setOptBool = function(k, checked, target) {
      if (checked) { target[k] = true; }
      else if (target[k] === false) { target[k] = false; }
      else { delete target[k]; }
    };

    setOptStr("dc", document.getElementById("nf-dc").value.trim());
    setOptStr("platform", document.getElementById("nf-platform").value.trim());
    setOptStr("proxy_router", document.getElementById("nf-proxy-router").value.trim());
    setOptArr("groups", splitCSV(document.getElementById("nf-groups").value));
    setOptArr("public_endpoints", splitCSV(document.getElementById("nf-pub-eps").value));
    setOptArr("lan_endpoints", splitCSV(document.getElementById("nf-lan-eps").value));
    setOptArr("nodirect_cidrs", splitCSV(document.getElementById("nf-nodirect").value));
    setOptArr("firewall_policies", splitCSV(document.getElementById("nf-fw-policies").value));
    setOptArr("cert_subnets", splitCSV(document.getElementById("nf-cert-subnets").value));

    setOptBool("am_lighthouse", document.getElementById("nf-am-lh").checked, base);
    setOptBool("am_relay", document.getElementById("nf-am-relay").checked, base);
    setOptBool("low_mtu", document.getElementById("nf-low-mtu").checked, base);
    setOptBool("hide_private", document.getElementById("nf-hide-priv").checked, base);
    setOptBool("phone_issuer", document.getElementById("nf-phone-issuer").checked, base);
    if (document.getElementById("nf-offline").checked) { base.offline = true; } else { delete base.offline; }
    if (document.getElementById("nf-revoked").checked) { base.revoked = true; } else { delete base.revoked; }

    var natMode = document.getElementById("nf-exit-nat").value;
    if (natMode) {
      base.exit_nat = base.exit_nat || {};
      base.exit_nat.mode = natMode;
    } else if (base.exit_nat) {
      delete base.exit_nat.mode;
      if (Object.keys(base.exit_nat).length === 0) { delete base.exit_nat; }
    }

    var egPortRaw = document.getElementById("nf-egress-port").value.trim();
    var egPort = parseInt(egPortRaw, 10);
    if (egPort > 0) {
      base.egress_proxy = base.egress_proxy || {};
      base.egress_proxy.enabled = true;
      base.egress_proxy.port = egPort;
    } else if (egPortRaw === "0") {
      base.egress_proxy = base.egress_proxy || {};
      base.egress_proxy.enabled = true;
      delete base.egress_proxy.port;
    } else if (base.egress_proxy && base.egress_proxy.enabled === true && !egPortRaw) {
      delete base.egress_proxy.port;
    } else {
      delete base.egress_proxy;
    }

    var egName = document.getElementById("nf-exit-group").value.trim();
    if (egName) {
      base.exit_client = base.exit_client || {};
      base.exit_client.exit_group = egName;
    } else if (base.exit_client) {
      delete base.exit_client.exit_group;
      if (Object.keys(base.exit_client).length === 0) { delete base.exit_client; }
    }

    var uplinks = [];
    document.querySelectorAll("#uplinks-container .uplink-row").forEach(function(row) {
      var uName = row.querySelector(".ul-name").value.trim();
      var uHost = row.querySelector(".ul-host").value.trim();
      var uPort = parseInt(row.querySelector(".ul-port").value, 10);
      var uMark = row.querySelector(".ul-mark").value.trim();
      if (uName) {
        var ul = { name: uName };
        if (uHost) { ul.host = uHost; }
        if (uPort > 0) { ul.port = uPort; }
        if (uMark) { ul.mark = uMark; }
        uplinks.push(ul);
      }
    });
    setOptArr("uplinks", uplinks);

    if (state.editingNodeIdx >= 0) {
      state.draft.nodes[state.editingNodeIdx] = base;
    } else {
      state.draft.nodes.push(base);
      state.editingNodeIdx = state.draft.nodes.length - 1;
    }
    syncDraftToYAML();
    renderAll();
    showToast("ok", "Saved node " + id + " to draft. Click Validate & Publish to apply.");
  }

  function renderPoliciesTab() {
    if (!state.draft) { return; }

    var egWrap = document.getElementById("eg-editor");
    egWrap.replaceChildren();
    var egs = state.draft.exit_groups || {};
    Object.keys(egs).sort().forEach(function(name) {
      var g = egs[name];
      var row = el("div", { className: "drawer", style: "margin-top:8px; padding:10px;" }, [
        el("div", { className: "row-flex" }, [
          el("strong", { className: "mono", textContent: name }),
          el("span", { className: "spacer" }),
          el("button", { type: "button", className: "danger sm", textContent: "Delete", onclick: function() {
            delete state.draft.exit_groups[name]; syncDraftToYAML(); renderPoliciesTab();
          }})
        ]),
        el("div", { className: "form-grid", style: "margin-top:6px;" }, [
          el("div", { className: "field" }, [
            el("label", { textContent: "Label" }),
            el("input", { type: "text", value: g.label || "", onchange: function(e) {
              g.label = e.target.value.trim(); syncDraftToYAML();
            }})
          ]),
          el("div", { className: "field" }, [
            el("label", { textContent: "Exits (comma-separated)" }),
            el("input", { type: "text", value: (g.exits || []).join(", "), onchange: function(e) {
              g.exits = splitCSV(e.target.value); syncDraftToYAML();
            }})
          ])
        ])
      ]);
      egWrap.appendChild(row);
    });

    var drWrap = document.getElementById("dr-editor");
    drWrap.replaceChildren();
    (state.draft.domain_routes || []).forEach(function(dr, i) {
      drWrap.appendChild(el("div", { className: "dr-row" }, [
        el("input", { type: "text", value: dr.pattern || "", placeholder: "pattern", onchange: function(e) {
          dr.pattern = e.target.value.trim(); syncDraftToYAML();
        }}),
        el("select", { onchange: function(e) { dr.action = e.target.value; syncDraftToYAML(); } }, [
          el("option", { value: "", textContent: "(route)", selected: !dr.action }),
          el("option", { value: "direct", textContent: "direct", selected: dr.action === "direct" })
        ]),
        el("input", { type: "text", value: dr.exit_group || "", placeholder: "exit_group", onchange: function(e) {
          dr.exit_group = e.target.value.trim(); syncDraftToYAML();
        }}),
        el("input", { type: "text", value: dr.exit_ip || "", placeholder: "exit_ip", onchange: function(e) {
          dr.exit_ip = e.target.value.trim(); syncDraftToYAML();
        }}),
        el("button", { type: "button", className: "danger sm", textContent: "x", onclick: function() {
          state.draft.domain_routes.splice(i, 1); syncDraftToYAML(); renderPoliciesTab();
        }})
      ]));
    });

    var fwWrap = document.getElementById("fw-editor");
    fwWrap.replaceChildren();
    var fws = state.draft.firewall_policies || {};
    Object.keys(fws).sort().forEach(function(name) {
      var fp = fws[name];
      var jsonArea = el("textarea", { className: "mono", style: "width:100%; min-height:95px; margin-top:6px;", value: JSON.stringify(fp, null, 2) });
      fwWrap.appendChild(el("div", { className: "drawer", style: "margin-top:8px; padding:10px;" }, [
        el("div", { className: "row-flex" }, [
          el("strong", { className: "mono", textContent: name }),
          el("span", { className: "spacer" }),
          el("button", { type: "button", className: "sm", textContent: "Apply", onclick: function() {
            try { state.draft.firewall_policies[name] = JSON.parse(jsonArea.value); syncDraftToYAML(); showToast("ok", "Updated policy " + name); }
            catch (err) { showToast("err", "Invalid JSON for " + name + ": " + err.message); }
          }}),
          el("button", { type: "button", className: "danger sm", textContent: "Delete", onclick: function() {
            delete state.draft.firewall_policies[name]; syncDraftToYAML(); renderPoliciesTab();
          }})
        ]),
        jsonArea
      ]));
    });

    var pmtuWrap = document.getElementById("pmtu-editor");
    pmtuWrap.replaceChildren();
    (state.draft.pair_mtu || []).forEach(function(pm, i) {
      pmtuWrap.appendChild(el("div", { className: "row-flex", style: "margin-bottom:6px;" }, [
        el("input", { type: "text", value: (pm.nodes && pm.nodes[0]) || "", placeholder: "node A", style: "width:110px;", onchange: function(e) {
          pm.nodes = [e.target.value.trim(), (pm.nodes && pm.nodes[1]) || ""]; syncDraftToYAML(); renderGraph();
        }}),
        el("input", { type: "text", value: (pm.nodes && pm.nodes[1]) || "", placeholder: "node B", style: "width:110px;", onchange: function(e) {
          pm.nodes = [(pm.nodes && pm.nodes[0]) || "", e.target.value.trim()]; syncDraftToYAML(); renderGraph();
        }}),
        el("input", { type: "number", value: pm.mtu || 1260, style: "width:85px;", onchange: function(e) {
          pm.mtu = parseInt(e.target.value, 10) || 1260; syncDraftToYAML();
        }}),
        el("button", { type: "button", className: "danger sm", textContent: "x", onclick: function() {
          state.draft.pair_mtu.splice(i, 1); syncDraftToYAML(); renderPoliciesTab(); renderGraph();
        }})
      ]));
    });

    var chWrap = document.getElementById("chain-editor");
    chWrap.replaceChildren();
    (state.draft.relay_chains || []).forEach(function(ch, i) {
      chWrap.appendChild(el("div", { className: "row-flex", style: "margin-bottom:6px;" }, [
        el("input", { type: "text", value: ch.join(", "), placeholder: "node1, node2", style: "flex:1;", onchange: function(e) {
          state.draft.relay_chains[i] = splitCSV(e.target.value); syncDraftToYAML(); renderGraph();
        }}),
        el("button", { type: "button", className: "danger sm", textContent: "x", onclick: function() {
          state.draft.relay_chains.splice(i, 1); syncDraftToYAML(); renderPoliciesTab(); renderGraph();
        }})
      ]));
    });

    var prWrap = document.getElementById("pr-editor");
    prWrap.replaceChildren();
    var prs = state.draft.proxy_routers || {};
    Object.keys(prs).sort().forEach(function(name) {
      var prArea = el("textarea", { className: "mono", style: "width:100%; min-height:110px; margin-top:6px;", value: JSON.stringify(prs[name], null, 2) });
      prWrap.appendChild(el("div", { className: "drawer", style: "margin-top:8px; padding:10px;" }, [
        el("div", { className: "row-flex" }, [
          el("strong", { className: "mono", textContent: name }),
          el("span", { className: "spacer" }),
          el("button", { type: "button", className: "sm", textContent: "Apply", onclick: function() {
            try { state.draft.proxy_routers[name] = JSON.parse(prArea.value); syncDraftToYAML(); showToast("ok", "Updated proxy_router " + name); }
            catch (err) { showToast("err", "Invalid JSON: " + err.message); }
          }}),
          el("button", { type: "button", className: "danger sm", textContent: "Delete", onclick: function() {
            delete state.draft.proxy_routers[name]; syncDraftToYAML(); renderPoliciesTab();
          }})
        ]),
        prArea
      ]));
    });

    var profWrap = document.getElementById("prof-editor");
    profWrap.replaceChildren();
    var profs = state.draft.profiles || {};
    Object.keys(profs).sort().forEach(function(name) {
      var profArea = el("textarea", { className: "mono", style: "width:100%; min-height:105px; margin-top:6px;", value: JSON.stringify(profs[name], null, 2) });
      profWrap.appendChild(el("div", { className: "drawer", style: "margin-top:8px; padding:10px;" }, [
        el("div", { className: "row-flex" }, [
          el("strong", { className: "mono", textContent: name }),
          el("span", { className: "spacer" }),
          el("button", { type: "button", className: "sm", textContent: "Apply", onclick: function() {
            try { state.draft.profiles[name] = JSON.parse(profArea.value); syncDraftToYAML(); renderAll(); showToast("ok", "Updated profile " + name); }
            catch (err) { showToast("err", "Invalid JSON: " + err.message); }
          }}),
          el("button", { type: "button", className: "danger sm", textContent: "Delete", onclick: function() {
            delete state.draft.profiles[name]; syncDraftToYAML(); renderAll();
          }})
        ]),
        profArea
      ]));
    });
  }

  function renderHistoryTable() {
    var tbody = document.getElementById("history-tbody");
    tbody.replaceChildren();
    state.history.slice().reverse().forEach(function(h) {
      tbody.appendChild(el("tr", {}, [
        el("td", { className: "mono", textContent: "#" + h.rev }),
        el("td", { className: "mono", textContent: h.mod_time ? h.mod_time.slice(0, 19).replace("T", " ") : "-" }),
        el("td", { className: "mono", textContent: h.size + " B" }),
        el("td", {}, el("div", { className: "row-flex" }, [
          el("button", { type: "button", className: "sm", textContent: "Load", onclick: function() { loadRevisionIntoDraft(h.rev); } }),
          el("button", { type: "button", className: "danger sm", textContent: "Rollback", onclick: function() { rollbackRevision(h.rev); } })
        ]))
      ]));
    });
  }

  function renderDiffResult(res) {
    var out = document.getElementById("diff-output");
    var badge = document.getElementById("diff-rev-badge");
    out.replaceChildren();
    if (!res) {
      badge.textContent = "-";
      badge.className = "pill";
      return;
    }
    if (!res.valid) {
      badge.textContent = "Invalid";
      badge.className = "pill err";
      (res.errors || ["Validation failed"]).forEach(function(msg) {
        out.appendChild(el("div", { className: "alert err", textContent: msg }));
      });
      return;
    }
    var diff = res.diff || {};
    badge.textContent = "rev " + (diff.from_rev || 0) + " -> " + (diff.to_rev || (state.rev + 1));
    badge.className = "pill ok";

    var affected = res.affected_nodes || [];
    out.appendChild(el("div", { className: "row-flex", style: "margin-bottom:8px;" }, [
      el("span", { className: "pill ok", textContent: "Valid" }),
      el("span", { className: "pill accent", textContent: "Affected nodes: " + (affected.length ? affected.join(", ") : "none") })
    ]));

    var flags = [];
    if (diff.network_changed) { flags.push("network"); }
    if (diff.defaults_changed) { flags.push("defaults"); }
    if (diff.added_nodes && diff.added_nodes.length) { flags.push("added: " + diff.added_nodes.join(",")); }
    if (diff.removed_nodes && diff.removed_nodes.length) { flags.push("removed: " + diff.removed_nodes.join(",")); }
    if (diff.changed_nodes && diff.changed_nodes.length) { flags.push("changed: " + diff.changed_nodes.join(",")); }
    if (diff.changed_profiles && diff.changed_profiles.length) { flags.push("profiles: " + diff.changed_profiles.join(",")); }
    if (diff.changed_exit_groups && diff.changed_exit_groups.length) { flags.push("exit_groups: " + diff.changed_exit_groups.join(",")); }
    if (diff.changed_firewall_policies && diff.changed_firewall_policies.length) { flags.push("firewall_policies: " + diff.changed_firewall_policies.join(",")); }
    if (diff.changed_proxy_routers && diff.changed_proxy_routers.length) { flags.push("proxy_routers: " + diff.changed_proxy_routers.join(",")); }
    if (diff.changed_domain_routes) { flags.push("domain_routes"); }
    if (diff.changed_pair_mtu) { flags.push("pair_mtu"); }
    if (diff.changed_relay_chains) { flags.push("relay_chains"); }
    if (flags.length) {
      out.appendChild(el("div", { className: "muted mono", style: "margin-bottom:8px; font-size:11.5px;", textContent: "Changed: " + flags.join(" | ") }));
    }

    var nodeDiffs = diff.node_yaml_diffs || {};
    Object.keys(nodeDiffs).sort().forEach(function(nodeID) {
      var box = el("div", { className: "diff-box", style: "margin-bottom:8px;" });
      nodeDiffs[nodeID].split("\n").forEach(function(line) {
        if (!line) { return; }
        var cls = "diff-line";
        if (line[0] === "+") { cls += " diff-add"; }
        else if (line[0] === "-") { cls += " diff-del"; }
        else if (line.slice(0, 2) === "@@") { cls += " diff-hdr"; }
        box.appendChild(el("div", { className: cls, textContent: line }));
      });
      out.appendChild(el("div", { style: "margin-bottom:8px;" }, [
        el("strong", { className: "mono", style: "font-size:12px;", textContent: nodeID }),
        box
      ]));
    });
  }

  function renderAll() {
    updateHeader();
    renderGraph();
    renderInspector();
    renderFleetTable();
    renderNodesTable();
    renderPoliciesTab();
    renderHistoryTable();
  }

  function loadAll() {
    updateTokenBanner();
    return Promise.all([
      apiFetch("/api/cp/topology").catch(function(err) {
        if (err.status === 404) { return null; }
        throw err;
      }),
      apiFetch("/api/cp/fleet"),
      apiFetch("/api/cp/history")
    ]).then(function(results) {
      var topoResp = results[0];
      var fleetResp = results[1];
      var histResp = results[2];

      if (topoResp) {
        state.rev = topoResp.rev || 0;
        state.topology = topoResp.topology;
        state.draft = cloneObj(topoResp.topology);
        state.rawYAML = topoResp.raw_yaml || "";
        state.yamlDirty = false;
        state.draftDirty = false;
        document.getElementById("raw-yaml-editor").value = state.rawYAML;
      } else {
        state.rev = 0;
        state.topology = null;
        state.draft = { version: 1, rev: 0, network: { name: "mesh", cidr: "10.100.0.0/24" }, nodes: [] };
        state.rawYAML = toYAML(state.draft, 0) + "\n";
        document.getElementById("raw-yaml-editor").value = state.rawYAML;
      }

      state.fleet = (fleetResp && fleetResp.nodes) || [];
      state.history = (histResp && histResp.revisions) || [];
      renderAll();
    }).catch(function(err) {
      if (err.status !== 401) {
        showToast("err", "Failed to load control plane data: " + err.message);
      }
    });
  }

  function buildSubmitPayload() {
    var yamlText = document.getElementById("raw-yaml-editor").value;
    if (state.yamlDirty || !state.draftDirty) {
      return { raw_yaml: yamlText };
    }
    return { topology: state.draft };
  }

  function previewDiff() {
    var payload = buildSubmitPayload();
    return apiFetch("/api/cp/topology/validate", {
      method: "POST",
      body: JSON.stringify(payload)
    }).then(function(res) {
      renderDiffResult(res);
      if (res.valid && res.topology && state.yamlDirty) {
        state.draft = res.topology;
        state.yamlDirty = false;
        state.draftDirty = true;
        renderAll();
      }
      return res;
    }).catch(function(err) {
      showToast("err", "Validation request failed: " + err.message);
    });
  }

  function publishTopology() {
    var payload = buildSubmitPayload();
    payload.expected_rev = state.rev;
    return apiFetch("/api/cp/topology", {
      method: "PUT",
      body: JSON.stringify(payload)
    }).then(function(res) {
      showToast("ok", "Published rev #" + res.rev + " (" + ((res.affected_nodes || []).length) + " affected nodes)");
      renderDiffResult({ valid: true, diff: res.diff, affected_nodes: res.affected_nodes });
      return loadAll();
    }).catch(function(err) {
      showToast("err", "Publish failed: " + err.message);
    });
  }

  function syncYAMLToVisual() {
    var yamlText = document.getElementById("raw-yaml-editor").value;
    apiFetch("/api/cp/topology/validate", {
      method: "POST",
      body: JSON.stringify({ raw_yaml: yamlText })
    }).then(function(res) {
      renderDiffResult(res);
      if (!res.valid || !res.topology) {
        showToast("err", "YAML has validation errors; see Diff Preview.");
        return;
      }
      state.draft = res.topology;
      state.yamlDirty = false;
      state.draftDirty = true;
      renderAll();
      showToast("ok", "Synced raw YAML into visual draft.");
    }).catch(function(err) {
      showToast("err", err.message);
    });
  }

  function loadRevisionIntoDraft(rev) {
    apiFetch("/api/cp/history/" + rev).then(function(res) {
      state.rawYAML = res.raw_yaml || "";
      state.draft = res.topology;
      state.yamlDirty = false;
      state.draftDirty = true;
      document.getElementById("raw-yaml-editor").value = state.rawYAML;
      renderAll();
      showToast("warn", "Loaded rev #" + rev + " into draft (not yet published).");
    }).catch(function(err) { showToast("err", err.message); });
  }

  function rollbackRevision(rev) {
    if (!window.confirm("Roll back active topology to historical rev #" + rev + "? This publishes a new monotonic revision.")) {
      return;
    }
    apiFetch("/api/cp/rollback/" + rev, { method: "POST" }).then(function(res) {
      showToast("ok", "Rolled back to rev #" + res.rolled_back_to + " as new rev #" + res.rev);
      return loadAll();
    }).catch(function(err) { showToast("err", "Rollback failed: " + err.message); });
  }

  function openCompiledModal(nodeID) {
    apiFetch("/api/cp/nodes/" + encodeURIComponent(nodeID) + "/compile").then(function(res) {
      document.getElementById("modal-title").textContent = "Compiled YAML: " + res.node_id + " (rev #" + res.rev + ")";
      document.getElementById("modal-pre").textContent = res.yaml || "";
      document.getElementById("modal-backdrop").classList.add("open");
    }).catch(function(err) { showToast("err", "Compile failed: " + err.message); });
  }

  function forceRotateNode(nodeID) {
    apiFetch("/api/cp/nodes/" + encodeURIComponent(nodeID) + "/force-rotate", { method: "POST" }).then(function() {
      showToast("ok", "Scheduled forced cert rotation for " + nodeID);
      return loadAll();
    }).catch(function(err) { showToast("err", "Force rotate failed: " + err.message); });
  }

  function switchTab(name) {
    state.activeTab = name;
    document.querySelectorAll(".tab-btn").forEach(function(b) {
      b.classList.toggle("active", b.getAttribute("data-tab") === name);
    });
    document.querySelectorAll(".tab-panel").forEach(function(p) {
      p.classList.toggle("active", p.id === "tab-" + name);
    });
  }

  document.querySelectorAll(".tab-btn").forEach(function(btn) {
    btn.addEventListener("click", function() { switchTab(btn.getAttribute("data-tab")); });
  });

  document.getElementById("btn-refresh").addEventListener("click", loadAll);
  document.getElementById("btn-quick-publish").addEventListener("click", publishTopology);
  document.getElementById("btn-publish-yaml").addEventListener("click", publishTopology);
  document.getElementById("btn-preview-diff").addEventListener("click", previewDiff);
  document.getElementById("btn-sync-from-yaml").addEventListener("click", syncYAMLToVisual);
  document.getElementById("btn-reload-history").addEventListener("click", loadAll);

  document.getElementById("btn-save-token").addEventListener("click", function() {
    var val = document.getElementById("token-input").value.trim();
    if (!val) { return; }
    sessionStorage.setItem("dabula_admin_token", val);
    document.getElementById("token-input").value = "";
    loadAll();
  });
  document.getElementById("btn-clear-token").addEventListener("click", function() {
    sessionStorage.removeItem("dabula_admin_token");
    updateTokenBanner("Admin token cleared.");
  });

  document.getElementById("node-search").addEventListener("input", renderNodesTable);
  document.getElementById("btn-add-node").addEventListener("click", function() { openNodeDrawer(-1); });
  document.getElementById("btn-add-uplink").addEventListener("click", function() { addUplinkRow(); });
  document.getElementById("btn-save-node").addEventListener("click", saveNodeDrawer);
  document.getElementById("btn-node-close").addEventListener("click", function() {
    document.getElementById("node-drawer").style.display = "none";
  });
  document.getElementById("btn-node-delete").addEventListener("click", function() {
    if (state.editingNodeIdx < 0 || !state.draft) { return; }
    var removed = state.draft.nodes.splice(state.editingNodeIdx, 1);
    document.getElementById("node-drawer").style.display = "none";
    syncDraftToYAML();
    renderAll();
    if (removed[0]) { showToast("warn", "Removed " + removed[0].id + " from draft."); }
  });
  document.getElementById("btn-node-preview-yaml").addEventListener("click", function() {
    var id = document.getElementById("nf-id").value.trim();
    if (id) { openCompiledModal(id); }
  });

  document.getElementById("raw-yaml-editor").addEventListener("input", function(e) {
    state.rawYAML = e.target.value;
    state.yamlDirty = true;
    updateHeader();
  });

  document.getElementById("file-upload-yaml").addEventListener("change", function(e) {
    var file = e.target.files && e.target.files[0];
    if (!file) { return; }
    file.text().then(function(txt) {
      document.getElementById("raw-yaml-editor").value = txt;
      state.rawYAML = txt;
      state.yamlDirty = true;
      updateHeader();
      showToast("ok", "Loaded " + file.name + " into YAML editor.");
    });
  });

  document.getElementById("btn-download-yaml").addEventListener("click", function() {
    var blob = new Blob([document.getElementById("raw-yaml-editor").value], { type: "text/yaml;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = el("a", { href: url, download: "topology-rev-" + state.rev + ".yaml" });
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  document.getElementById("btn-add-eg").addEventListener("click", function() {
    var name = window.prompt("New Exit Group name:");
    if (!name || !state.draft) { return; }
    state.draft.exit_groups = state.draft.exit_groups || {};
    state.draft.exit_groups[name.trim()] = { label: name.trim(), exits: [] };
    syncDraftToYAML(); renderPoliciesTab();
  });
  document.getElementById("btn-add-dr").addEventListener("click", function() {
    if (!state.draft) { return; }
    state.draft.domain_routes = state.draft.domain_routes || [];
    state.draft.domain_routes.push({ pattern: "example.org", action: "direct" });
    syncDraftToYAML(); renderPoliciesTab();
  });
  document.getElementById("btn-add-fw").addEventListener("click", function() {
    var name = window.prompt("New Firewall Policy name:");
    if (!name || !state.draft) { return; }
    state.draft.firewall_policies = state.draft.firewall_policies || {};
    state.draft.firewall_policies[name.trim()] = { inbound_action: "drop", outbound_action: "drop", inbound: [], outbound: [] };
    syncDraftToYAML(); renderPoliciesTab();
  });
  document.getElementById("btn-add-pmtu").addEventListener("click", function() {
    if (!state.draft) { return; }
    state.draft.pair_mtu = state.draft.pair_mtu || [];
    state.draft.pair_mtu.push({ nodes: ["", ""], mtu: 1260 });
    syncDraftToYAML(); renderPoliciesTab();
  });
  document.getElementById("btn-add-chain").addEventListener("click", function() {
    if (!state.draft) { return; }
    state.draft.relay_chains = state.draft.relay_chains || [];
    state.draft.relay_chains.push(["node-a", "node-b"]);
    syncDraftToYAML(); renderPoliciesTab();
  });
  document.getElementById("btn-add-pr").addEventListener("click", function() {
    var name = window.prompt("New Proxy Router profile name:");
    if (!name || !state.draft) { return; }
    state.draft.proxy_routers = state.draft.proxy_routers || {};
    state.draft.proxy_routers[name.trim()] = { max_conns: 1024, pools: {}, listeners: [] };
    syncDraftToYAML(); renderPoliciesTab();
  });
  document.getElementById("btn-add-prof").addEventListener("click", function() {
    var name = window.prompt("New Node Profile name:");
    if (!name || !state.draft) { return; }
    state.draft.profiles = state.draft.profiles || {};
    state.draft.profiles[name.trim()] = { role: "server" };
    syncDraftToYAML(); renderAll();
  });

  document.getElementById("btn-modal-close").addEventListener("click", function() {
    document.getElementById("modal-backdrop").classList.remove("open");
  });
  document.getElementById("btn-modal-copy").addEventListener("click", function() {
    var txt = document.getElementById("modal-pre").textContent;
    if (navigator.clipboard) { navigator.clipboard.writeText(txt); }
  });

  loadAll();
})();
</script>
</body>
</html>
`
