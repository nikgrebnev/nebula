package nebula

import (
	"net/http"
)

// mapUIHandler serves the self-contained read-only topology & matrix viewer at
// GET /map. The page reads /map.json and /status.json from the same origin so
// it adds zero state to the daemon and requires no external assets.
func mapUIHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte(mapUIHTML))
	}
}

const mapUIHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>nebula mesh map</title>
<style>
:root{--bg:#0f1419;--panel:#171f27;--line:#26323e;--txt:#e6edf3;--muted:#8b949e;--ok:#2ea043;--warn:#d29922;--bad:#f85149;--accent:#58a6ff;--chain:#a371f7}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font:13px/1.45 system-ui,-apple-system,sans-serif}
header{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:12px 18px;background:var(--panel);border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:16px;font-weight:600}
.nav a{color:var(--accent);text-decoration:none;margin-right:10px}.nav a:hover{text-decoration:underline}
.pill{display:inline-block;padding:2px 8px;border-radius:12px;font-size:12px;background:#222d38;color:var(--txt)}
.pill.ok{background:rgba(46,160,67,.2);color:#7ee787}.pill.warn{background:rgba(210,153,34,.2);color:#e3b341}.pill.bad{background:rgba(248,81,73,.2);color:#ff7b72}.pill.chain{background:rgba(163,113,247,.2);color:#d2a8ff}
.controls{margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
button,select{background:#222d38;color:var(--txt);border:1px solid var(--line);border-radius:6px;padding:4px 10px;font:inherit;cursor:pointer}
button:hover{border-color:var(--accent)}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:6px;overflow:hidden}
.seg button{border:0;border-right:1px solid var(--line);border-radius:0;padding:3px 9px;font-size:12px;background:#1c252f;color:var(--muted)}
.seg button:last-child{border-right:0}
.seg button.active{background:rgba(88,166,255,.22);color:#fff}
main{display:grid;grid-template-columns:minmax(360px,540px) minmax(0,1fr);gap:16px;padding:16px}
@media(max-width:1100px){main{grid-template-columns:minmax(0,1fr)}}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:hidden;min-width:0}
section h2{margin:0 0 10px;font-size:14px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.muted{color:var(--muted);font-size:12px}
#graph{width:100%;height:460px;display:block;background:#0b1015;border-radius:6px;touch-action:manipulation}
.edge{stroke-opacity:.55;transition:stroke-opacity .15s}.edge.dim{stroke-opacity:.07}.edge.hi{stroke-opacity:1;stroke-width:2.6}.edge.path{stroke-opacity:1;stroke-width:3.2}
.node{cursor:pointer;touch-action:manipulation}.node circle{stroke-width:2;transition:r .15s}.node.sel circle{stroke:#fff;stroke-width:3}
.node text{fill:var(--txt);font-size:11px;font-family:ui-monospace,monospace;pointer-events:none;text-anchor:middle}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;max-width:100%}
.scroll{overflow:auto;max-height:480px;max-width:100%}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:4px 6px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:var(--panel);z-index:2;color:var(--muted);font-weight:600}
#matrix tbody th{position:sticky;left:0;z-index:2;background:var(--panel);border-right:1px solid var(--line)}
#matrix thead th:first-child{position:sticky;left:0;z-index:3;background:var(--panel);border-right:1px solid var(--line)}
#matrix tr.hl-row th,#matrix th.hl-col{color:#fff;background:#223040}
#matrix td.hl-rc{outline:1px solid rgba(88,166,255,.35)}
#matrix td.m.sel-cell{outline:2px solid #fff;outline-offset:-2px}
td.m{text-align:center;font-family:ui-monospace,monospace;font-size:11px;border-right:1px solid #1d2731;cursor:pointer}
td.m.self{background:#111820;color:var(--muted)}
td.m.g1{background:rgba(46,160,67,.28);color:#aff5b4}
td.m.g2{background:rgba(46,160,67,.14);color:#7ee787}
td.m.y{background:rgba(210,153,34,.22);color:#f2cc60}
td.m.r{background:rgba(248,81,73,.28);color:#ffa198}
td.m.h1{background:rgba(46,160,67,.26);color:#aff5b4}
td.m.h2{background:rgba(88,166,255,.22);color:#a5d6ff}
td.m.h2e{background:rgba(88,166,255,.11);color:#79c0ff}
td.m.h2w{background:rgba(210,153,34,.24);color:#f2cc60}
td.m.h3{background:rgba(163,113,247,.26);color:#d2a8ff}
td.m.hcut{background:rgba(240,136,62,.32);color:#ffa657;font-weight:700}
td.m.h0{background:rgba(248,81,73,.34);color:#ffa198;font-weight:700}
td.m.r2dim{background:rgba(88,166,255,.08);color:#6e9cc9;font-size:10px}
td.m.r3dim{background:rgba(163,113,247,.10);color:#b088f9;font-size:10px}
td.m.none{color:#485664}
button.primary{background:rgba(88,166,255,.2);border-color:var(--accent);color:#fff;font-weight:600}
button.primary:disabled{opacity:.55;cursor:wait}
.bulk-wrap{padding:0 16px 16px}
.badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;font-family:ui-monospace,monospace;font-weight:600}
.b-ok{background:rgba(46,160,67,.22);color:#7ee787}
.b-cut{background:rgba(240,136,62,.28);color:#ffa657}
.b-fail{background:rgba(248,81,73,.28);color:#ff7b72}
.b-idle{background:#222d38;color:var(--muted)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:0 16px 16px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
#detail{margin-top:10px;padding:8px 10px;background:#0b1015;border-radius:6px;font-family:ui-monospace,monospace;font-size:12px;min-height:42px;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}
.legend{display:flex;gap:10px;flex-wrap:wrap;margin-top:8px;font-size:11px;color:var(--muted)}
.legend span{display:inline-flex;align-items:center;gap:4px}
.sw{width:10px;height:10px;border-radius:2px;display:inline-block}
@media(max-width:720px){
  header{padding:10px 12px;gap:8px}
  .controls{margin-left:0;width:100%}
  main{padding:10px;gap:10px}
  .bulk-wrap,.grid2{padding:0 10px 10px;gap:10px}
  button,select,.seg button{min-height:44px}
  #graph{height:min(68vw,380px);min-height:260px}
}
</style>
</head>
<body>
<header>
  <h1 id="title">nebula mesh map</h1>
  <div id="badges"></div>
  <div class="nav">
    <a href="/status">status</a>
    <a href="/status.json">status.json</a>
    <a href="/map.json">map.json</a>
    <a href="/bulk-test">bulk-test</a>
  </div>
  <div class="controls">
    <span class="muted" id="stamp">loading...</span>
    <select id="edgeFilter">
      <option value="all">all direct links</option>
      <option value="lossy">lossy links only</option>
      <option value="relays">relay nodes only</option>
    </select>
    <button id="bulkBtn" class="primary" title="Send 30x1152B (~34.5 KB) bidirectional burst from this node to all peers">Test 32 KB</button>
    <button id="toggleAuto">pause</button>
    <button id="refreshBtn">refresh</button>
  </div>
</header>

<main>
  <section>
    <h2><span>Topology graph</span><span class="muted" id="graphMeta">click a node or cell</span></h2>
    <svg id="graph" viewBox="0 0 520 460"></svg>
    <div id="detail">Click any node or matrix cell to inspect links, hops &amp; detours.</div>
  </section>
  <section>
    <h2>
      <span id="matTitle">Reachability matrix</span>
      <span class="seg" id="matMode">
        <button type="button" data-mode="hops" class="active">Hops</button>
        <button type="button" data-mode="direct">Direct RTT</button>
        <button type="button" data-mode="rtt">Effective RTT</button>
      </span>
      <span class="muted" id="matMeta"></span>
    </h2>
    <div class="scroll table-wrap"><table id="matrix"></table></div>
    <div class="legend" id="matLegend"></div>
  </section>
</main>

<div class="bulk-wrap">
  <section>
    <h2><span>32 KB real-data probe (from this node)</span><span class="muted" id="bulkMeta">click "Test 32 KB" or wait for background staggered probe</span></h2>
    <div class="scroll table-wrap"><table id="bulkTbl"></table></div>
  </section>
</div>

<div class="grid2">
  <section>
    <h2><span>Local peers &amp; uplinks</span><span class="muted" id="uplinkMeta"></span></h2>
    <div class="scroll table-wrap"><table id="peersTbl"></table></div>
  </section>
  <section>
    <h2><span>Computed detours &amp; lighthouses</span><span class="muted" id="detMeta"></span></h2>
    <div class="scroll table-wrap">
      <table id="lhTbl"></table>
      <table id="detTbl" style="margin-top:10px"></table>
    </div>
  </section>
</div>

<script>
(function(){
  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_AGE_S = 360;
  let auto = true, timer = null, selected = null, selectedPair = null, matMode = "hops", lastMap = null, lastStatus = null, lastBulk = null, lastModel = null, nameByIp = new Map();

  function el(tag, attrs, text){
    const e = document.createElement(tag);
    if(attrs) for(const [k,v] of Object.entries(attrs)) e.setAttribute(k, v);
    if(text !== undefined) e.textContent = text;
    return e;
  }
  function svgEl(tag, attrs){
    const e = document.createElementNS(SVG_NS, tag);
    if(attrs) for(const [k,v] of Object.entries(attrs)) e.setAttribute(k, String(v));
    return e;
  }
  function shortIp(ip){
    const p = ip.split(".");
    return p.length === 4 ? "." + p[3] : ip;
  }
  function nodeName(ip){
    return nameByIp.get(ip) || "";
  }
  function nodeLabel(ip){
    const n = nodeName(ip);
    return n ? (n + " (" + shortIp(ip) + ")") : shortIp(ip);
  }
  function rebuildNames(st, map){
    nameByIp = new Map();
    if(map && map.rows){
      for(const r of map.rows){
        if(r.origin && r.name) nameByIp.set(r.origin, r.name);
      }
    }
    if(st){
      if(st.self && st.selfName) nameByIp.set(st.self, st.selfName);
      for(const p of (st.peers || [])){
        if(p.name){
          for(const ip of (p.vpnAddrs || [])) nameByIp.set(ip, p.name);
        }
      }
    }
  }
  function ipNum(ip){
    const p = ip.split(".");
    return p.length === 4 ? ((+p[0]<<24)|(+p[1]<<16)|(+p[2]<<8)|+p[3])>>>0 : 0;
  }
  function linkCost(rttMs, lossPct){
    const lp = Math.min(100, Math.max(0, lossPct || 0));
    return (rttMs || 0) * (1 + 3 * lp / 100);
  }
  function bestDirect(entries, peer){
    let best = null;
    for(const e of (entries || [])){
      if(e.peer !== peer || e.via !== "direct" || e.chain) continue;
      if(!best || (e.lossPct < best.lossPct) || (e.lossPct === best.lossPct && e.rttMs < best.rttMs)){
        best = e;
      }
    }
    return best;
  }

  // Mirror detours.go reachability & hop calculation across all node pairs.
  function buildHopModel(rows){
    const byOrigin = new Map(rows.map(r=>[r.origin, r]));
    const links = new Map();
    const dead = new Map();
    const relays = [];
    const chainNodes = [];

    for(const r of rows){
      const o = r.origin;
      const isRelay = !!r.amRelay && !r.lowMtu;
      if(isRelay) relays.push(o);
      if(isRelay && r.chainReady) chainNodes.push(o);
      for(const e of (r.entries || [])){
        if(e.via !== "direct" || e.chain || e.peer === o) continue;
        if((e.ageS || 0) > MAX_AGE_S) continue;
        if(e.lossPct >= 100){
          if(!dead.has(o)) dead.set(o, new Set());
          dead.get(o).add(e.peer);
        } else if(e.rttMs > 0){
          const cost = linkCost(e.rttMs, e.lossPct);
          if(!links.has(o)) links.set(o, new Map());
          const prev = links.get(o).get(e.peer);
          if(!prev || cost < prev.cost){
            links.get(o).set(e.peer, {cost, rttMs:e.rttMs, lossPct:e.lossPct, ageS:e.ageS || 0, own:true});
          }
        }
      }
    }

    function directLink(a, b){
      const own = links.get(a)?.get(b);
      if(own) return own;
      if(dead.get(a)?.has(b)) return null;
      const rev = links.get(b)?.get(a);
      return rev ? {...rev, own:false} : null;
    }

    function computePair(a, b){
      const rowA = byOrigin.get(a);
      const dir = directLink(a, b);
      const measuredRelays = [];
      const measuredChains = [];
      let activeEntry = null;
      for(const e of (rowA?.entries || [])){
        if(e.peer !== b) continue;
        if(e.active) activeEntry = e;
        if(e.via === "direct" || e.lossPct >= 100) continue;
        const item = {via:e.via, chain:e.chain || "", rttMs:e.rttMs, lossPct:e.lossPct, cost:linkCost(e.rttMs, e.lossPct), measured:true};
        if(e.chain) measuredChains.push(item);
        else measuredRelays.push(item);
      }
      measuredRelays.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via));
      measuredChains.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via));

      // For the current node's own row, /status.json gives the exact live active path.
      let selfPeer = null;
      if(lastStatus && lastStatus.self === a && lastStatus.peers){
        selfPeer = lastStatus.peers.find(p=>(p.vpnAddrs||[]).includes(b)) || null;
      }

      const det2 = [];
      for(const x of relays){
        if(x === a || x === b) continue;
        const l1 = directLink(a, x), l2 = directLink(x, b);
        if(!l1 || !l2) continue;
        det2.push({via:x, chain:"", rttMs:l1.rttMs + l2.rttMs, lossPct:Math.max(l1.lossPct, l2.lossPct), cost:l1.cost + l2.cost, measured:false});
      }
      det2.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via));

      let det3 = [];
      if(!det2.length){
        const firsts = chainNodes.filter(n=>n !== a && n !== b && directLink(a, n));
        const seconds = chainNodes.filter(n=>n !== a && n !== b && directLink(n, b));
        for(const x of firsts){
          const l1 = directLink(a, x);
          for(const y of seconds){
            if(y === x) continue;
            const l2 = directLink(x, y), l3 = directLink(y, b);
            if(!l2 || !l3) continue;
            det3.push({via:x, chain:y, rttMs:l1.rttMs + l2.rttMs + l3.rttMs, lossPct:Math.max(l1.lossPct, l2.lossPct, l3.lossPct), cost:l1.cost + l2.cost + l3.cost, measured:false});
          }
        }
        det3.sort((x,y)=>x.cost - y.cost || x.via.localeCompare(y.via) || x.chain.localeCompare(y.chain));
      }

      const best2 = measuredRelays[0] || det2[0] || null;
      const best3 = measuredChains[0] || det3[0] || null;
      let hops = 0, pathNodes = [], rttMs = 0, lossPct = 100, measured = false, directLossyDetour = false, viaLabel = "unreachable";

      if(selfPeer){
        const srtt = selfPeer.rttMs !== undefined ? selfPeer.rttMs : (dir ? dir.rttMs : 0);
        const sloss = selfPeer.lossPct !== undefined ? selfPeer.lossPct : 0;
        if(selfPeer.pinnedRelay){
          if(selfPeer.pinnedChainNext){
            hops = 3; pathNodes = [a, selfPeer.pinnedRelay, selfPeer.pinnedChainNext, b]; rttMs = srtt; lossPct = sloss; measured = true;
            viaLabel = "via " + shortIp(selfPeer.pinnedRelay) + "->" + shortIp(selfPeer.pinnedChainNext) + " (active)";
          } else {
            hops = 2; pathNodes = [a, selfPeer.pinnedRelay, b]; rttMs = srtt; lossPct = sloss; measured = true;
            directLossyDetour = !!dir;
            viaLabel = "via " + shortIp(selfPeer.pinnedRelay) + " (active" + (dir ? ", direct exists" : "") + ")";
          }
        } else if(selfPeer.path === "direct"){
          hops = 1; pathNodes = [a, b]; rttMs = srtt; lossPct = sloss; measured = true;
          viaLabel = "direct (active)";
        } else if(selfPeer.relaysToMe && selfPeer.relaysToMe.length){
          const rx = selfPeer.relaysToMe[0];
          hops = 2; pathNodes = [a, rx, b]; rttMs = srtt; lossPct = sloss; measured = true;
          viaLabel = "via " + shortIp(rx) + " (active)";
        }
      }

      if(!hops && activeEntry){
        if(activeEntry.via === "direct"){
          hops = 1; pathNodes = [a, b]; rttMs = activeEntry.rttMs; lossPct = activeEntry.lossPct; measured = true;
          viaLabel = "direct (active)";
        } else if(activeEntry.chain){
          hops = 3; pathNodes = [a, activeEntry.via, activeEntry.chain, b]; rttMs = activeEntry.rttMs; lossPct = activeEntry.lossPct; measured = true;
          viaLabel = "via " + shortIp(activeEntry.via) + "->" + shortIp(activeEntry.chain) + " (active)";
        } else {
          hops = 2; pathNodes = [a, activeEntry.via, b]; rttMs = activeEntry.rttMs; lossPct = activeEntry.lossPct; measured = true;
          directLossyDetour = !!dir;
          viaLabel = "via " + shortIp(activeEntry.via) + " (active" + (dir ? ", direct exists" : "") + ")";
        }
      }

      if(!hops){
        if(dir){
          hops = 1; pathNodes = [a, b]; rttMs = dir.rttMs; lossPct = dir.lossPct; measured = dir.own;
          viaLabel = dir.own ? "direct" : "direct (sym)";
        } else if(best2){
          hops = 2; pathNodes = [a, best2.via, b]; rttMs = best2.rttMs; lossPct = best2.lossPct; measured = best2.measured;
          viaLabel = "via " + shortIp(best2.via) + (best2.measured ? "" : " (est)");
        } else if(best3){
          hops = 3; pathNodes = [a, best3.via, best3.chain, b]; rttMs = best3.rttMs; lossPct = best3.lossPct; measured = best3.measured;
          viaLabel = "via " + shortIp(best3.via) + "->" + shortIp(best3.chain) + (best3.measured ? "" : " (est)");
        }
      }

      let activeBulk = "";
      if(activeEntry && activeEntry.bulk) activeBulk = activeEntry.bulk;
      else if(dir && rowA){
        const de = bestDirect(rowA.entries, b);
        if(de && de.bulk) activeBulk = de.bulk;
      }

      return {hops, pathNodes, rttMs, lossPct, measured, directLossyDetour, viaLabel, activeBulk, dir, best2, best3, topDet2:det2.slice(0, 3), topDet3:det3.slice(0, 3)};
    }

    const pairs = new Map();
    for(const a of rows){
      for(const b of rows){
        if(a.origin === b.origin) continue;
        pairs.set(a.origin + "|" + b.origin, computePair(a.origin, b.origin));
      }
    }
    return {byOrigin, pairs};
  }

  function cellClass(e){
    if(!e) return "none";
    if(e.lossPct > 20) return "r";
    if(e.lossPct > 0) return "y";
    if(e.rttMs <= 12) return "g1";
    if(e.rttMs <= 35) return "g2";
    return "y";
  }
  function hopCellClass(info){
    if(info.hops === 0) return "h0";
    if(info.hops === 1) return info.lossPct > 20 ? "y" : "h1";
    if(info.hops === 2) return info.directLossyDetour ? "h2w" : (info.measured ? "h2" : "h2e");
    return "h3";
  }
  function edgeColor(e){
    if(e.lossPct > 20) return "#f85149";
    if(e.rttMs <= 15) return "#2ea043";
    if(e.rttMs <= 40) return "#58a6ff";
    return "#d29922";
  }

  function renderHeader(st){
    const b = document.getElementById("badges");
    b.textContent = "";
    if(!st) return;
    document.getElementById("title").textContent = "nebula " + (st.version || "") + (st.selfName ? " · " + st.selfName : "");
    const add = (cls, txt) => b.appendChild(el("span", {class:"pill " + cls}, txt));
    add("", "up " + (st.uptime || "?"));
    if(st.amLighthouse) add("ok", "lighthouse");
    if(st.amRelay) add("ok", "relay");
    add(st.bulkGate ? "ok" : "warn", st.bulkGate ? "bulkGate: ON" : "bulkGate: observe");
    const c = st.counts || {};
    add("", "peers " + (c.peers||0) + " · direct " + (c.direct||0) + " · relayed " + (c.relayed||0) + " · pinned " + (c.pinned||0));
    if(c.relaysThroughMe) add("", "fwd " + c.relaysThroughMe);
    if(c.chainsThroughMe) add("chain", "chains " + c.chainsThroughMe);
  }

  function renderGraph(map){
    const svg = document.getElementById("graph");
    svg.textContent = "";
    const rows = (map && map.rows ? map.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
    if(!rows.length){
      const t = svgEl("text", {x:260, y:230, fill:"#8b949e", "text-anchor":"middle"});
      t.textContent = "No link map rows yet";
      svg.appendChild(t);
      return;
    }
    const filter = document.getElementById("edgeFilter").value;
    const byOrigin = lastModel ? lastModel.byOrigin : new Map(rows.map(r=>[r.origin, r]));
    const pos = new Map();
    const cx = 260, cy = 230, rad = Math.min(165, 100 + rows.length * 3.5);
    rows.forEach((r, i)=>{
      const ang = (2 * Math.PI * i / rows.length) - Math.PI / 2;
      pos.set(r.origin, {x: cx + rad * Math.cos(ang), y: cy + rad * Math.sin(ang)});
    });

    const gEdges = svgEl("g", {});
    const gPath = svgEl("g", {});
    const gNodes = svgEl("g", {});
    svg.appendChild(gEdges);
    svg.appendChild(gPath);
    svg.appendChild(gNodes);

    const pairInfo = selectedPair && lastModel ? lastModel.pairs.get(selectedPair.from + "|" + selectedPair.to) : null;
    const pathSet = new Set(pairInfo ? pairInfo.pathNodes : []);

    let edgeCount = 0;
    for(let i = 0; i < rows.length; i++){
      for(let j = i + 1; j < rows.length; j++){
        const a = rows[i], b = rows[j];
        if(filter === "relays" && (!a.amRelay || !b.amRelay)) continue;
        const e1 = bestDirect(a.entries, b.origin);
        const e2 = bestDirect(b.entries, a.origin);
        const e = e1 && e2 ? (e1.lossPct >= e2.lossPct ? e1 : e2) : (e1 || e2);
        if(!e) continue;
        if(filter === "lossy" && e.lossPct < 1) continue;
        if(e.lossPct >= 100) continue;
        edgeCount++;
        const p1 = pos.get(a.origin), p2 = pos.get(b.origin);
        const touchSel = selected && (a.origin === selected || b.origin === selected);
        const cls = "edge" + (pairInfo ? " dim" : (selected ? (touchSel ? " hi" : " dim") : ""));
        const line = svgEl("line", {
          x1:p1.x.toFixed(1), y1:p1.y.toFixed(1), x2:p2.x.toFixed(1), y2:p2.y.toFixed(1),
          stroke:edgeColor(e), "stroke-width":touchSel ? 2.4 : 1.2, class:cls
        });
        if(e.lossPct > 20) line.setAttribute("stroke-dasharray", "4 3");
        gEdges.appendChild(line);
      }
    }

    if(pairInfo && pairInfo.pathNodes.length >= 2){
      const pColor = pairInfo.hops === 1 ? "#2ea043" : (pairInfo.hops === 2 ? "#58a6ff" : "#a371f7");
      for(let k = 0; k < pairInfo.pathNodes.length - 1; k++){
        const p1 = pos.get(pairInfo.pathNodes[k]), p2 = pos.get(pairInfo.pathNodes[k + 1]);
        if(!p1 || !p2) continue;
        const line = svgEl("line", {
          x1:p1.x.toFixed(1), y1:p1.y.toFixed(1), x2:p2.x.toFixed(1), y2:p2.y.toFixed(1),
          stroke:pColor, class:"edge path"
        });
        if(!pairInfo.measured) line.setAttribute("stroke-dasharray", "6 3");
        gPath.appendChild(line);
      }
    }

    document.getElementById("graphMeta").textContent = pairInfo
      ? nodeLabel(selectedPair.from) + " -> " + nodeLabel(selectedPair.to) + " (" + (pairInfo.hops ? pairInfo.hops + "h" : "unreachable") + ")"
      : rows.length + " nodes · " + edgeCount + " direct edges";

    for(const r of rows){
      const p = pos.get(r.origin);
      const isSel = selected === r.origin || pathSet.has(r.origin);
      const g = svgEl("g", {class:"node" + (isSel ? " sel" : "")});
      const fill = r.chainReady ? "#a371f7" : (r.lowMtu ? "#d29922" : (r.amRelay ? "#2ea043" : "#58a6ff"));
      const c = svgEl("circle", {cx:p.x.toFixed(1), cy:p.y.toFixed(1), r:isSel ? 13 : 10, fill:fill, stroke:"#0f1419"});
      const lbl = svgEl("text", {x:p.x.toFixed(1), y:(p.y + 4).toFixed(1)});
      lbl.textContent = shortIp(r.origin);
      g.appendChild(c);
      g.appendChild(lbl);
      const nm = nodeName(r.origin);
      if(nm){
        const dx = p.x - cx, dy = p.y - cy, dist = Math.hypot(dx, dy) || 1;
        const lx = p.x + (dx / dist) * 23, ly = p.y + (dy / dist) * 23 + 3;
        const nl = svgEl("text", {x:lx.toFixed(1), y:ly.toFixed(1), fill:"#8b949e", "font-size":"10"});
        nl.textContent = nm;
        g.appendChild(nl);
      }
      g.addEventListener("click", ()=>{
        selectedPair = null;
        selected = (selected === r.origin) ? null : r.origin;
        showNodeDetail(selected, byOrigin);
        renderGraph(lastMap);
        renderMatrix(lastMap);
      });
      gNodes.appendChild(g);
    }
    if(selectedPair && lastModel) showPairDetail(selectedPair.from, selectedPair.to);
    else if(selected && byOrigin.has(selected)) showNodeDetail(selected, byOrigin);
  }

  function showNodeDetail(origin, byOrigin){
    const box = document.getElementById("detail");
    if(!origin || !byOrigin.has(origin)){
      box.textContent = "Click any node or matrix cell to inspect links, hops & detours.";
      return;
    }
    const r = byOrigin.get(origin);
    const flags = [];
    if(r.amRelay) flags.push("amRelay");
    if(r.chainReady) flags.push("chainReady");
    if(r.lowMtu) flags.push("lowMtu");
    if(r.exitNat) flags.push("exitNat");
    const directs = (r.entries || []).filter(e=>e.via==="direct" && !e.chain && e.lossPct < 100);
    const lossy = directs.filter(e=>e.lossPct >= 5);
    const hc = [0, 0, 0, 0];
    if(lastModel){
      for(const o2 of byOrigin.keys()){
        if(o2 === origin) continue;
        const info = lastModel.pairs.get(origin + "|" + o2);
        if(info) hc[info.hops]++;
      }
    }
    let txt = nodeLabel(origin) + "  " + origin + "  [" + (flags.join(", ") || "client") + "]  age=" + r.ageS + "s  direct=" + directs.length + "  lossy=" + lossy.length;
    txt += "\nreachability from " + nodeLabel(origin) + ": 1h=" + hc[1] + "  2h=" + hc[2] + "  3h=" + hc[3] + "  unreachable=" + hc[0];
    if(lastMap && lastMap.detours){
      const ds = lastMap.detours.filter(d=>d.target === origin);
      if(ds.length){
        txt += "\nlocal detours -> " + origin + ": " + ds.map(d=>(d.chain ? d.relay + "->" + d.chain : d.relay) + " (" + d.costMs + "ms)").join(", ");
      }
    }
    box.textContent = txt;
  }

  function showPairDetail(fromIp, toIp){
    const box = document.getElementById("detail");
    if(!lastModel || !lastModel.byOrigin.has(fromIp)) return;
    const r = lastModel.byOrigin.get(fromIp);
    const info = lastModel.pairs.get(fromIp + "|" + toIp);
    const lines = [];
    if(info){
      const route = info.pathNodes.length ? info.pathNodes.map(nodeLabel).join(" -> ") : "UNREACHABLE";
      lines.push(nodeLabel(fromIp) + " -> " + nodeLabel(toIp) + "  |  " + (info.hops ? info.hops + " hop" + (info.hops > 1 ? "s" : "") : "UNREACHABLE") + "  [" + route + "]  " + (info.hops ? (info.measured ? "" : "~") + info.rttMs.toFixed(1) + "ms (" + info.viaLabel + ")" : "") + (info.activeBulk ? "  32K=" + info.activeBulk : ""));
      if(info.topDet2.length){
        lines.push("computed 2h relays: " + info.topDet2.map(d=>nodeLabel(d.via) + " (~" + d.rttMs.toFixed(1) + "ms)").join(", "));
      } else if(info.topDet3.length){
        lines.push("computed 3h chains: " + info.topDet3.map(d=>nodeLabel(d.via) + "->" + nodeLabel(d.chain) + " (~" + d.rttMs.toFixed(1) + "ms)").join(", "));
      }
    } else {
      lines.push(nodeLabel(fromIp) + " -> " + nodeLabel(toIp));
    }
    const all = (r.entries || []).filter(x=>x.peer === toIp);
    if(all.length){
      lines.push("measured entries (" + all.length + "):");
      for(const x of all){
        lines.push("  via=" + x.via + (x.chain ? "->" + x.chain : "") + (x.uplink ? " u" + x.uplink : "") + " rtt=" + x.rttMs + "ms loss=" + x.lossPct + "% age=" + x.ageS + "s" + (x.bulk ? " 32K=" + x.bulk : "") + (x.active ? " [ACTIVE]" : ""));
      }
    } else {
      lines.push("measured entries: none (on-demand tunnel idle; path above computed from link map)");
    }
    box.textContent = lines.join("\n");
  }

  function renderMatrix(map){
    const tbl = document.getElementById("matrix");
    tbl.textContent = "";
    const rows = (map && map.rows ? map.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
    if(!rows.length){
      document.getElementById("matMeta").textContent = "empty";
      return;
    }
    const model = lastModel || buildHopModel(rows);
    const thead = el("thead"), htr = el("tr");
    htr.appendChild(el("th", {}, "from \\ to"));
    const colHeaders = [];
    for(const c of rows){
      const nm = nodeName(c.origin);
      const th = el("th", {title:c.origin + (nm ? " (" + nm + ")" : "")}, nm ? (shortIp(c.origin) + " " + nm) : shortIp(c.origin));
      colHeaders.push(th);
      htr.appendChild(th);
    }
    thead.appendChild(htr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    let directCells = 0, lossyCells = 0, bulkOk = 0, bulkBad = 0;
    const hopCounts = [0, 0, 0, 0];
    let detouredDirect = 0;
    const cellGrid = [];

    for(let ri = 0; ri < rows.length; ri++){
      const r = rows[ri];
      const tr = el("tr");
      const tag = (r.chainReady ? "C" : "") + (r.lowMtu ? "L" : "") + (r.amRelay ? "R" : "") + (r.exitNat ? "E" : "");
      const rnm = nodeName(r.origin);
      tr.appendChild(el("th", {title:r.origin + (rnm ? " (" + rnm + ")" : "") + " age=" + r.ageS + "s"}, shortIp(r.origin) + (rnm ? " " + rnm : "") + (tag ? " [" + tag + "]" : "")));
      const rowCells = [];
      for(let ci = 0; ci < rows.length; ci++){
        const c = rows[ci];
        if(r.origin === c.origin){
          const selfTd = el("td", {class:"m self"}, "·");
          rowCells.push(selfTd);
          tr.appendChild(selfTd);
          continue;
        }
        const info = model.pairs.get(r.origin + "|" + c.origin);
        if(info){
          hopCounts[info.hops]++;
          if(info.directLossyDetour) detouredDirect++;
        }
        let txt = "✕", cls = "h0", tip = nodeLabel(r.origin) + " -> " + nodeLabel(c.origin);
        const selfBulk = (lastStatus && lastStatus.self === r.origin) ? localBulkFor(c.origin) : null;
        const mapBulkState = info ? info.activeBulk : "";
        const effBulkState = (selfBulk && selfBulk.state) ? selfBulk.state : mapBulkState;
        if(effBulkState === "ok") bulkOk++;
        else if(effBulkState === "cut" || effBulkState === "fail") bulkBad++;
        if(matMode === "direct"){
          const e = bestDirect(r.entries, c.origin);
          if(e && e.lossPct < 100) directCells++;
          if(e && e.lossPct > 20 && e.lossPct < 100) lossyCells++;
          if(e){
            txt = e.lossPct >= 100 ? "X" : (e.lossPct > 0 ? e.rttMs.toFixed(0) + "/" + e.lossPct.toFixed(0) + "%" : e.rttMs.toFixed(1));
            cls = cellClass(e);
            tip += " direct " + e.rttMs + "ms loss " + e.lossPct + "%" + (e.bulk ? " 32K=" + e.bulk : "");
          } else if(info && info.hops === 2){
            txt = "R2"; cls = "r2dim";
            tip += " no direct; reachable in 2h (" + info.viaLabel + ") ~" + info.rttMs.toFixed(1) + "ms";
          } else if(info && info.hops === 3){
            txt = "R3"; cls = "r3dim";
            tip += " no direct; reachable in 3h (" + info.viaLabel + ") ~" + info.rttMs.toFixed(1) + "ms";
          } else {
            txt = "✕"; cls = "h0";
            tip += " UNREACHABLE (no direct, no relay, no chain)";
          }
        } else if(matMode === "hops"){
          if(info){
            cls = hopCellClass(info);
            if(effBulkState === "cut" || effBulkState === "fail"){
              cls = "hcut";
              txt = effBulkState === "cut" ? "16K!" : "BLK!";
              tip += " 32KB bulk " + effBulkState + (selfBulk ? (" (" + (selfBulk.recvBytes/1024).toFixed(1) + "/" + (selfBulk.sentBytes/1024).toFixed(1) + " KB, contig " + (selfBulk.maxContigBytes/1024).toFixed(1) + " KB)") : " (from map)") + " | " + info.viaLabel;
            } else if(info.hops === 0){
              txt = "✕";
              tip += " UNREACHABLE (no direct, no relay, no chain)";
            } else if(info.hops === 1){
              txt = info.lossPct > 20 ? "1h!" : "1h";
              tip += " 1 hop (" + info.viaLabel + ") " + info.rttMs.toFixed(1) + "ms" + (info.lossPct > 0 ? " loss " + info.lossPct.toFixed(0) + "%" : "") + (effBulkState ? " 32K=" + effBulkState : "");
            } else if(info.hops === 2){
              txt = info.directLossyDetour ? "2h*" : (info.measured ? "2h" : "2h~");
              tip += " 2 hops (" + info.viaLabel + ") " + (info.measured ? "" : "~") + info.rttMs.toFixed(1) + "ms" + (effBulkState ? " 32K=" + effBulkState : "");
            } else {
              txt = info.measured ? "3h" : "3h~";
              tip += " 3 hops (" + info.viaLabel + ") " + (info.measured ? "" : "~") + info.rttMs.toFixed(1) + "ms" + (effBulkState ? " 32K=" + effBulkState : "");
            }
          }
        } else {
          if(info && info.hops > 0){
            cls = info.hops === 1 ? (info.lossPct > 20 ? "r" : (info.rttMs <= 12 ? "g1" : (info.rttMs <= 35 ? "g2" : "y"))) : (info.hops === 2 ? (info.directLossyDetour ? "h2w" : "h2") : "h3");
            const sup = info.hops === 1 ? "" : (info.hops === 2 ? "²" : "³");
            txt = (info.measured ? "" : "~") + (info.rttMs < 10 ? info.rttMs.toFixed(1) : info.rttMs.toFixed(0)) + sup;
            tip += " " + info.hops + "h (" + info.viaLabel + ") " + info.rttMs.toFixed(1) + "ms";
          } else {
            cls = "h0"; txt = "✕"; tip += " UNREACHABLE";
          }
        }
        const isSelCell = selectedPair && selectedPair.from === r.origin && selectedPair.to === c.origin;
        const td = el("td", {class:"m " + cls + (isSelCell ? " sel-cell" : ""), title:tip}, txt);
        td.addEventListener("mouseenter", ()=>{
          tr.classList.add("hl-row");
          colHeaders[ci].classList.add("hl-col");
          for(let k = 0; k < cellGrid.length; k++) cellGrid[k][ci]?.classList.add("hl-rc");
        });
        td.addEventListener("mouseleave", ()=>{
          tr.classList.remove("hl-row");
          colHeaders[ci].classList.remove("hl-col");
          for(let k = 0; k < cellGrid.length; k++) cellGrid[k][ci]?.classList.remove("hl-rc");
        });
        td.addEventListener("click", ()=>{
          selected = null;
          selectedPair = (selectedPair && selectedPair.from === r.origin && selectedPair.to === c.origin) ? null : {from:r.origin, to:c.origin};
          if(selectedPair) showPairDetail(r.origin, c.origin);
          else showNodeDetail(null, model.byOrigin);
          renderGraph(lastMap);
          renderMatrix(lastMap);
        });
        rowCells.push(td);
        tr.appendChild(td);
      }
      cellGrid.push(rowCells);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);

    const legend = document.getElementById("matLegend");
    legend.textContent = "";
    const addLeg = (bg, label) => {
      const sp = el("span", {});
      sp.appendChild(el("i", {class:"sw", style:"background:" + bg}));
      sp.appendChild(document.createTextNode(label));
      legend.appendChild(sp);
    };
    if(matMode === "hops"){
      document.getElementById("matMeta").textContent = "1h: " + hopCounts[1] + " · 2h: " + hopCounts[2] + (detouredDirect ? " (" + detouredDirect + " pinned)" : "") + " · 3h: " + hopCounts[3] + " · 32K ok: " + bulkOk + (bulkBad ? " bad: " + bulkBad : "") + " · unreachable: " + hopCounts[0];
      addLeg("rgba(46,160,67,.45)", "1h direct");
      addLeg("rgba(88,166,255,.4)", "2h relay (measured)");
      addLeg("rgba(88,166,255,.2)", "2h~ relay (computed, idle)");
      addLeg("rgba(210,153,34,.45)", "2h* pinned relay (direct exists)");
      addLeg("rgba(163,113,247,.45)", "3h chain");
      addLeg("rgba(240,136,62,.45)", "16K! 32KB cut/fail");
      addLeg("rgba(248,81,73,.5)", "✕ UNREACHABLE");
    } else if(matMode === "direct"){
      document.getElementById("matMeta").textContent = "direct: " + directCells + " · lossy(>20%): " + lossyCells + " · unreachable: " + hopCounts[0];
      addLeg("rgba(46,160,67,.45)", "≤12ms");
      addLeg("rgba(46,160,67,.25)", "≤35ms");
      addLeg("rgba(210,153,34,.4)", ">35ms / 1-20% loss");
      addLeg("rgba(248,81,73,.45)", "loss >20%");
      addLeg("rgba(88,166,255,.25)", "R2/R3 via relay only");
      addLeg("rgba(248,81,73,.55)", "✕ UNREACHABLE");
    } else {
      document.getElementById("matMeta").textContent = "1h: " + hopCounts[1] + " · 2h²: " + hopCounts[2] + " · 3h³: " + hopCounts[3] + " · unreachable: " + hopCounts[0];
      addLeg("rgba(46,160,67,.45)", "direct ms");
      addLeg("rgba(88,166,255,.4)", "2-hop ms²");
      addLeg("rgba(163,113,247,.45)", "3-hop ms³");
      addLeg("rgba(248,81,73,.5)", "✕ UNREACHABLE");
    }
  }

  function localBulkFor(peerIp){
    if(lastBulk && lastBulk.results){
      const found = lastBulk.results.find(x=>x.peer === peerIp);
      if(found && found.state && found.state !== "no_tunnel") return found;
    }
    if(lastStatus && lastStatus.peers){
      const p = lastStatus.peers.find(x=>(x.vpnAddrs||[]).includes(peerIp));
      if(p && p.bulk) return p.bulk;
    }
    return null;
  }

  function bulkBadge(b){
    if(!b) return el("span", {class:"badge b-idle"}, "pending");
    if(b.state === "ok") return el("span", {class:"badge b-ok"}, "OK 32K");
    if(b.state === "cut") return el("span", {class:"badge b-cut"}, "CUT ~" + (b.maxContigBytes/1024).toFixed(0) + "K");
    if(b.state === "no_tunnel") return el("span", {class:"badge b-idle"}, "NO TUNNEL");
    return el("span", {class:"badge b-fail"}, "FAIL");
  }

  function renderBulk(st, bulk){
    const tbl = document.getElementById("bulkTbl");
    const meta = document.getElementById("bulkMeta");
    tbl.textContent = "";
    const rows = [];
    if(bulk && bulk.results && bulk.results.length){
      meta.textContent = "sweep " + (bulk.startedAt || "") + " (" + bulk.elapsedMs + "ms) · OK " + bulk.summary.ok + " · CUT " + bulk.summary.cut + " · FAIL " + bulk.summary.fail + " · no_tunnel " + bulk.summary.noTunnel;
      for(const r of bulk.results) rows.push(r);
    } else if(st && st.peers){
      const measured = st.peers.filter(p=>p.bulk);
      meta.textContent = measured.length
        ? ("background 32 KB probes: " + measured.length + "/" + st.peers.length + " peers · click \"Test 32 KB\" for full sweep")
        : "click \"Test 32 KB\" to send 30x1152B (~34.5 KB) to all peers now";
      for(const p of st.peers){
        const ip = (p.vpnAddrs||[])[0] || "";
        const b = p.bulk;
        const hops = p.pinnedChainNext ? 3 : (p.pinnedRelay || (p.path && p.path.startsWith("relay")) ? 2 : 1);
        const dp = (p.paths||[]).find(x=>x.via === "direct" && !x.chain && x.bulk);
        rows.push({
          peer: ip,
          activePath: p.path || "",
          hops: hops,
          state: b ? b.state : "",
          sentBytes: b ? b.sentBytes : 0,
          recvBytes: b ? b.recvBytes : 0,
          maxContigBytes: b ? b.maxContigBytes : 0,
          sentPackets: b ? b.sentPackets : 0,
          recvPackets: b ? b.recvPackets : 0,
          rttMs: b ? b.rttMs : 0,
          directBulk: dp ? dp.bulk : null,
          ageS: b ? b.ageS : -1
        });
      }
      rows.sort((a,b)=>ipNum(a.peer)-ipNum(b.peer));
    }
    if(!rows.length) return;
    const hdr = el("tr");
    ["peer","active path","hops","delivered","pkts","contig","rtt","direct 32K","status"].forEach(h=>hdr.appendChild(el("th", {}, h)));
    tbl.appendChild(el("thead")).appendChild(hdr);
    const tb = tbl.appendChild(el("tbody"));
    for(const r of rows){
      const tr = el("tr");
      tr.appendChild(el("td", {}, nodeLabel(r.peer)));
      tr.appendChild(el("td", {}, r.activePath || ""));
      tr.appendChild(el("td", {}, r.hops ? r.hops + "h" : "✕"));
      tr.appendChild(el("td", {}, r.sentBytes ? ((r.recvBytes/1024).toFixed(1) + " / " + (r.sentBytes/1024).toFixed(1) + " KB") : "—"));
      tr.appendChild(el("td", {}, r.sentPackets ? (r.recvPackets + "/" + r.sentPackets) : "—"));
      tr.appendChild(el("td", {}, r.sentBytes ? ((r.maxContigBytes/1024).toFixed(1) + " KB") : "—"));
      tr.appendChild(el("td", {}, r.rttMs ? r.rttMs.toFixed(1) + "ms" : "—"));
      const dtd = el("td", {});
      if(r.directBulk){
        dtd.appendChild(bulkBadge(r.directBulk));
      } else {
        dtd.textContent = r.hops === 1 ? "same" : "—";
      }
      tr.appendChild(dtd);
      const std = el("td", {});
      std.appendChild(bulkBadge(r.state ? r : null));
      tr.appendChild(std);
      tb.appendChild(tr);
    }
  }

  function renderLocal(st, map){
    const pt = document.getElementById("peersTbl");
    pt.textContent = "";
    const upMeta = document.getElementById("uplinkMeta");
    if(st && st.uplinks && st.uplinks.length){
      upMeta.textContent = st.uplinks.map(u=>u.name + "(" + u.local + (u.mark ? " " + u.mark : "") + ") obs=" + (u.observed||[]).join(",")).join(" | ");
    } else {
      upMeta.textContent = "single uplink";
    }
    if(st && st.peers){
      const hdr = el("tr");
      ["peer","path","rtt","loss","32K","remote","fwd"].forEach(h=>hdr.appendChild(el("th", {}, h)));
      pt.appendChild(el("thead")).appendChild(hdr);
      const tb = pt.appendChild(el("tbody"));
      for(const p of st.peers){
        const tr = el("tr");
        tr.appendChild(el("td", {}, (p.vpnAddrs||[]).map(nodeLabel).join(",")));
        tr.appendChild(el("td", {}, p.path + (p.uplink ? " u" + p.uplink : "")));
        tr.appendChild(el("td", {}, p.rttMs !== undefined ? p.rttMs.toFixed(1) : ""));
        tr.appendChild(el("td", {}, p.lossPct !== undefined ? p.lossPct.toFixed(0) + "%" : ""));
        const btd = el("td", {});
        btd.appendChild(bulkBadge(p.bulk));
        tr.appendChild(btd);
        tr.appendChild(el("td", {}, p.remote || ""));
        tr.appendChild(el("td", {}, (p.forwardingFor||[]).length ? String(p.forwardingFor.length) : ""));
        tb.appendChild(tr);
      }
    }

    const lt = document.getElementById("lhTbl");
    lt.textContent = "";
    if(st && st.lighthouses && st.lighthouses.length){
      const hdr = el("tr");
      ["lighthouse","source","state","from","seen"].forEach(h=>hdr.appendChild(el("th", {}, h)));
      lt.appendChild(el("thead")).appendChild(hdr);
      const tb = lt.appendChild(el("tbody"));
      for(const l of st.lighthouses){
        const tr = el("tr");
        tr.appendChild(el("td", {}, l.vpn));
        tr.appendChild(el("td", {}, l.source));
        tr.appendChild(el("td", {}, l.state));
        tr.appendChild(el("td", {}, (l.from||[]).map(shortIp).join(",")));
        tr.appendChild(el("td", {}, l.lastSeenS >= 0 ? l.lastSeenS + "s" : "never"));
        tb.appendChild(tr);
      }
    }

    const dt = document.getElementById("detTbl");
    dt.textContent = "";
    const dets = (map && map.detours) || [];
    document.getElementById("detMeta").textContent = dets.length + " detours";
    if(dets.length){
      const hdr = el("tr");
      ["target","via","cost ms"].forEach(h=>hdr.appendChild(el("th", {}, h)));
      dt.appendChild(el("thead")).appendChild(hdr);
      const tb = dt.appendChild(el("tbody"));
      for(const d of dets){
        const tr = el("tr");
        tr.appendChild(el("td", {}, d.target));
        tr.appendChild(el("td", {}, d.chain ? d.relay + " -> " + d.chain : d.relay));
        tr.appendChild(el("td", {}, d.costMs.toFixed(1)));
        tb.appendChild(tr);
      }
    }
  }

  async function refresh(){
    try{
      const [sr, mr, br] = await Promise.all([
        fetch("/status.json", {cache:"no-store"}),
        fetch("/map.json", {cache:"no-store"}),
        fetch("/bulk-test", {cache:"no-store"})
      ]);
      lastStatus = sr.ok ? await sr.json() : null;
      lastMap = mr.ok ? await mr.json() : {rows:[], detours:[]};
      lastBulk = br.ok ? await br.json() : lastBulk;
      rebuildNames(lastStatus, lastMap);
      const rows = (lastMap && lastMap.rows ? lastMap.rows.slice() : []).sort((a,b)=>ipNum(a.origin)-ipNum(b.origin));
      lastModel = buildHopModel(rows);
      renderHeader(lastStatus);
      renderGraph(lastMap);
      renderMatrix(lastMap);
      renderBulk(lastStatus, lastBulk);
      renderLocal(lastStatus, lastMap);
      document.getElementById("stamp").textContent = "updated " + new Date().toLocaleTimeString();
    }catch(err){
      document.getElementById("stamp").textContent = "fetch error: " + err.message;
    }
  }

  async function runBulkTest(){
    const btn = document.getElementById("bulkBtn");
    const meta = document.getElementById("bulkMeta");
    btn.disabled = true;
    btn.textContent = "Testing 32 KB...";
    meta.textContent = "sending 30x1152B (~34.5 KB) bursts to all peers...";
    try{
      const resp = await fetch("/bulk-test", {method:"POST"});
      const data = await resp.json().catch(()=>({}));
      if(resp.status === 429){
        meta.textContent = "cooldown active — retry in " + (data.retryAfterS || "a few") + "s";
      } else if(resp.status === 409){
        meta.textContent = "bulk test already running";
      } else if(!resp.ok){
        meta.textContent = "bulk test error: " + (data.error || resp.status);
      } else {
        lastBulk = data;
        await refresh();
      }
    }catch(err){
      meta.textContent = "bulk test failed: " + err.message;
    }finally{
      btn.disabled = false;
      btn.textContent = "Test 32 KB";
    }
  }

  document.getElementById("bulkBtn").addEventListener("click", runBulkTest);
  document.getElementById("refreshBtn").addEventListener("click", refresh);
  document.getElementById("edgeFilter").addEventListener("change", ()=>renderGraph(lastMap));
  document.getElementById("matMode").addEventListener("click", (e)=>{
    const btn = e.target.closest("button[data-mode]");
    if(!btn) return;
    matMode = btn.getAttribute("data-mode");
    document.querySelectorAll("#matMode button").forEach(b=>b.classList.toggle("active", b === btn));
    if(lastMap) renderMatrix(lastMap);
  });
  document.getElementById("toggleAuto").addEventListener("click", (e)=>{
    auto = !auto;
    e.target.textContent = auto ? "pause" : "resume";
    if(auto) refresh();
  });
  refresh();
  timer = setInterval(()=>{ if(auto) refresh(); }, 5000);
})();
</script>
</body>
</html>
`
