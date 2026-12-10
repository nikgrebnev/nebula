package nebula

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/slackhq/nebula/config"
)

// A status endpoint answers "what is this node doing right now" over HTTP:
// which peers it holds, which path each peer's traffic is on, and which relays
// it carries for others.
//
// It exists because the only other way to ask was to ssh to every node and grep
// the log for the last decision. That does not scale past a handful of hosts,
// it cannot be watched over time, and a log line is the past tense of a
// decision rather than the current state. Prometheus stats next door answer
// "how much", not "through whom" — topology is not a counter.
//
// Bind it to the nebula address and the endpoint is reachable from inside the
// overlay and nowhere else, which is the right blast radius for something that
// lists your peers.
type statusServer struct {
	l            *slog.Logger
	ctx          context.Context
	c            *config.C
	ctrl         *Control
	buildVersion string
	started      time.Time

	mu     sync.Mutex
	listen string
	srv    *http.Server
}

func newStatusServerFromConfig(ctx context.Context, l *slog.Logger, c *config.C, ctrl *Control, buildVersion string) (*statusServer, error) {
	s := &statusServer{
		l:            l,
		ctx:          ctx,
		c:            c,
		ctrl:         ctrl,
		buildVersion: buildVersion,
		started:      time.Now(),
	}
	if err := s.reload(c); err != nil {
		return nil, err
	}
	c.RegisterReloadCallback(func(c *config.C) {
		if err := s.reload(c); err != nil {
			s.l.Error("Failed to reload status listener from config", "error", err)
		}
	})
	return s, nil
}

// reload records the wanted address. A changed address takes effect on the next
// Start; a running listener is left alone rather than dropped mid-flight, since
// nothing depends on the endpoint being restarted promptly.
func (s *statusServer) reload(c *config.C) error {
	addr := c.GetString("status.listen", "")
	if addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("status.listen is not host:port: %w", err)
		}
	}
	s.mu.Lock()
	s.listen = addr
	s.mu.Unlock()
	return nil
}

func (s *statusServer) Start() {
	s.mu.Lock()
	addr := s.listen
	if addr == "" || s.srv != nil || s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	mux := newStatusMux(s)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	s.srv = srv
	s.mu.Unlock()

	go func() {
		s.l.Info("Status listener started", "listen", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.l.Error("Status listener stopped", "error", err)
		}
	}()
	go func() {
		<-s.ctx.Done()
		s.Stop()
	}()
}

// newStatusMux builds the routes. /map.json is registered always, before "/":
// without it a node would answer 302 to /status instead of a plain 404.
func newStatusMux(s *statusServer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/status.json", s.serveJSON)
	mux.HandleFunc("/status", s.serveHTML)
	mux.HandleFunc("/map.json", mapHandler(s.l, s.mapView))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/status", http.StatusFound)
	})
	return mux
}

func (s *statusServer) Stop() {
	s.mu.Lock()
	srv := s.srv
	s.srv = nil
	s.mu.Unlock()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// statusPeer is one peer as the endpoint reports it. It is deliberately not
// ControlHostInfo: that carries the whole certificate, which is bulk nobody
// reads when the question is "which way does this peer's traffic go".
type statusPeer struct {
	VpnAddrs []netip.Addr `json:"vpnAddrs"`
	Path     string       `json:"path"`
	// Remote and PinnedRelay are strings, not netip types: `omitempty` does
	// nothing for a struct, so an unset address would ship as "" and leave the
	// reader guessing whether it is absent or empty.
	Remote      string `json:"remote,omitempty"`
	PinnedRelay string `json:"pinnedRelay,omitempty"`
	// PinnedChainNext is the second relay when the pin is a chain.
	PinnedChainNext string `json:"pinnedChainNext,omitempty"`
	// ChainsThroughMe counts the chain links on the tunnel to this peer:
	// chains this node carries as a relay.
	ChainsThroughMe int          `json:"chainsThroughMe,omitempty"`
	RelaysToMe      []netip.Addr `json:"relaysToMe,omitempty"`
	// ForwardingFor is traffic this node CARRIES for others. Reporting the
	// mixed relay list here instead would credit every node that merely uses a
	// relay with carrying one.
	ForwardingFor []netip.Addr `json:"forwardingFor,omitempty"`
	Messages      uint64       `json:"messages"`
	// RttMs and LossPct describe the current path. Pointers, so that "never
	// measured" is told apart from a real 0.
	RttMs   *float64     `json:"rttMs,omitempty"`
	LossPct *float64     `json:"lossPct,omitempty"`
	Paths   []statusPath `json:"paths,omitempty"`
	// Uplink is the socket a direct path leaves from; absent means the
	// primary one, and it is never set for a relayed peer.
	Uplink uint32 `json:"uplink,omitempty"`
}

// statusPath is one way to reach a peer. Chain is the second relay of a path
// through two relays (block 4); Uplink is the socket of a direct path, absent
// for the primary one (block 5). Both were declared early so readers of status.json did not have to
// change their parsing three times.
type statusPath struct {
	Via     string  `json:"via"` // "direct" or the relay address
	Chain   string  `json:"chain,omitempty"`
	Uplink  uint32  `json:"uplink,omitempty"`
	RttMs   float64 `json:"rttMs,omitempty"`
	LossPct float64 `json:"lossPct"`
	AgeS    int     `json:"ageS"`
}

type statusReport struct {
	Version      string       `json:"version"`
	Uptime       string       `json:"uptime"`
	AmRelay      bool         `json:"amRelay"`
	AmLighthouse bool         `json:"amLighthouse"`
	Peers        []statusPeer `json:"peers"`
	Counts       statusCounts `json:"counts"`
	// Lighthouses is what the node knows of lighthouses, from the roster
	// block; absent when that block is off.
	Lighthouses []ControlLighthouse `json:"lighthouses,omitempty"`
	// Detours are the detours this process computed from its map (049c).
	Detours []ControlDetour `json:"detours,omitempty"`
	// Uplinks are the sockets of listen.uplinks; absent without the key.
	Uplinks []statusUplink `json:"uplinks,omitempty"`
}

// statusUplink is one uplink socket. Mark is hex because that is how ip rule
// and the config write it, so the two can be compared by eye.
type statusUplink struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Local string `json:"local"` // LocalAddr of the socket
	Mark  string `json:"mark"`  // "0x5b"; "" when the socket has none
	// Observed are the live addresses lighthouses see this uplink at.
	Observed []string `json:"observed,omitempty"`
}

func statusUplinksOf(ups []ControlUplink) []statusUplink {
	var out []statusUplink
	for _, u := range ups {
		su := statusUplink{Index: u.Index, Name: u.Name}
		if u.Local.IsValid() {
			su.Local = u.Local.String()
		}
		if u.Mark != 0 {
			su.Mark = fmt.Sprintf("%#x", u.Mark)
		}
		for _, a := range u.Observed {
			su.Observed = append(su.Observed, a.String())
		}
		out = append(out, su)
	}
	return out
}

type statusCounts struct {
	Peers           int `json:"peers"`
	Direct          int `json:"direct"`
	Relayed         int `json:"relayed"`
	Pinned          int `json:"pinned"`
	RelaysThroughMe int `json:"relaysThroughMe"`
	// ChainsThroughMe is the sum over peers; absent while no chain runs.
	ChainsThroughMe int `json:"chainsThroughMe,omitempty"`
}

// describePath names the path a peer's traffic takes, using the same order of
// preference the send path itself uses: a measured pin wins, then a direct
// remote, then whatever relay is on hand.
func describePeerPath(h ControlHostInfo) string {
	if h.PinnedRelay.IsValid() {
		if h.PinnedChainNext.IsValid() {
			return "relay " + h.PinnedRelay.String() + " → " + h.PinnedChainNext.String() + " (chain)"
		}
		return "relay " + h.PinnedRelay.String() + " (measured)"
	}
	if h.CurrentRemote.IsValid() {
		return "direct"
	}
	if len(h.CurrentRelaysToMe) > 0 {
		return "relay " + h.CurrentRelaysToMe[0].String()
	}
	return "unknown"
}

// statusPathsOf converts a peer's path numbers and picks out those of the
// current path. A current path whose rounds were all lost has a loss figure
// but no RTT.
func statusPathsOf(h ControlHostInfo) (rtt, loss *float64, paths []statusPath) {
	for _, ps := range h.Paths {
		sp := statusPath{Via: "direct", Uplink: uint32(ps.Uplink), LossPct: ps.LossPct, AgeS: ps.AgeS}
		if ps.Via.IsValid() {
			sp.Via = ps.Via.String()
		}
		if ps.Chain.IsValid() {
			sp.Chain = ps.Chain.String()
		}
		if ps.HaveRtt {
			sp.RttMs = ps.RttMs
		}
		paths = append(paths, sp)
		if ps.Current {
			l := ps.LossPct
			loss = &l
			if ps.HaveRtt {
				r := ps.RttMs
				rtt = &r
			}
		}
	}
	return rtt, loss, paths
}

func (s *statusServer) report() statusReport {
	return buildStatusReport(
		s.ctrl.ListHostmapHosts(false),
		s.buildVersion,
		time.Since(s.started).Truncate(time.Second).String(),
		s.c.GetBool("relay.am_relay", false),
		s.c.GetBool("lighthouse.am_lighthouse", false),
		s.ctrl.Lighthouses(),
		s.ctrl.Detours(),
		s.ctrl.ListUplinks(),
	)
}

// buildStatusReport is split out from report so the shape of the answer can be
// tested without standing up a whole node.
func buildStatusReport(hosts []ControlHostInfo, version, uptime string, amRelay, amLighthouse bool, lighthouses []ControlLighthouse, detours []ControlDetour, uplinks []ControlUplink) statusReport {
	rep := statusReport{
		Version:      version,
		Uptime:       uptime,
		AmRelay:      amRelay,
		AmLighthouse: amLighthouse,
		Peers:        make([]statusPeer, 0, len(hosts)),
		Lighthouses:  lighthouses,
		Detours:      detours,
		Uplinks:      statusUplinksOf(uplinks),
	}
	for _, h := range hosts {
		p := statusPeerOf(h)
		rep.Peers = append(rep.Peers, p)
		rep.Counts.Peers++
		if p.PinnedRelay != "" {
			rep.Counts.Pinned++
		}
		if p.Path == "direct" {
			rep.Counts.Direct++
		} else if p.Path != "unknown" {
			rep.Counts.Relayed++
		}
		rep.Counts.RelaysThroughMe += len(h.ForwardingFor)
		rep.Counts.ChainsThroughMe += h.ChainsThroughMe
	}
	return rep
}

// statusPeerOf is one peer's line of the status report.
func statusPeerOf(h ControlHostInfo) statusPeer {
	p := statusPeer{
		VpnAddrs:      h.VpnAddrs,
		Path:          describePeerPath(h),
		RelaysToMe:    h.CurrentRelaysToMe,
		ForwardingFor: h.ForwardingFor,
		Messages:      h.MessageCounter,
	}
	if h.CurrentRemote.IsValid() {
		p.Remote = h.CurrentRemote.String()
	}
	if h.PinnedRelay.IsValid() {
		p.PinnedRelay = h.PinnedRelay.String()
	}
	if h.PinnedChainNext.IsValid() {
		p.PinnedChainNext = h.PinnedChainNext.String()
	}
	if p.Path == "direct" {
		p.Uplink = uint32(h.CurrentUplink)
	}
	p.ChainsThroughMe = h.ChainsThroughMe
	p.RttMs, p.LossPct, p.Paths = statusPathsOf(h)
	return p
}

func (s *statusServer) serveJSON(w http.ResponseWriter, r *http.Request) {
	if err := writeStatusJSON(w, s.report()); err != nil {
		s.l.Error("Failed to write status json", "error", err)
	}
}

// writeStatusJSON is split out from the handler for the same reason
// buildStatusReport is split out from report: so the shape of what goes on the
// wire can be tested without standing up a node.
func writeStatusJSON(w http.ResponseWriter, rep statusReport) error {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

var statusTmpl = template.Must(template.New("status").Funcs(template.FuncMap{"deref": func(p *float64) float64 { return *p }}).Parse(`<!doctype html>
<meta charset="utf-8"><title>nebula status</title>
<style>
body{font:14px/1.4 system-ui,sans-serif;margin:2rem;color:#222}
table{border-collapse:collapse}th,td{padding:.25rem .6rem;border-bottom:1px solid #ddd;text-align:left}
th{background:#f4f4f4}td.n{text-align:right;font-variant-numeric:tabular-nums}
.d{color:#0a0}.r{color:#b60}
</style>
<h1>nebula {{.Version}}</h1>
<p>uptime {{.Uptime}}{{if .AmLighthouse}} · lighthouse · <a href="/map.json">map.json</a>{{end}}{{if .AmRelay}} · relay{{end}}<br>
peers {{.Counts.Peers}} · direct {{.Counts.Direct}} · relayed {{.Counts.Relayed}} ·
pinned {{.Counts.Pinned}} · relaying for {{.Counts.RelaysThroughMe}}</p>
<table><tr><th>peer<th>path<th>rtt ms<th>loss %<th>remote<th>relays to me<th>relaying through me<th>messages</tr>
{{range .Peers}}<tr>
<td>{{range .VpnAddrs}}{{.}} {{end}}
<td class="{{if eq .Path "direct"}}d{{else}}r{{end}}">{{.Path}}{{if and (eq .Path "direct") .Uplink}} / uplink {{.Uplink}}{{end}}
<td class="n">{{if .RttMs}}{{printf "%.1f" (deref .RttMs)}}{{end}}
<td class="n">{{if .LossPct}}{{printf "%.1f" (deref .LossPct)}}{{end}}
<td>{{.Remote}}
<td>{{range .RelaysToMe}}{{.}} {{end}}
<td>{{range .ForwardingFor}}{{.}} {{end}}
<td class="n">{{.Messages}}
</tr>{{end}}</table>
{{if .Lighthouses}}<h2>lighthouses</h2>
<table><tr><th>vpn<th>source<th>state<th>addrs<th>from<th>last seen</tr>
{{range .Lighthouses}}<tr>
<td>{{.VpnAddr}}
<td>{{.Source}}
<td>{{.State}}
<td>{{range .Addrs}}{{.}} {{end}}
<td>{{range .From}}{{.}} {{end}}
<td class="n">{{if lt .LastSeenS 0}}never{{else}}{{.LastSeenS}} s{{end}}
</tr>{{end}}</table>
{{end}}`))

func (s *statusServer) serveHTML(w http.ResponseWriter, r *http.Request) {
	if err := writeStatusHTML(w, s.report()); err != nil {
		s.l.Error("Failed to write status html", "error", err)
	}
}

// writeStatusHTML renders the same report as the JSON endpoint. Kept separate
// from the handler so the template is exercised by tests: a template that fails
// to execute would otherwise only show up as a half written page in production.
func writeStatusHTML(w http.ResponseWriter, rep statusReport) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return statusTmpl.Execute(w, rep)
}
