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

// statusServer serves a read-only HTTP diagnostic view of this node's active
// tunnels, selected paths (direct, relayed, or measured pin), per-path RTT/loss
// statistics, and peers actively forwarded through this node.
//
// Bind status.listen to loopback or this node's overlay IP so peer topology and
// underlay remotes are not exposed externally.
type statusServer struct {
	l            *slog.Logger
	ctx          context.Context
	c            *config.C
	ctrl         *Control
	buildVersion string
	started      time.Time

	mu        sync.Mutex
	listen    string
	boundAddr string
	bindErr   error
	closed    bool
	srv       *http.Server
}

func validateStatusListen(c *config.C) error {
	addr := c.GetString("status.listen", "")
	if addr == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("status.listen is not host:port: %w", err)
	}
	return nil
}

func newStatusServerFromConfig(ctx context.Context, l *slog.Logger, c *config.C, ctrl *Control, buildVersion string) (*statusServer, error) {
	if err := validateStatusListen(c); err != nil {
		return nil, err
	}
	s := &statusServer{
		l:            l,
		ctx:          ctx,
		c:            c,
		ctrl:         ctrl,
		buildVersion: buildVersion,
		started:      time.Now(),
		listen:       c.GetString("status.listen", ""),
	}
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		if err := validateStatusListen(c); err != nil {
			s.l.Error("Failed to reload status listener from config", "error", err)
			r.Failed()
			return
		}
		r.RestartRequiredIfChanged("status.listen")
	})
	return s, nil
}

func newStatusMux(s *statusServer) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/status.json", s.serveJSON)
	mux.HandleFunc("/status", s.serveHTML)
	mux.HandleFunc("/map.json", mapHandler(s.l, s.mapView))
	mux.HandleFunc("/map", mapUIHandler())
	mux.HandleFunc("/bulk-test", s.serveBulkTest)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/status", http.StatusFound)
	})
	return mux
}

func (s *statusServer) Start() {
	s.mu.Lock()
	addr := s.listen
	if addr == "" || s.srv != nil || s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.bindErr = err
		s.mu.Unlock()
		s.l.Error("Failed to start status listener", "listen", addr, "error", err)
		return
	}
	s.boundAddr = ln.Addr().String()
	srv := &http.Server{
		Addr:              s.boundAddr,
		Handler:           newStatusMux(s),
		ReadHeaderTimeout: 5 * time.Second,
	}
	s.srv = srv
	s.mu.Unlock()

	go func() {
		s.l.Info("Status listener started", "listen", s.boundAddr)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			s.mu.Lock()
			s.bindErr = err
			s.boundAddr = ""
			s.mu.Unlock()
			s.l.Error("Status listener stopped", "error", err)
		}
	}()
	go func() {
		<-s.ctx.Done()
		s.Stop()
	}()
}

func (s *statusServer) Stop() {
	s.mu.Lock()
	s.closed = true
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

func (s *statusServer) BoundAddr() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.bindErr != nil {
		return ""
	}
	if s.boundAddr != "" {
		return s.boundAddr
	}
	return s.listen
}

// statusPeer is a compact diagnostic summary of one peer tunnel (without the
// full certificate carried by ControlHostInfo).
type statusPeer struct {
	VpnAddrs        []netip.Addr `json:"vpnAddrs"`
	Name            string       `json:"name,omitempty"`
	Path            string       `json:"path"`
	Remote          string       `json:"remote,omitempty"`
	Remotes         []string     `json:"remotes,omitempty"`
	PinnedRelay     string       `json:"pinnedRelay,omitempty"`
	PinnedChainNext string       `json:"pinnedChainNext,omitempty"`
	ChainsThroughMe int          `json:"chainsThroughMe,omitempty"`
	RelaysToMe      []netip.Addr `json:"relaysToMe,omitempty"`
	ForwardingFor   []netip.Addr `json:"forwardingFor,omitempty"`
	Messages        uint64       `json:"messages"`
	// RttMs and LossPct describe the current path; pointers distinguish
	// unmeasured (omitted) from a measured 0.0.
	RttMs   *float64         `json:"rttMs,omitempty"`
	LossPct *float64         `json:"lossPct,omitempty"`
	Paths   []statusPath     `json:"paths,omitempty"`
	Bulk    *ControlBulkStat `json:"bulk,omitempty"`
	// Uplink is the local uplink socket a direct path leaves from; absent for the default uplink or relayed peers.
	Uplink uint32 `json:"uplink,omitempty"`
}

type statusPath struct {
	Via     string           `json:"via"` // "direct" or relay VPN address
	Chain   string           `json:"chain,omitempty"`
	Uplink  uint32           `json:"uplink,omitempty"`
	RttMs   float64          `json:"rttMs,omitempty"`
	LossPct float64          `json:"lossPct"`
	AgeS    int              `json:"ageS"`
	Bulk    *ControlBulkStat `json:"bulk,omitempty"`
}

type statusReport struct {
	Version      string              `json:"version"`
	Self         string              `json:"self,omitempty"`
	SelfName     string              `json:"selfName,omitempty"`
	Uptime       string              `json:"uptime"`
	AmRelay      bool                `json:"amRelay"`
	AmLighthouse bool                `json:"amLighthouse"`
	BulkGate     bool                `json:"bulkGate"`
	Peers        []statusPeer        `json:"peers"`
	Counts       statusCounts        `json:"counts"`
	Lighthouses  []ControlLighthouse `json:"lighthouses,omitempty"`
	Detours      []ControlDetour     `json:"detours,omitempty"`
	Uplinks      []statusUplink      `json:"uplinks,omitempty"`
	ExitNat      *statusExitNat      `json:"exitNat,omitempty"`
	EgressProxy  *statusEgressProxy  `json:"egressProxy,omitempty"`
	ProxyRouter  *statusProxyRouter  `json:"proxyRouter,omitempty"`
	ExitClient   *statusExitClient   `json:"exitClient,omitempty"`
}

// statusUplink describes one listen.uplinks socket for /status.json.
type statusUplink struct {
	Index    int      `json:"index"`
	Name     string   `json:"name"`
	Local    string   `json:"local"`
	Mark     string   `json:"mark"`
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
	ChainsThroughMe int `json:"chainsThroughMe,omitempty"`
}

// describePeerPath reports the path traffic currently takes for h, matching the
// send path's order of preference: measured relay pin, direct remote, relay.
func describePeerPath(h ControlHostInfo) string {
	if h.PinnedRelay.IsValid() {
		if h.PinnedChainNext.IsValid() {
			return "relay " + h.PinnedRelay.String() + " -> " + h.PinnedChainNext.String() + " (chain)"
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

// statusPathsOf converts per-path stats and extracts the current path's RTT and loss.
func statusPathsOf(h ControlHostInfo) (rtt, loss *float64, paths []statusPath) {
	for _, ps := range h.Paths {
		sp := statusPath{Via: "direct", Uplink: uint32(ps.Uplink), LossPct: ps.LossPct, AgeS: ps.AgeS, Bulk: ps.Bulk}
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
	ups := s.ctrl.ListUplinks()
	if globalMark := s.c.GetInt("listen.so_mark", 0); globalMark != 0 {
		for i := range ups {
			if ups[i].Mark == 0 {
				ups[i].Mark = globalMark
			}
		}
	}
	rep := buildStatusReport(
		s.ctrl.ListHostmapHosts(false),
		s.buildVersion,
		time.Since(s.started).Truncate(time.Second).String(),
		s.c.GetBool("relay.am_relay", false),
		s.c.GetBool("lighthouse.am_lighthouse", false),
	)
	rep.Lighthouses = s.ctrl.Lighthouses()
	rep.Detours = s.ctrl.Detours()
	rep.Uplinks = statusUplinksOf(ups)
	if s.ctrl != nil && s.ctrl.f != nil {
		if reg := s.ctrl.f.phoneRegistry; reg != nil {
			for i := range rep.Peers {
				for _, addr := range rep.Peers[i].VpnAddrs {
					if dn := reg.DisplayNameForIP(addr); dn != "" {
						rep.Peers[i].Name = dn
						break
					}
				}
			}
		}
		if len(s.ctrl.f.myVpnAddrs) > 0 {
			rep.Self = s.ctrl.f.myVpnAddrs[0].String()
			rep.SelfName = s.ctrl.certNameFor(s.ctrl.f.myVpnAddrs[0])
		}
		if s.ctrl.f.connectionManager != nil {
			rep.BulkGate = s.ctrl.f.connectionManager.bulkProbeGate.Load()
		}
		if s.ctrl.f.exitNat != nil {
			rep.ExitNat = s.ctrl.f.exitNat.Status()
		}
		if s.ctrl.f.egressProxy != nil {
			rep.EgressProxy = s.ctrl.f.egressProxy.Status()
		}
		if s.ctrl.f.proxyRouter != nil {
			rep.ProxyRouter = s.ctrl.f.proxyRouter.Status()
		}
		if s.ctrl.f.exitClient != nil {
			rep.ExitClient = s.ctrl.f.exitClient.Status(time.Now())
		}
	}
	return rep
}

func buildStatusReport(hosts []ControlHostInfo, version, uptime string, amRelay, amLighthouse bool) statusReport {
	rep := statusReport{
		Version:      version,
		Uptime:       uptime,
		AmRelay:      amRelay,
		AmLighthouse: amLighthouse,
		Peers:        make([]statusPeer, 0, len(hosts)),
	}
	for _, h := range hosts {
		p := statusPeer{
			VpnAddrs:        h.VpnAddrs,
			Path:            describePeerPath(h),
			ChainsThroughMe: h.ChainsThroughMe,
			RelaysToMe:      h.CurrentRelaysToMe,
			ForwardingFor:   h.ForwardingFor,
			Messages:        h.MessageCounter,
			Bulk:            h.Bulk,
		}
		if h.Cert != nil {
			p.Name = trimOriginName(h.Cert.Name())
		}
		if h.CurrentRemote.IsValid() {
			p.Remote = h.CurrentRemote.String()
		}
		if len(h.RemoteAddrs) > 0 {
			p.Remotes = make([]string, len(h.RemoteAddrs))
			for i, a := range h.RemoteAddrs {
				p.Remotes[i] = a.String()
			}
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
		p.RttMs, p.LossPct, p.Paths = statusPathsOf(h)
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

func (s *statusServer) serveBulkTest(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(s.ctrl.LastBulkTest()); err != nil {
			s.l.Error("Failed to write bulk test json", "error", err)
		}
	case http.MethodPost:
		rep, wait, err := s.ctrl.RunBulkTest(r.Context())
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err != nil {
			switch err {
			case errBulkTestInProgress:
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			case errBulkTestCooldown:
				sec := int(wait.Seconds()) + 1
				w.Header().Set("Retry-After", fmt.Sprintf("%d", sec))
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error(), "retryAfterS": sec})
			default:
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			}
			return
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			s.l.Error("Failed to write bulk test json", "error", err)
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *statusServer) serveJSON(w http.ResponseWriter, r *http.Request) {
	if err := writeStatusJSON(w, s.report()); err != nil {
		s.l.Error("Failed to write status json", "error", err)
	}
}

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
<p>uptime {{.Uptime}}{{if .AmLighthouse}} &middot; lighthouse{{end}} &middot; <a href="/map">map</a> &middot; <a href="/map.json">map.json</a>{{if .AmRelay}} &middot; relay{{end}}<br>
peers {{.Counts.Peers}} &middot; direct {{.Counts.Direct}} &middot; relayed {{.Counts.Relayed}} &middot;
pinned {{.Counts.Pinned}} &middot; relaying for {{.Counts.RelaysThroughMe}}</p>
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

func writeStatusHTML(w http.ResponseWriter, rep statusReport) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return statusTmpl.Execute(w, rep)
}
