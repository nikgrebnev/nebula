package nebula

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/slackhq/nebula/config"
)

const maxVpnPanelBodyBytes = 64 << 10

type vpnPanelPeerSummary struct {
	Total   int `json:"total"`
	Direct  int `json:"direct"`
	Relayed int `json:"relayed"`
	Lossy   int `json:"lossy"`
	BulkCut int `json:"bulkCut"`
}

type vpnPanelExitClient struct {
	DefaultEnabled   bool           `json:"defaultEnabled"`
	ActiveExit       string         `json:"activeExit,omitempty"`
	Exits            []string       `json:"exits"`
	AutoFailover     bool           `json:"autoFailover"`
	AutoFailback     bool           `json:"autoFailback"`
	LastSwitchReason string         `json:"lastSwitchReason,omitempty"`
	LastSwitchAt     string         `json:"lastSwitchAt,omitempty"`
	AvailableExits   []ExitNodeView `json:"availableExits"`
}

type vpnPanelPeerView struct {
	Name    string   `json:"name,omitempty"`
	VPNIP   string   `json:"vpnIP"`
	Remote  string   `json:"remote,omitempty"`
	Via     string   `json:"via,omitempty"`
	Chain   string   `json:"chain,omitempty"`
	Uplink  uint32   `json:"uplink,omitempty"`
	RTTMs   *float64 `json:"rttMs,omitempty"`
	LossPct *float64 `json:"lossPct,omitempty"`
	Bulk    string   `json:"bulk,omitempty"`
}

type vpnPanelBypassRoute struct {
	CIDR    string `json:"cidr"`
	Source  string `json:"source"`
	Comment string `json:"comment,omitempty"`
}

type vpnPanelState struct {
	Self               string                `json:"self,omitempty"`
	SelfName           string                `json:"selfName,omitempty"`
	TunDev             string                `json:"tunDev,omitempty"`
	Uplinks            []statusUplink        `json:"uplinks"`
	Lighthouses        []ControlLighthouse   `json:"lighthouses"`
	PeerSummary        vpnPanelPeerSummary   `json:"peerSummary"`
	LocalExitNat       *statusExitNat        `json:"localExitNat,omitempty"`
	OSStatus           vpnOSStatus           `json:"osStatus"`
	ExitClient         vpnPanelExitClient    `json:"exitClient"`
	Killswitch         bool                  `json:"killswitch"`
	BlockIPv6          bool                  `json:"blockIPv6"`
	ManageDNS          bool                  `json:"manageDNS"`
	DNSServers         []string              `json:"dnsServers"`
	BypassCIDRs        []string              `json:"bypassCIDRs"`
	SplitRoutes        []ExitSplitRoute      `json:"splitRoutes"`
	DirectPeers        []vpnPanelPeerView    `json:"directPeers"`
	RelayedPeers       []vpnPanelPeerView    `json:"relayedPeers"`
	DirectBypassRoutes []vpnPanelBypassRoute `json:"directBypassRoutes"`
}

type vpnPanelUpdateRequest struct {
	DefaultEnabled *bool     `json:"defaultEnabled,omitempty"`
	Exits          *[]string `json:"exits,omitempty"`
	ActiveExit     *string   `json:"activeExit,omitempty"`
	AutoFailover   *bool     `json:"autoFailover,omitempty"`
	AutoFailback   *bool     `json:"autoFailback,omitempty"`
	Killswitch     *bool     `json:"killswitch,omitempty"`
	BlockIPv6      *bool     `json:"blockIPv6,omitempty"`
	ManageDNS      *bool     `json:"manageDNS,omitempty"`
	DNSServers     *[]string `json:"dnsServers,omitempty"`
	BypassCIDRs    *[]string `json:"bypassCIDRs,omitempty"`
}

type vpnPanelSelectExitRequest struct {
	Exit       string `json:"exit"`
	ActiveExit string `json:"activeExit"`
}

type vpnPanelSplitRouteInput struct {
	CIDR    string `json:"cidr"`
	Via     string `json:"via,omitempty"`
	Direct  bool   `json:"direct,omitempty"`
	Comment string `json:"comment,omitempty"`
}

type vpnPanelSplitRequest struct {
	SplitRoutes []vpnPanelSplitRouteInput `json:"splitRoutes"`
}

// vpnPanel serves a strictly loopback-bound local HTTP control panel for
// managing exit_client Active-Standby routing, split routing, and host OS
// killswitch/DNS integration.
type vpnPanel struct {
	l         *slog.Logger
	ctx       context.Context
	c         *config.C
	ctrl      *Control
	driver    vpnOSDriver
	csrfToken string

	applyMu sync.Mutex

	mu          sync.Mutex
	cfg         vpnPanelConfig
	killswitch  bool
	blockIPv6   bool
	manageDNS   bool
	dnsServers  []netip.Addr
	bypassCIDRs []netip.Prefix
	srv         *http.Server
	boundAddr   string
	boundPort   string
	stopCh      chan struct{}
	started     bool
	closed      bool
	wg          sync.WaitGroup
}

func newVpnPanelFromConfig(ctx context.Context, l *slog.Logger, c *config.C, ctrl *Control, cfg vpnPanelConfig, driver vpnOSDriver) (*vpnPanel, error) {
	if err := validateLoopbackListen(cfg.Listen); err != nil {
		return nil, err
	}
	if l == nil {
		l = slog.Default()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if driver == nil {
		driver = newVpnOSDriver(l, cfg.StateDir)
	}
	token, err := generateCSRFToken()
	if err != nil {
		return nil, err
	}
	p := &vpnPanel{
		l:           l,
		ctx:         ctx,
		c:           c,
		ctrl:        ctrl,
		driver:      driver,
		csrfToken:   token,
		cfg:         cfg,
		dnsServers:  slices.Clone(cfg.DNS),
		bypassCIDRs: slices.Clone(cfg.BypassCIDRs),
		stopCh:      make(chan struct{}),
	}
	if c != nil {
		c.RegisterReloadCallback(p.reloadConfig)
	}
	return p, nil
}

func (p *vpnPanel) reloadConfig(c *config.C, r *config.Reload) {
	if r != nil {
		r.RestartRequiredIfChanged("vpn_panel.enabled", "vpn_panel.listen", "vpn_panel.state_dir")
	}
	if !c.HasChanged("vpn_panel.dns") && !c.HasChanged("vpn_panel.bypass_cidrs") {
		return
	}
	dns, err := parseVpnPanelDNS(c)
	if err != nil {
		p.l.Error("Failed to reload vpn_panel.dns", "error", err)
		if r != nil {
			r.Failed()
		}
		return
	}
	bypass, err := parseVpnPanelBypassCIDRs(c)
	if err != nil {
		p.l.Error("Failed to reload vpn_panel.bypass_cidrs", "error", err)
		if r != nil {
			r.Failed()
		}
		return
	}
	p.mu.Lock()
	p.dnsServers = dns
	p.bypassCIDRs = bypass
	p.mu.Unlock()
	p.l.Info("Reloaded vpn_panel defaults", "dnsCount", len(dns), "bypassCount", len(bypass))
}

func (p *vpnPanel) Start() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.started || p.closed || p.ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	addr := p.cfg.Listen
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.mu.Unlock()
		p.l.Error("Failed to start vpn_panel listener", "listen", addr, "error", err)
		return
	}
	p.started = true
	p.boundAddr = ln.Addr().String()
	if _, port, err := net.SplitHostPort(p.boundAddr); err == nil {
		p.boundPort = port
	}
	srv := &http.Server{
		Handler:           p.handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	p.srv = srv
	p.wg.Add(2)
	p.mu.Unlock()

	go func() {
		defer p.wg.Done()
		p.l.Info("VPN control panel listening", "url", "http://"+p.boundAddr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.l.Error("VPN control panel listener stopped", "error", err)
		}
	}()
	go func() {
		defer p.wg.Done()
		select {
		case <-p.ctx.Done():
			p.shutdownHTTP()
		case <-p.stopCh:
		}
	}()
}

func (p *vpnPanel) shutdownHTTP() {
	p.mu.Lock()
	srv := p.srv
	p.srv = nil
	p.mu.Unlock()
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// Close shuts down the HTTP listener, waits for background goroutines, and
// restores any OS routes, PF killswitch, or DNS changes applied by the panel.
func (p *vpnPanel) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.stopCh)
	p.mu.Unlock()

	p.shutdownHTTP()
	p.wg.Wait()

	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.driver != nil {
		return p.driver.Restore()
	}
	return nil
}

func (p *vpnPanel) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.serveIndex)
	mux.HandleFunc("/api/state", p.serveState)
	mux.HandleFunc("/api/vpn", p.serveVpnUpdate)
	mux.HandleFunc("/api/exit/select", p.serveSelectExit)
	mux.HandleFunc("/api/split", p.serveSplitUpdate)
	mux.HandleFunc("/api/external-ip", p.serveExternalIP)
	return p.securityMiddleware(mux)
}

func (p *vpnPanel) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		p.mu.Lock()
		boundPort := p.boundPort
		p.mu.Unlock()

		if !isLoopbackHostHeader(r.Host, boundPort) {
			writePanelError(w, r, http.StatusForbidden, "forbidden host header")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !p.checkCSRFToken(r.Header.Get("X-Nebula-Token")) {
				writePanelError(w, r, http.StatusForbidden, "invalid or missing X-Nebula-Token")
				return
			}
			if !checkOriginMatchesHost(r.Header.Get("Origin"), r.Host) {
				writePanelError(w, r, http.StatusForbidden, "forbidden origin header")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (p *vpnPanel) checkCSRFToken(got string) bool {
	if len(got) != len(p.csrfToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(p.csrfToken)) == 1
}

func (p *vpnPanel) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(renderVpnPanelHTML(p.csrfToken)))
}

func (p *vpnPanel) serveState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		return
	}
	writePanelJSON(w, http.StatusOK, p.buildState(time.Now()))
}

func (p *vpnPanel) serveVpnUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelUpdateRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	ec := p.exitClient()
	if ec == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "exit_client is unavailable")
		return
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	code, err := p.applyVpnUpdateLocked(ec, req)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, p.buildState(time.Now()))
}

func (p *vpnPanel) applyVpnUpdateLocked(ec *exitClient, req vpnPanelUpdateRequest) (int, error) {
	ecUpdate, err := buildExitClientUpdate(req)
	if err != nil {
		return http.StatusBadRequest, err
	}

	p.mu.Lock()
	nextKS := p.killswitch
	nextV6 := p.blockIPv6
	nextManageDNS := p.manageDNS
	nextDNS := slices.Clone(p.dnsServers)
	nextBypass := slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	if req.Killswitch != nil {
		nextKS = *req.Killswitch
	}
	if req.BlockIPv6 != nil {
		nextV6 = *req.BlockIPv6
	}
	if req.ManageDNS != nil {
		nextManageDNS = *req.ManageDNS
	}
	if req.DNSServers != nil {
		if nextDNS, err = parseDNSAddrStrings("dnsServers", *req.DNSServers); err != nil {
			return http.StatusBadRequest, err
		}
	}
	if req.BypassCIDRs != nil {
		if nextBypass, err = parseBypassPrefixStrings("bypassCIDRs", *req.BypassCIDRs); err != nil {
			return http.StatusBadRequest, err
		}
	}

	prevSnap := ec.Snapshot(time.Now())
	if err := ec.Configure(ecUpdate); err != nil {
		return http.StatusBadRequest, err
	}
	newSnap := ec.Snapshot(time.Now())
	if newSnap.DefaultEnabled && !newSnap.ActiveExit.IsValid() {
		_ = ec.Configure(rollbackUpdateFromSnapshot(prevSnap))
		return http.StatusBadRequest, errors.New("cannot enable VPN without at least one exit node")
	}

	applyReq := p.buildOSApplyRequest(newSnap, nextKS, nextV6, nextManageDNS, nextDNS, nextBypass)
	if err := p.applyOS(applyReq); err != nil {
		_ = ec.Configure(rollbackUpdateFromSnapshot(prevSnap))
		return http.StatusInternalServerError, fmt.Errorf("OS apply failed (rolled back): %w", err)
	}

	p.mu.Lock()
	p.killswitch = nextKS
	p.blockIPv6 = nextV6
	p.manageDNS = nextManageDNS
	p.dnsServers = nextDNS
	p.bypassCIDRs = nextBypass
	p.mu.Unlock()
	return http.StatusOK, nil
}

func (p *vpnPanel) serveSelectExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelSelectExitRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	raw := strings.TrimSpace(req.Exit)
	if raw == "" {
		raw = strings.TrimSpace(req.ActiveExit)
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid exit IP %q", raw))
		return
	}
	ec := p.exitClient()
	if ec == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "exit_client is unavailable")
		return
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	if err := ec.SelectActiveExit(ip); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, p.buildState(time.Now()))
}

func (p *vpnPanel) serveSplitUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req vpnPanelSplitRequest
	if err := decodePanelJSON(w, r, &req); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	routes, err := parseSplitRouteInputs(req.SplitRoutes)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	ec := p.exitClient()
	if ec == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "exit_client is unavailable")
		return
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	prevSnap := ec.Snapshot(time.Now())
	if err := ec.Configure(ExitClientUpdate{SplitRoutes: &routes}); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	p.mu.Lock()
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	newSnap := ec.Snapshot(time.Now())
	applyReq := p.buildOSApplyRequest(newSnap, ks, v6, mdns, dns, bypass)
	if err := p.applyOS(applyReq); err != nil {
		_ = ec.Configure(rollbackUpdateFromSnapshot(prevSnap))
		writePanelError(w, r, http.StatusInternalServerError, fmt.Sprintf("OS route update failed (rolled back): %v", err))
		return
	}
	writePanelJSON(w, http.StatusOK, p.buildState(time.Now()))
}

func (p *vpnPanel) serveExternalIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), externalIPTimeout)
	defer cancel()
	var res vpnExternalIPResult
	if p.driver != nil {
		res = p.driver.CheckExternalIP(ctx)
	} else {
		res = checkExternalIP(ctx, defaultExternalIPEndpoints)
	}
	writePanelJSON(w, http.StatusOK, res)
}

func (p *vpnPanel) applyOS(req vpnOSApplyRequest) error {
	if p.driver == nil {
		return nil
	}
	if req.isEmpty() {
		return p.driver.Restore()
	}
	return p.driver.Apply(req)
}

func (p *vpnPanel) buildOSApplyRequest(snap ExitClientSnapshot, ks, v6, manageDNS bool, dns []netip.Addr, bypass []netip.Prefix) vpnOSApplyRequest {
	var splitTunnel, splitDirect []netip.Prefix
	for _, r := range snap.SplitRoutes {
		if r.Direct {
			splitDirect = append(splitDirect, r.CIDR)
		} else {
			splitTunnel = append(splitTunnel, r.CIDR)
		}
	}
	return vpnOSApplyRequest{
		TunDev:           p.tunDevName(),
		DefaultViaTunnel: snap.DefaultEnabled,
		Killswitch:       ks,
		BlockIPv6:        v6,
		ManageDNS:        manageDNS,
		DNSServers:       slices.Clone(dns),
		BypassCIDRs:      slices.Clone(bypass),
		UnderlayPeers:    collectUnderlayPrefixes(p.ctrl),
		SplitTunnelCIDRs: splitTunnel,
		SplitDirectCIDRs: splitDirect,
	}
}

func (p *vpnPanel) buildState(now time.Time) vpnPanelState {
	p.mu.Lock()
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dnsStrs := addrsToStrings(p.dnsServers)
	bypassCopy := slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	var snap ExitClientSnapshot
	if ec := p.exitClient(); ec != nil {
		snap = ec.Snapshot(now)
	}
	directPeers, relayedPeers, summary := p.buildPeerViews()
	osSt := vpnOSStatus{AppliedDNS: []string{}}
	if p.driver != nil {
		osSt = p.driver.Status()
		if osSt.AppliedDNS == nil {
			osSt.AppliedDNS = []string{}
		}
	}

	st := vpnPanelState{
		TunDev:             p.tunDevName(),
		Uplinks:            p.buildUplinks(),
		Lighthouses:        p.buildLighthouses(),
		PeerSummary:        summary,
		OSStatus:           osSt,
		ExitClient:         panelExitClientOf(snap),
		Killswitch:         ks,
		BlockIPv6:          v6,
		ManageDNS:          mdns,
		DNSServers:         dnsStrs,
		BypassCIDRs:        prefixesToStrings(bypassCopy),
		SplitRoutes:        nonNilSplitRoutes(snap.SplitRoutes),
		DirectPeers:        directPeers,
		RelayedPeers:       relayedPeers,
		DirectBypassRoutes: p.buildDirectBypassRoutes(bypassCopy, snap.SplitRoutes),
	}
	if p.ctrl != nil && p.ctrl.f != nil {
		if len(p.ctrl.f.myVpnAddrs) > 0 {
			st.Self = p.ctrl.f.myVpnAddrs[0].String()
			st.SelfName = p.ctrl.certNameFor(p.ctrl.f.myVpnAddrs[0])
		}
		if p.ctrl.f.exitNat != nil {
			st.LocalExitNat = p.ctrl.f.exitNat.Status()
		}
	}
	return st
}

func (p *vpnPanel) buildUplinks() []statusUplink {
	if p.ctrl == nil || p.ctrl.f == nil {
		return []statusUplink{}
	}
	ups := p.ctrl.ListUplinks()
	if p.c != nil {
		if globalMark := p.c.GetInt("listen.so_mark", 0); globalMark != 0 {
			for i := range ups {
				if ups[i].Mark == 0 {
					ups[i].Mark = globalMark
				}
			}
		}
	}
	out := statusUplinksOf(ups)
	if out == nil {
		return []statusUplink{}
	}
	return out
}

func (p *vpnPanel) buildLighthouses() []ControlLighthouse {
	if p.ctrl == nil || p.ctrl.f == nil {
		return []ControlLighthouse{}
	}
	lhs := p.ctrl.Lighthouses()
	if len(lhs) > 0 {
		return lhs
	}
	lh := p.ctrl.f.lightHouse
	if lh == nil {
		return []ControlLighthouse{}
	}
	cfgLHs := lh.GetLighthouses()
	out := make([]ControlLighthouse, 0, len(cfgLHs))
	for _, vpn := range cfgLHs {
		entry := ControlLighthouse{
			VpnAddr:   vpn,
			Source:    "config",
			State:     "active",
			LastSeenS: -1,
		}
		lh.RLock()
		rl := lh.addrMap[vpn]
		lh.RUnlock()
		if rl != nil {
			entry.Addrs = rl.CopyAddrs(nil)
		}
		out = append(out, entry)
	}
	return out
}

func (p *vpnPanel) buildPeerViews() (direct, relayed []vpnPanelPeerView, summary vpnPanelPeerSummary) {
	direct = []vpnPanelPeerView{}
	relayed = []vpnPanelPeerView{}
	if p.ctrl == nil || p.ctrl.f == nil || p.ctrl.f.hostMap == nil {
		return direct, relayed, summary
	}
	hosts := p.ctrl.ListHostmapHosts(false)
	for _, h := range hosts {
		summary.Total++
		rtt, loss, _ := statusPathsOf(h)
		if loss != nil && *loss > 0 {
			summary.Lossy++
		}
		bulkState := ""
		if h.Bulk != nil {
			bulkState = h.Bulk.State
			if bulkState == "cut" || bulkState == "fail" {
				summary.BulkCut++
			}
		}
		view := peerViewOf(h, rtt, loss, bulkState)
		path := describePeerPath(h)
		if path == "direct" {
			summary.Direct++
			view.Uplink = uint32(h.CurrentUplink)
			direct = append(direct, view)
		} else if path != "unknown" {
			summary.Relayed++
			relayed = append(relayed, view)
		}
	}
	sortPeerViews(direct)
	sortPeerViews(relayed)
	return direct, relayed, summary
}

func peerViewOf(h ControlHostInfo, rtt, loss *float64, bulk string) vpnPanelPeerView {
	v := vpnPanelPeerView{
		RTTMs:   rtt,
		LossPct: loss,
		Bulk:    bulk,
	}
	if len(h.VpnAddrs) > 0 {
		v.VPNIP = h.VpnAddrs[0].String()
	}
	if h.Cert != nil {
		v.Name = trimOriginName(h.Cert.Name())
	}
	if h.CurrentRemote.IsValid() {
		v.Remote = h.CurrentRemote.String()
	}
	if h.PinnedRelay.IsValid() {
		v.Via = h.PinnedRelay.String()
		if h.PinnedChainNext.IsValid() {
			v.Chain = h.PinnedChainNext.String()
		}
	} else if len(h.CurrentRelaysToMe) > 0 {
		v.Via = h.CurrentRelaysToMe[0].String()
	}
	return v
}

func sortPeerViews(peers []vpnPanelPeerView) {
	slices.SortFunc(peers, func(a, b vpnPanelPeerView) int {
		return strings.Compare(a.VPNIP, b.VPNIP)
	})
}

func (p *vpnPanel) buildDirectBypassRoutes(bypass []netip.Prefix, split []ExitSplitRoute) []vpnPanelBypassRoute {
	out := make([]vpnPanelBypassRoute, 0, len(bypass)+len(split)+8)
	seen := make(map[string]struct{}, len(bypass)+len(split)+8)
	add := func(cidr, source, comment string) {
		key := source + "|" + cidr
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, vpnPanelBypassRoute{CIDR: cidr, Source: source, Comment: comment})
	}
	for _, b := range bypass {
		add(b.String(), "bypass", "bypass_cidrs")
	}
	for _, s := range split {
		if s.Direct {
			add(s.CIDR.String(), "split_direct", s.Comment)
		}
	}
	labels := p.underlayPeerLabels()
	for _, u := range collectUnderlayPrefixes(p.ctrl) {
		add(u.String(), "underlay_peer", labels[u.Addr()])
	}
	return out
}

func (p *vpnPanel) underlayPeerLabels() map[netip.Addr]string {
	labels := make(map[netip.Addr]string)
	if p.ctrl == nil || p.ctrl.f == nil {
		return labels
	}
	for _, lh := range p.buildLighthouses() {
		name := p.ctrl.certNameFor(lh.VpnAddr)
		tag := "lighthouse " + lh.VpnAddr.String()
		if name != "" {
			tag = name + " (lighthouse)"
		}
		for _, ap := range lh.Addrs {
			if ap.IsValid() {
				labels[ap.Addr().Unmap()] = tag
			}
		}
	}
	if p.ctrl.f.hostMap != nil {
		for _, h := range p.ctrl.ListHostmapHosts(false) {
			name := ""
			if h.Cert != nil {
				name = trimOriginName(h.Cert.Name())
			}
			if name == "" && len(h.VpnAddrs) > 0 {
				name = h.VpnAddrs[0].String()
			}
			if h.CurrentRemote.IsValid() {
				ip := h.CurrentRemote.Addr().Unmap()
				if _, exists := labels[ip]; !exists {
					labels[ip] = name
				}
			}
		}
	}
	return labels
}

func (p *vpnPanel) exitClient() *exitClient {
	if p.ctrl == nil || p.ctrl.f == nil {
		return nil
	}
	return p.ctrl.f.exitClient
}

func (p *vpnPanel) tunDevName() string {
	if p.ctrl != nil && p.ctrl.f != nil && p.ctrl.f.inside != nil {
		if name := p.ctrl.f.inside.Name(); name != "" {
			return name
		}
	}
	if p.c != nil {
		return p.c.GetString("tun.dev", "")
	}
	return ""
}

func buildExitClientUpdate(req vpnPanelUpdateRequest) (ExitClientUpdate, error) {
	u := ExitClientUpdate{
		DefaultEnabled: req.DefaultEnabled,
		AutoFailover:   req.AutoFailover,
		AutoFailback:   req.AutoFailback,
	}
	if req.Exits != nil {
		exits := make([]netip.Addr, 0, len(*req.Exits))
		for i, raw := range *req.Exits {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				return ExitClientUpdate{}, fmt.Errorf("exits[%d] %q: %w", i, raw, err)
			}
			exits = append(exits, ip)
		}
		u.Exits = &exits
	}
	if req.ActiveExit != nil {
		raw := strings.TrimSpace(*req.ActiveExit)
		var ip netip.Addr
		if raw != "" {
			var err error
			ip, err = netip.ParseAddr(raw)
			if err != nil {
				return ExitClientUpdate{}, fmt.Errorf("activeExit %q: %w", raw, err)
			}
		}
		u.ActiveExit = &ip
	}
	return u, nil
}

func parseSplitRouteInputs(in []vpnPanelSplitRouteInput) ([]ExitSplitRoute, error) {
	out := make([]ExitSplitRoute, 0, len(in))
	for i, item := range in {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(item.CIDR))
		if err != nil {
			return nil, fmt.Errorf("splitRoutes[%d].cidr %q: %w", i, item.CIDR, err)
		}
		rule := ExitSplitRoute{
			CIDR:    pfx.Masked(),
			Direct:  item.Direct,
			Comment: strings.TrimSpace(item.Comment),
		}
		if rawVia := strings.TrimSpace(item.Via); rawVia != "" {
			ip, err := netip.ParseAddr(rawVia)
			if err != nil {
				return nil, fmt.Errorf("splitRoutes[%d].via %q: %w", i, rawVia, err)
			}
			rule.Via = ip.Unmap()
		}
		out = append(out, rule)
	}
	return out, nil
}

func rollbackUpdateFromSnapshot(s ExitClientSnapshot) ExitClientUpdate {
	def := s.DefaultEnabled
	exits := slices.Clone(s.Exits)
	active := s.ActiveExit
	af := s.AutoFailover
	ab := s.AutoFailback
	fi := s.FailoverInterval
	ft := s.FailoverThreshold
	sr := slices.Clone(s.SplitRoutes)
	return ExitClientUpdate{
		DefaultEnabled:    &def,
		Exits:             &exits,
		ActiveExit:        &active,
		AutoFailover:      &af,
		AutoFailback:      &ab,
		FailoverInterval:  &fi,
		FailoverThreshold: &ft,
		SplitRoutes:       &sr,
	}
}

func panelExitClientOf(snap ExitClientSnapshot) vpnPanelExitClient {
	exits := addrsToStrings(snap.Exits)
	avail := snap.AvailableExits
	if avail == nil {
		avail = []ExitNodeView{}
	}
	ec := vpnPanelExitClient{
		DefaultEnabled:   snap.DefaultEnabled,
		Exits:            exits,
		AutoFailover:     snap.AutoFailover,
		AutoFailback:     snap.AutoFailback,
		LastSwitchReason: snap.LastSwitchReason,
		AvailableExits:   avail,
	}
	if snap.ActiveExit.IsValid() {
		ec.ActiveExit = snap.ActiveExit.String()
	}
	if !snap.LastSwitchAt.IsZero() {
		ec.LastSwitchAt = snap.LastSwitchAt.UTC().Format(time.RFC3339)
	}
	return ec
}

func nonNilSplitRoutes(in []ExitSplitRoute) []ExitSplitRoute {
	if in == nil {
		return []ExitSplitRoute{}
	}
	return in
}

func addrsToStrings(in []netip.Addr) []string {
	out := make([]string, len(in))
	for i, ip := range in {
		out[i] = ip.String()
	}
	return out
}

func prefixesToStrings(in []netip.Prefix) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return out
}

func decodePanelJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxVpnPanelBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writePanelJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writePanelError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writePanelJSON(w, status, map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, status)
}
