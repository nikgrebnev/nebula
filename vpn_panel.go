package nebula

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/config"
)

const (
	maxVpnPanelBodyBytes        = 64 << 10
	maxPhonePanelBodyBytes      = 4 << 10
	phoneSyncPollThrottle       = 15 * time.Second
	phoneSyncManualThrottle     = 5 * time.Second
	maxPhoneIssueTTLHours       = 87600
	vpnPanelDesiredStateFile    = "desired.json"
	vpnPanelPFTokenFile         = "pf.token"
	defaultVpnNetChangeDebounce = 1 * time.Second
	defaultVpnGWPollInterval    = 2 * time.Second
)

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

type vpnPanelPhoneSummary struct {
	Enabled     bool   `json:"enabled"`
	CanIssue    bool   `json:"canIssue"`
	ActiveCount int    `json:"activeCount"`
	TotalCount  int    `json:"totalCount"`
	PoolCIDR    string `json:"poolCidr,omitempty"`
}

type vpnPanelPhonesResponse struct {
	Enabled         bool        `json:"enabled"`
	CanIssue        bool        `json:"canIssue"`
	PoolCIDR        string      `json:"poolCidr,omitempty"`
	RevokeAllBefore int64       `json:"revokeAllBefore"`
	Phones          []PhoneView `json:"phones"`
}

type vpnPanelPhoneIssueRequest struct {
	Name     string `json:"name,omitempty"`
	TTLHours int    `json:"ttlHours,omitempty"`
}

type vpnPanelPhoneReissueRequest struct {
	Fingerprint   string `json:"fingerprint"`
	TTLHours      int    `json:"ttlHours,omitempty"`
	TTLHoursSnake int    `json:"ttl_hours,omitempty"`
}

type vpnPanelPhoneRevokeRequest struct {
	Scope  string `json:"scope"`
	Target string `json:"target,omitempty"`
}

type vpnPanelPhoneRevokeResponse struct {
	OK              bool        `json:"ok"`
	RevokeAllBefore int64       `json:"revokeAllBefore"`
	Phones          []PhoneView `json:"phones"`
}

type vpnPanelPhoneRenameRequest struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
}

type vpnPanelPhoneRenameResponse struct {
	OK    bool        `json:"ok"`
	Phone PhoneRecord `json:"phone"`
}

type vpnPanelState struct {
	Self               string                `json:"self,omitempty"`
	SelfName           string                `json:"selfName,omitempty"`
	TunDev             string                `json:"tunDev,omitempty"`
	Uplinks            []statusUplink        `json:"uplinks"`
	Lighthouses        []ControlLighthouse   `json:"lighthouses"`
	PeerSummary        vpnPanelPeerSummary   `json:"peerSummary"`
	LocalExitNat       *statusExitNat        `json:"localExitNat,omitempty"`
	PhoneVpn           *vpnPanelPhoneSummary `json:"phoneVpn,omitempty"`
	OSStatus           vpnOSStatus           `json:"osStatus"`
	ExitClient         vpnPanelExitClient    `json:"exitClient"`
	AlwaysOn           bool                  `json:"alwaysOn"`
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
	AlwaysOn       *bool     `json:"alwaysOn,omitempty"`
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

// vpnPanelDesiredState is atomically persisted to <state_dir>/desired.json so
// Always-On mode can restore VPN routing and PF killswitch across restarts with
// zero traffic leak.
type vpnPanelDesiredState struct {
	AlwaysOn       bool             `json:"alwaysOn"`
	DefaultEnabled bool             `json:"defaultEnabled"`
	Exits          []string         `json:"exits"`
	ActiveExit     string           `json:"activeExit,omitempty"`
	AutoFailover   bool             `json:"autoFailover"`
	AutoFailback   bool             `json:"autoFailback"`
	Killswitch     bool             `json:"killswitch"`
	BlockIPv6      bool             `json:"blockIPv6"`
	ManageDNS      bool             `json:"manageDNS"`
	DNSServers     []string         `json:"dnsServers"`
	BypassCIDRs    []string         `json:"bypassCIDRs"`
	SplitRoutes    []ExitSplitRoute `json:"splitRoutes"`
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

	startupRecovered   bool
	netChangeCh        chan struct{}
	netChangeDebounce  time.Duration
	gwPollInterval     time.Duration
	onNetworkReapplied func()
	lastPhoneSyncReq   atomic.Int64
	exitLoadRunner     atomic.Pointer[exitLoadRunnerHolder]

	mu                sync.Mutex
	cfg               vpnPanelConfig
	alwaysOn          bool
	killswitch        bool
	blockIPv6         bool
	manageDNS         bool
	dnsServers        []netip.Addr
	bypassCIDRs       []netip.Prefix
	lastAppliedGW     string
	lastAppliedIface  string
	pendingNetReapply bool
	srv               *http.Server
	boundAddr         string
	boundPort         string
	bindErr           error
	stopCh            chan struct{}
	started           bool
	closed            bool
	wg                sync.WaitGroup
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
		l:                 l,
		ctx:               ctx,
		c:                 c,
		ctrl:              ctrl,
		driver:            driver,
		csrfToken:         token,
		cfg:               cfg,
		alwaysOn:          cfg.AlwaysOn,
		dnsServers:        slices.Clone(cfg.DNS),
		bypassCIDRs:       slices.Clone(cfg.BypassCIDRs),
		stopCh:            make(chan struct{}),
		netChangeCh:       make(chan struct{}, 1),
		netChangeDebounce: defaultVpnNetChangeDebounce,
		gwPollInterval:    defaultVpnGWPollInterval,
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
	dnsChanged := c.HasChanged("vpn_panel.dns")
	bypassChanged := c.HasChanged("vpn_panel.bypass_cidrs")
	alwaysOnChanged := c.HasChanged("vpn_panel.always_on")
	if !dnsChanged && !bypassChanged && !alwaysOnChanged {
		return
	}
	var (
		dns      []netip.Addr
		bypass   []netip.Prefix
		alwaysOn bool
		err      error
	)
	if dnsChanged {
		if dns, err = parseVpnPanelDNS(c); err != nil {
			p.l.Error("Failed to reload vpn_panel.dns", "error", err)
			if r != nil {
				r.Failed()
			}
			return
		}
	}
	if bypassChanged {
		if bypass, err = parseVpnPanelBypassCIDRs(c); err != nil {
			p.l.Error("Failed to reload vpn_panel.bypass_cidrs", "error", err)
			if r != nil {
				r.Failed()
			}
			return
		}
	}
	if alwaysOnChanged {
		if alwaysOn, err = parseExitNatBool(c, "vpn_panel.always_on", false); err != nil {
			p.l.Error("Failed to reload vpn_panel.always_on", "error", err)
			if r != nil {
				r.Failed()
			}
			return
		}
	}
	p.mu.Lock()
	if dnsChanged {
		p.dnsServers = dns
	}
	if bypassChanged {
		p.bypassCIDRs = bypass
	}
	if alwaysOnChanged {
		p.alwaysOn = alwaysOn
	}
	dnsCount, bypassCount, curAlwaysOn := len(p.dnsServers), len(p.bypassCIDRs), p.alwaysOn
	p.mu.Unlock()
	p.l.Info("Reloaded vpn_panel defaults", "alwaysOn", curAlwaysOn, "dnsCount", dnsCount, "bypassCount", bypassCount)
}

func (p *vpnPanel) Start() {
	if p == nil {
		return
	}
	p.restoreDesiredOrRecover()

	p.mu.Lock()
	if p.started || p.closed || p.ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	addr := p.cfg.Listen
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.bindErr = err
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
	p.wg.Add(3)
	p.mu.Unlock()

	go func() {
		defer p.wg.Done()
		p.l.Info("VPN control panel listening", "url", "http://"+p.boundAddr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.mu.Lock()
			p.bindErr = err
			p.boundAddr = ""
			p.mu.Unlock()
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
	go p.networkChangeLoop()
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
// restores any OS routes, PF killswitch, or DNS changes applied by the panel
// unless Always-On + Killswitch are both active (zero-leak restart mode).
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

	p.mu.Lock()
	keepKillswitch := p.alwaysOn && p.killswitch
	stateDir := p.cfg.StateDir
	p.mu.Unlock()

	if !keepKillswitch {
		keepKillswitch = p.hasPersistedAlwaysOnKillswitch(stateDir)
	}

	if keepKillswitch {
		p.l.Warn("vpn_panel always_on + killswitch active: preserving PF killswitch across shutdown/restart (manual recovery: `sudo nebula -vpn-restore` or `sudo pfctl -f /etc/pf.conf`)",
			"stateDir", stateDir,
		)
		return nil
	}
	if p.driver != nil {
		return p.driver.Restore()
	}
	return nil
}

// OnNetworkChange signals the panel that host network interfaces or routes
// changed (e.g. Wi-Fi switch on macOS). Coalesced and debounced in background.
func (p *vpnPanel) OnNetworkChange() {
	if p == nil || p.netChangeCh == nil {
		return
	}
	select {
	case p.netChangeCh <- struct{}{}:
	default:
	}
}

func (p *vpnPanel) networkChangeLoop() {
	defer p.wg.Done()
	var tickCh <-chan time.Time
	if p.driver != nil && p.driver.Capabilities().Supported && p.driver.Capabilities().RouteSupported && p.gwPollInterval > 0 {
		ticker := time.NewTicker(p.gwPollInterval)
		defer ticker.Stop()
		tickCh = ticker.C
	}
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.stopCh:
			return
		case <-p.netChangeCh:
			if !p.waitNetChangeDebounce() {
				return
			}
			// Drain any additional signal queued during the debounce window.
			p.drainNetChangeCh()
			p.reapplyOnNetworkChange()
		case <-tickCh:
			if p.pollPhysicalGateway() {
				// Drain any stale queued network-change signal so we do not
				// redundantly re-apply after the debounce window.
				p.drainNetChangeCh()
			}
		}
	}
}

func (p *vpnPanel) drainNetChangeCh() {
	if p.netChangeCh == nil {
		return
	}
	for {
		select {
		case <-p.netChangeCh:
		default:
			return
		}
	}
}

func (p *vpnPanel) isOSProtectionActive() bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	active := p.killswitch || p.blockIPv6 || p.manageDNS
	p.mu.Unlock()
	if active {
		return true
	}
	if ec := p.exitClient(); ec != nil {
		snap := ec.Snapshot(time.Now())
		if snap.DefaultEnabled || len(snap.SplitRoutes) > 0 {
			return true
		}
	}
	return false
}

// pollPhysicalGateway checks the live physical default gateway when OS-level
// protection is active, catching delayed DHCP and interface-priority switches
// (such as unplugging Ethernet while Wi-Fi is already connected) even when
// RTM_NEWADDR does not fire.
func (p *vpnPanel) pollPhysicalGateway() bool {
	if !p.isOSProtectionActive() || p.driver == nil {
		return false
	}
	gw, iface, ok := p.driver.ProbePhysicalGateway()
	if !ok {
		p.mu.Lock()
		if !p.pendingNetReapply {
			p.pendingNetReapply = true
			p.l.Info("Physical default gateway unavailable; staying fail-closed until a gateway appears")
		}
		p.mu.Unlock()
		return false
	}
	p.mu.Lock()
	needsReapply := p.pendingNetReapply || gw != p.lastAppliedGW || iface != p.lastAppliedIface
	p.mu.Unlock()
	if !needsReapply {
		return false
	}
	p.reapplyOnNetworkChange()
	return true
}

func (p *vpnPanel) waitNetChangeDebounce() bool {
	if p.netChangeDebounce <= 0 {
		return true
	}
	t := time.NewTimer(p.netChangeDebounce)
	defer t.Stop()
	select {
	case <-p.ctx.Done():
		return false
	case <-p.stopCh:
		return false
	case <-t.C:
		return true
	}
}

func (p *vpnPanel) reapplyOnNetworkChange() {
	if !p.reapplyOSOnNetworkChange() {
		return
	}
	p.mu.Lock()
	cb := p.onNetworkReapplied
	p.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (p *vpnPanel) reapplyOSOnNetworkChange() bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	var snap ExitClientSnapshot
	if ec := p.exitClient(); ec != nil {
		snap = ec.Snapshot(time.Now())
	}
	req := p.buildOSApplyRequest(snap, ks, v6, mdns, dns, bypass)
	if req.isEmpty() || p.driver == nil {
		p.mu.Lock()
		p.pendingNetReapply = false
		p.mu.Unlock()
		return false
	}
	if err := p.driver.Apply(req); err != nil {
		p.mu.Lock()
		p.pendingNetReapply = true
		p.mu.Unlock()
		if errors.Is(err, errNoPhysicalGateway) {
			p.l.Info("Physical default gateway temporarily unavailable; staying fail-closed and retrying automatically", "error", err)
		} else {
			p.l.Warn("Failed to refresh vpn_panel OS routes/PF after network change", "error", err)
		}
		return false
	}
	st := p.driver.Status()
	p.mu.Lock()
	p.lastAppliedGW = st.ActiveGW
	p.lastAppliedIface = st.ActiveIface
	p.pendingNetReapply = false
	p.mu.Unlock()
	p.l.Info("Refreshed vpn_panel OS routes/PF in-place after network change",
		"gw", st.ActiveGW,
		"iface", st.ActiveIface,
		"underlayPeers", len(req.UnderlayPeers),
		"killswitch", req.Killswitch,
	)
	return true
}

func (p *vpnPanel) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.serveIndex)
	mux.HandleFunc("/api/state", p.serveState)
	mux.HandleFunc("/api/vpn", p.serveVpnUpdate)
	mux.HandleFunc("/api/exit/select", p.serveSelectExit)
	mux.HandleFunc("/api/split", p.serveSplitUpdate)
	mux.HandleFunc("/api/external-ip", p.serveExternalIP)
	mux.HandleFunc("/api/load-test", p.serveLoadTest)
	mux.HandleFunc("/api/phones", p.servePhonesList)
	mux.HandleFunc("/api/phones/issue", p.servePhonesIssue)
	mux.HandleFunc("/api/phones/reissue", p.servePhonesReissue)
	mux.HandleFunc("/api/phones/rename", p.servePhonesRename)
	mux.HandleFunc("/api/phones/revoke", p.servePhonesRevoke)
	mux.HandleFunc("/api/phones/sync", p.servePhonesSync)
	mux.HandleFunc("/api/desktop/import/inspect", p.serveDesktopImportInspect)
	mux.HandleFunc("/api/desktop/import/save", p.serveDesktopImportSave)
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
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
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
	st, code, err := p.applyUpdateWithStatus("apply_update", req, nil)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) BoundAddr() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.bindErr != nil {
		return ""
	}
	if p.boundAddr != "" {
		return p.boundAddr
	}
	return p.cfg.Listen
}

func (p *vpnPanel) State() vpnPanelState {
	return p.buildState(time.Now())
}

func (p *vpnPanel) ApplyUpdate(req vpnPanelUpdateRequest) (vpnPanelState, error) {
	st, _, err := p.applyUpdateWithStatus("apply_update", req, nil)
	return st, err
}

func (p *vpnPanel) DisableVpn(clearSplit bool) (vpnPanelState, error) {
	off := false
	req := vpnPanelUpdateRequest{
		DefaultEnabled: &off,
		Killswitch:     &off,
		AlwaysOn:       &off,
		ManageDNS:      &off,
		BlockIPv6:      &off,
	}
	var split *[]ExitSplitRoute
	if clearSplit {
		empty := []ExitSplitRoute{}
		split = &empty
	}
	st, _, err := p.applyUpdateWithStatus("disable_vpn", req, split)
	return st, err
}

func (p *vpnPanel) logStateMutation(action string, st vpnPanelState) {
	p.l.Info("vpn_panel state updated",
		"action", action,
		"defaultEnabled", st.ExitClient.DefaultEnabled,
		"killswitch", st.Killswitch,
		"alwaysOn", st.AlwaysOn,
		"blockIPv6", st.BlockIPv6,
		"manageDNS", st.ManageDNS,
		"activeExit", st.ExitClient.ActiveExit,
		"splitCount", len(st.SplitRoutes),
	)
}

func (p *vpnPanel) applyUpdateWithStatus(action string, req vpnPanelUpdateRequest, splitRoutes *[]ExitSplitRoute) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	code, err := p.applyVpnUpdateLocked(ec, req, splitRoutes)
	if err != nil {
		return vpnPanelState{}, code, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation(action, st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) applyVpnUpdateLocked(ec *exitClient, req vpnPanelUpdateRequest, splitRoutes *[]ExitSplitRoute) (int, error) {
	ecUpdate, err := buildExitClientUpdate(req)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if splitRoutes != nil {
		ecUpdate.SplitRoutes = splitRoutes
	}

	p.mu.Lock()
	nextAlwaysOn := p.alwaysOn
	nextKS := p.killswitch
	nextV6 := p.blockIPv6
	nextManageDNS := p.manageDNS
	nextDNS := slices.Clone(p.dnsServers)
	nextBypass := slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	if req.AlwaysOn != nil {
		nextAlwaysOn = *req.AlwaysOn
	}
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
	prevAlwaysOn := p.alwaysOn
	prevKS := p.killswitch
	prevV6 := p.blockIPv6
	prevManageDNS := p.manageDNS
	prevDNS := p.dnsServers
	prevBypass := p.bypassCIDRs
	p.alwaysOn = nextAlwaysOn
	p.killswitch = nextKS
	p.blockIPv6 = nextV6
	p.manageDNS = nextManageDNS
	p.dnsServers = nextDNS
	p.bypassCIDRs = nextBypass
	p.mu.Unlock()

	if err := p.persistDesiredStateLocked(ec); err != nil {
		if nextAlwaysOn {
			p.mu.Lock()
			p.alwaysOn = prevAlwaysOn
			p.killswitch = prevKS
			p.blockIPv6 = prevV6
			p.manageDNS = prevManageDNS
			p.dnsServers = prevDNS
			p.bypassCIDRs = prevBypass
			p.mu.Unlock()
			_ = ec.Configure(rollbackUpdateFromSnapshot(prevSnap))
			_ = p.applyOS(p.buildOSApplyRequest(prevSnap, prevKS, prevV6, prevManageDNS, prevDNS, prevBypass))
			return http.StatusInternalServerError, fmt.Errorf("failed to persist Always-On desired state: %w", err)
		}
		p.l.Warn("Failed to persist vpn_panel desired state", "error", err)
	}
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
	st, code, err := p.selectExitWithStatus(ip)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) SelectExit(ip netip.Addr) (vpnPanelState, error) {
	st, _, err := p.selectExitWithStatus(ip)
	return st, err
}

func (p *vpnPanel) selectExitWithStatus(ip netip.Addr) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	if err := ec.SelectActiveExit(ip); err != nil {
		return vpnPanelState{}, http.StatusBadRequest, err
	}
	if err := p.persistDesiredStateLocked(ec); err != nil {
		p.l.Warn("Failed to persist vpn_panel desired state after exit select", "error", err)
	}
	st := p.buildState(time.Now())
	p.logStateMutation("select_exit", st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) selectExit(exitIP string) error {
	raw := strings.TrimSpace(exitIP)
	if raw == "" {
		ec := p.exitClient()
		if ec == nil {
			return errors.New("exit_client is unavailable")
		}
		p.applyMu.Lock()
		defer p.applyMu.Unlock()

		auto := netip.Addr{}
		if err := ec.Configure(ExitClientUpdate{ActiveExit: &auto}); err != nil {
			return err
		}
		if err := p.persistDesiredStateLocked(ec); err != nil {
			p.l.Warn("Failed to persist vpn_panel desired state after exit clear", "error", err)
		}
		st := p.buildState(time.Now())
		p.logStateMutation("select_exit", st)
		return nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return err
	}
	_, _, err = p.selectExitWithStatus(ip.Unmap())
	return err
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
	st, code, err := p.applySplitRoutesWithStatus(routes)
	if err != nil {
		writePanelError(w, r, code, err.Error())
		return
	}
	writePanelJSON(w, http.StatusOK, st)
}

func (p *vpnPanel) UpsertSplitRoute(rule ExitSplitRoute) (vpnPanelState, bool, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, false, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	routes, updated := upsertSplitRouteList(ec.Snapshot(time.Now()).SplitRoutes, rule)
	if _, err := p.applySplitRoutesLocked(ec, routes); err != nil {
		return vpnPanelState{}, false, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation("upsert_split_route", st)
	return st, updated, nil
}

func (p *vpnPanel) DeleteSplitRoute(cidr netip.Prefix) (vpnPanelState, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	routes, found := deleteSplitRouteList(ec.Snapshot(time.Now()).SplitRoutes, cidr)
	if !found {
		return vpnPanelState{}, fmt.Errorf("split route %s not found", cidr.Masked())
	}
	if _, err := p.applySplitRoutesLocked(ec, routes); err != nil {
		return vpnPanelState{}, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation("delete_split_route", st)
	return st, nil
}

func (p *vpnPanel) applySplitRoutesWithStatus(routes []ExitSplitRoute) (vpnPanelState, int, error) {
	ec := p.exitClient()
	if ec == nil {
		return vpnPanelState{}, http.StatusServiceUnavailable, errors.New("exit_client is unavailable")
	}

	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	code, err := p.applySplitRoutesLocked(ec, routes)
	if err != nil {
		return vpnPanelState{}, code, err
	}
	st := p.buildState(time.Now())
	p.logStateMutation("set_split_routes", st)
	return st, http.StatusOK, nil
}

func (p *vpnPanel) applySplitRoutesLocked(ec *exitClient, routes []ExitSplitRoute) (int, error) {
	prevSnap := ec.Snapshot(time.Now())
	if err := ec.Configure(ExitClientUpdate{SplitRoutes: &routes}); err != nil {
		return http.StatusBadRequest, err
	}

	p.mu.Lock()
	ks, v6, mdns := p.killswitch, p.blockIPv6, p.manageDNS
	dns, bypass := slices.Clone(p.dnsServers), slices.Clone(p.bypassCIDRs)
	p.mu.Unlock()

	newSnap := ec.Snapshot(time.Now())
	applyReq := p.buildOSApplyRequest(newSnap, ks, v6, mdns, dns, bypass)
	if err := p.applyOS(applyReq); err != nil {
		_ = ec.Configure(rollbackUpdateFromSnapshot(prevSnap))
		return http.StatusInternalServerError, fmt.Errorf("OS route update failed (rolled back): %w", err)
	}
	if err := p.persistDesiredStateLocked(ec); err != nil {
		p.l.Warn("Failed to persist vpn_panel desired state after split update", "error", err)
	}
	return http.StatusOK, nil
}

func upsertSplitRouteList(cur []ExitSplitRoute, rule ExitSplitRoute) ([]ExitSplitRoute, bool) {
	norm := rule.CIDR.Masked()
	rule.CIDR = norm
	out := slices.Clone(cur)
	for i := range out {
		if out[i].CIDR.Masked() == norm {
			out[i] = rule
			return out, true
		}
	}
	return append(out, rule), false
}

func deleteSplitRouteList(cur []ExitSplitRoute, cidr netip.Prefix) ([]ExitSplitRoute, bool) {
	norm := cidr.Masked()
	out := make([]ExitSplitRoute, 0, len(cur))
	found := false
	for _, r := range cur {
		if r.CIDR.Masked() == norm {
			found = true
			continue
		}
		out = append(out, r)
	}
	return out, found
}

func (p *vpnPanel) CheckExternalIP(ctx context.Context) vpnExternalIPResult {
	probeCtx, cancel := context.WithTimeout(ctx, externalIPTimeout)
	defer cancel()
	if p != nil && p.driver != nil {
		return p.driver.CheckExternalIP(probeCtx)
	}
	return checkExternalIP(probeCtx, defaultExternalIPEndpoints)
}

func (p *vpnPanel) serveExternalIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writePanelJSON(w, http.StatusOK, p.CheckExternalIP(r.Context()))
}

// SetExitLoadRunner configures the callback used by POST /api/load-test.
func (p *vpnPanel) SetExitLoadRunner(fn func(ctx context.Context, body []byte) ([]byte, error)) {
	if p == nil {
		return
	}
	if fn == nil {
		p.exitLoadRunner.Store(nil)
		return
	}
	p.exitLoadRunner.Store(&exitLoadRunnerHolder{fn: fn})
}

func (p *vpnPanel) loadRunner() func(ctx context.Context, body []byte) ([]byte, error) {
	if p == nil {
		return nil
	}
	if h := p.exitLoadRunner.Load(); h != nil && h.fn != nil {
		return h.fn
	}
	if p.ctrl != nil {
		if h := p.ctrl.exitLoadRunner.Load(); h != nil && h.fn != nil {
			return h.fn
		}
	}
	return nil
}

func (p *vpnPanel) serveLoadTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fn := p.loadRunner()
	if fn == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "exit load test runner is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVpnPanelBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, fmt.Sprintf("failed to read request body: %v", err))
		return
	}
	out, err := fn(r.Context(), body)
	if err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (p *vpnPanel) phoneRegistryIfce() (*Interface, *PhoneRegistry) {
	if p == nil || p.ctrl == nil || p.ctrl.f == nil || p.ctrl.f.phoneRegistry == nil {
		return nil, nil
	}
	return p.ctrl.f, p.ctrl.f.phoneRegistry
}

func (p *vpnPanel) selfName() string {
	if p == nil || p.ctrl == nil || p.ctrl.f == nil || len(p.ctrl.f.myVpnAddrs) == 0 {
		return ""
	}
	return p.ctrl.certNameFor(p.ctrl.f.myVpnAddrs[0])
}

func (p *vpnPanel) phonePoolCIDR(ifce *Interface) string {
	if ifce == nil || ifce.phoneRegistry == nil {
		return ""
	}
	cfg := ifce.phoneRegistry.Config()
	if ifce.phoneIssuer != nil {
		if pool, err := ifce.phoneIssuer.PoolCIDR(cfg); err == nil && pool.IsValid() {
			return pool.String()
		}
	}
	if cfg.PoolCIDR.IsValid() {
		return cfg.PoolCIDR.Masked().String()
	}
	return ""
}

func (p *vpnPanel) buildPhoneSummary() *vpnPanelPhoneSummary {
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		return &vpnPanelPhoneSummary{Enabled: false}
	}
	phones := reg.ListPhones()
	activeCount := 0
	for _, ph := range phones {
		if ph.Active {
			activeCount++
		}
	}
	return &vpnPanelPhoneSummary{
		Enabled:     true,
		CanIssue:    ifce.phoneIssuer != nil,
		ActiveCount: activeCount,
		TotalCount:  len(phones),
		PoolCIDR:    p.phonePoolCIDR(ifce),
	}
}

func (p *vpnPanel) servePhonesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		return
	}
	nowNs := time.Now().UnixNano()
	prev := p.lastPhoneSyncReq.Load()
	if prev == 0 || nowNs-prev > int64(phoneSyncPollThrottle) {
		if p.lastPhoneSyncReq.CompareAndSwap(prev, nowNs) {
			go reg.RequestSync()
		}
	}
	phones := reg.ListPhones()
	if phones == nil {
		phones = []PhoneView{}
	}
	writePanelJSON(w, http.StatusOK, vpnPanelPhonesResponse{
		Enabled:         true,
		CanIssue:        ifce.phoneIssuer != nil,
		PoolCIDR:        p.phonePoolCIDR(ifce),
		RevokeAllBefore: reg.RevokeAllBefore(),
		Phones:          phones,
	})
}

func (p *vpnPanel) servePhonesIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	if ifce.phoneIssuer == nil {
		writePanelError(w, r, http.StatusBadRequest, "phone issuer is not configured on this node")
		return
	}
	var req vpnPanelPhoneIssueRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	var ttl time.Duration
	if req.TTLHours > 0 {
		hours := req.TTLHours
		if hours > maxPhoneIssueTTLHours {
			hours = maxPhoneIssueTTLHours
		}
		ttl = time.Duration(hours) * time.Hour
	}
	issued, err := ifce.phoneIssuer.IssuePhone(ifce, req.Name, ttl)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrPhonePoolExhausted) {
			code = http.StatusConflict
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn certificate issued",
		"name", issued.Record.Name,
		"ip", issued.Record.IP,
		"fingerprint", issued.Record.Fingerprint,
	)
	w.Header().Set("Cache-Control", "no-store")
	writePanelJSON(w, http.StatusOK, issued)
}

func (p *vpnPanel) servePhonesReissue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ifce, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	if ifce.phoneIssuer == nil {
		writePanelError(w, r, http.StatusBadRequest, "phone issuer is not configured on this node")
		return
	}
	var req vpnPanelPhoneReissueRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Fingerprint) == "" {
		writePanelError(w, r, http.StatusBadRequest, "fingerprint is required")
		return
	}
	hours := req.TTLHours
	if hours <= 0 {
		hours = req.TTLHoursSnake
	}
	var ttl time.Duration
	if hours > 0 {
		if hours > maxPhoneIssueTTLHours {
			hours = maxPhoneIssueTTLHours
		}
		ttl = time.Duration(hours) * time.Hour
	}
	by := p.selfName()
	issued, err := ifce.phoneIssuer.ReissuePhone(ifce, req.Fingerprint, ttl, by)
	if err != nil {
		code := http.StatusBadRequest
		switch {
		case errors.Is(err, ErrPhoneNotFound):
			code = http.StatusNotFound
		case errors.Is(err, ErrPhoneRevoked), errors.Is(err, ErrPhoneExpired), errors.Is(err, ErrPhoneIPConflict):
			code = http.StatusConflict
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn certificate reissued",
		"name", issued.Record.Name,
		"ip", issued.Record.IP,
		"oldFingerprint", normalizePhoneFingerprint(req.Fingerprint),
		"fingerprint", issued.Record.Fingerprint,
	)
	w.Header().Set("Cache-Control", "no-store")
	writePanelJSON(w, http.StatusOK, issued)
}

func (p *vpnPanel) servePhonesRename(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusServiceUnavailable, "phone_vpn not enabled")
		return
	}
	var req vpnPanelPhoneRenameRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	rec, err := reg.RenamePhone(req.Fingerprint, req.Name)
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrPhoneNotFound):
			code = http.StatusNotFound
		case errors.Is(err, ErrPhoneRevoked):
			code = http.StatusConflict
		case errors.Is(err, ErrInvalidPhoneRecord):
			code = http.StatusBadRequest
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn certificate renamed",
		"name", rec.Name,
		"ip", rec.IP,
		"fingerprint", rec.Fingerprint,
	)
	writePanelJSON(w, http.StatusOK, vpnPanelPhoneRenameResponse{
		OK:    true,
		Phone: rec,
	})
}

func (p *vpnPanel) servePhonesRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	var req vpnPanelPhoneRevokeRequest
	if err := decodePanelJSONLimit(w, r, &req, maxPhonePanelBodyBytes); err != nil {
		writePanelError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	by := p.selfName()
	var err error
	switch req.Scope {
	case phoneRevScopePhone:
		if strings.TrimSpace(req.Target) == "" {
			writePanelError(w, r, http.StatusBadRequest, "target phone fingerprint is required")
			return
		}
		err = reg.RevokePhone(req.Target, by)
	case phoneRevScopeIssuer:
		if strings.TrimSpace(req.Target) == "" {
			writePanelError(w, r, http.StatusBadRequest, "target issuer fingerprint is required")
			return
		}
		err = reg.RevokeIssuer(req.Target, by)
	case phoneRevScopeAll:
		err = reg.RevokeAll(by)
	default:
		writePanelError(w, r, http.StatusBadRequest, "invalid revoke scope")
		return
	}
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidPhoneRecord) {
			code = http.StatusBadRequest
		}
		writePanelError(w, r, code, err.Error())
		return
	}
	p.l.Info("phone_vpn revocation applied",
		"scope", req.Scope,
		"by", by,
	)
	phones := reg.ListPhones()
	if phones == nil {
		phones = []PhoneView{}
	}
	writePanelJSON(w, http.StatusOK, vpnPanelPhoneRevokeResponse{
		OK:              true,
		RevokeAllBefore: reg.RevokeAllBefore(),
		Phones:          phones,
	})
}

func (p *vpnPanel) servePhonesSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writePanelError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	_, reg := p.phoneRegistryIfce()
	if reg == nil {
		writePanelError(w, r, http.StatusNotFound, "phone_vpn not enabled")
		return
	}
	nowNs := time.Now().UnixNano()
	prev := p.lastPhoneSyncReq.Load()
	if prev == 0 || nowNs-prev >= int64(phoneSyncManualThrottle) {
		if p.lastPhoneSyncReq.CompareAndSwap(prev, nowNs) {
			go reg.RequestSync()
		}
	}
	writePanelJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *vpnPanel) applyOS(req vpnOSApplyRequest) error {
	if p.driver == nil {
		return nil
	}
	if req.isEmpty() {
		err := p.driver.Restore()
		if err == nil {
			p.mu.Lock()
			p.lastAppliedGW = ""
			p.lastAppliedIface = ""
			p.pendingNetReapply = false
			p.mu.Unlock()
		}
		return err
	}
	if err := p.driver.Apply(req); err != nil {
		if errors.Is(err, errNoPhysicalGateway) {
			p.mu.Lock()
			p.pendingNetReapply = true
			p.mu.Unlock()
		}
		return err
	}
	st := p.driver.Status()
	p.mu.Lock()
	p.lastAppliedGW = st.ActiveGW
	p.lastAppliedIface = st.ActiveIface
	p.pendingNetReapply = false
	p.mu.Unlock()
	return nil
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
	alwaysOn, ks, v6, mdns := p.alwaysOn, p.killswitch, p.blockIPv6, p.manageDNS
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
		AlwaysOn:           alwaysOn,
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
			st.SelfName = p.selfName()
		}
		if p.ctrl.f.exitNat != nil {
			st.LocalExitNat = p.ctrl.f.exitNat.Status()
		}
		st.PhoneVpn = p.buildPhoneSummary()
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
		if reg := p.ctrl.f.phoneRegistry; reg != nil {
			for _, addr := range h.VpnAddrs {
				if dn := reg.DisplayNameForIP(addr); dn != "" {
					view.Name = dn
					break
				}
			}
		}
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
	wi := s.StandbyWarmupInterval
	wc := s.StandbyWarmupCount
	sr := slices.Clone(s.SplitRoutes)
	return ExitClientUpdate{
		DefaultEnabled:        &def,
		Exits:                 &exits,
		ActiveExit:            &active,
		AutoFailover:          &af,
		AutoFailback:          &ab,
		FailoverInterval:      &fi,
		FailoverThreshold:     &ft,
		StandbyWarmupInterval: &wi,
		StandbyWarmupCount:    &wc,
		SplitRoutes:           &sr,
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
	return decodePanelJSONLimit(w, r, dst, maxVpnPanelBodyBytes)
}

func decodePanelJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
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

func vpnPanelDesiredPath(stateDir string) string {
	return filepath.Join(resolvedVpnPanelStateDir(stateDir), vpnPanelDesiredStateFile)
}

func resolvedVpnPanelStateDir(stateDir string) string {
	if strings.TrimSpace(stateDir) == "" {
		return defaultVpnPanelStateDir
	}
	return stateDir
}

func hasVpnPanelPFToken(stateDir string) bool {
	_, err := os.Stat(filepath.Join(resolvedVpnPanelStateDir(stateDir), vpnPanelPFTokenFile))
	return err == nil
}

func isActiveAlwaysOnDesired(ds vpnPanelDesiredState) bool {
	return ds.AlwaysOn && (ds.DefaultEnabled || ds.Killswitch || len(ds.SplitRoutes) > 0)
}

func loadVpnPanelDesiredState(stateDir string) (vpnPanelDesiredState, bool, error) {
	raw, err := os.ReadFile(vpnPanelDesiredPath(stateDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return vpnPanelDesiredState{}, false, nil
		}
		return vpnPanelDesiredState{}, false, err
	}
	var ds vpnPanelDesiredState
	if err := json.Unmarshal(raw, &ds); err != nil {
		return vpnPanelDesiredState{}, false, fmt.Errorf("parse %s: %w", vpnPanelDesiredPath(stateDir), err)
	}
	return ds, true, nil
}

func hasActiveAlwaysOnDesiredState(stateDir string) bool {
	return hasActiveAlwaysOnDesiredStateLogged(slog.Default(), stateDir)
}

func hasActiveAlwaysOnDesiredStateLogged(l *slog.Logger, stateDir string) bool {
	ds, ok, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		if hasVpnPanelPFToken(stateDir) {
			if l == nil {
				l = slog.Default()
			}
			l.Error("Failed to parse vpn_panel desired.json while pf.token is present; keeping PF killswitch fail-closed (run `sudo nebula -vpn-restore` to recover)",
				"stateDir", stateDir, "error", err)
			return true
		}
		return false
	}
	return ok && isActiveAlwaysOnDesired(ds)
}

func (p *vpnPanel) hasPersistedAlwaysOnKillswitch(stateDir string) bool {
	ds, ok, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		if hasVpnPanelPFToken(stateDir) {
			p.l.Error("Failed to parse vpn_panel desired.json on Close while pf.token is present; preserving PF killswitch fail-closed (run `sudo nebula -vpn-restore` to recover)",
				"stateDir", stateDir, "error", err)
			return true
		}
		return false
	}
	return ok && ds.AlwaysOn && ds.Killswitch
}

func saveVpnPanelDesiredState(stateDir string, ds vpnPanelDesiredState) error {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = defaultVpnPanelStateDir
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state_dir %q: %w", stateDir, err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return fmt.Errorf("chmod state_dir %q: %w", stateDir, err)
	}
	raw, err := json.MarshalIndent(ds, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stateDir, "desired-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, vpnPanelDesiredPath(stateDir)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (p *vpnPanel) persistDesiredStateLocked(ec *exitClient) error {
	p.mu.Lock()
	stateDir := p.cfg.StateDir
	ds := vpnPanelDesiredState{
		AlwaysOn:    p.alwaysOn,
		Killswitch:  p.killswitch,
		BlockIPv6:   p.blockIPv6,
		ManageDNS:   p.manageDNS,
		DNSServers:  addrsToStrings(p.dnsServers),
		BypassCIDRs: prefixesToStrings(p.bypassCIDRs),
		Exits:       []string{},
		SplitRoutes: []ExitSplitRoute{},
	}
	p.mu.Unlock()

	if ec != nil {
		snap := ec.Snapshot(time.Now())
		ds.DefaultEnabled = snap.DefaultEnabled
		ds.Exits = addrsToStrings(snap.Exits)
		if snap.ActiveExit.IsValid() {
			ds.ActiveExit = snap.ActiveExit.String()
		}
		ds.AutoFailover = snap.AutoFailover
		ds.AutoFailback = snap.AutoFailback
		ds.SplitRoutes = nonNilSplitRoutes(snap.SplitRoutes)
	}
	return saveVpnPanelDesiredState(stateDir, ds)
}

func (p *vpnPanel) restoreDesiredOrRecover() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	p.mu.Lock()
	closed := p.closed
	stateDir := p.cfg.StateDir
	p.mu.Unlock()
	if closed {
		return
	}

	ds, found, err := loadVpnPanelDesiredState(stateDir)
	if err != nil {
		if hasVpnPanelPFToken(stateDir) {
			p.l.Error("Corrupt vpn_panel desired.json while pf.token is present; keeping PF killswitch fail-closed (run `sudo nebula -vpn-restore` to recover)",
				"stateDir", stateDir, "error", err)
			return
		}
		p.l.Warn("Failed to read vpn_panel desired state", "stateDir", stateDir, "error", err)
	}
	if found && isActiveAlwaysOnDesired(ds) {
		p.applyDesiredStateLocked(ds)
		return
	}
	if !p.startupRecovered && p.driver != nil {
		if err := p.driver.Recover(); err != nil {
			p.l.Warn("Failed to recover leftover vpn_panel OS state", "error", err)
		}
		p.startupRecovered = true
	}
}

func (p *vpnPanel) applyDesiredStateLocked(ds vpnPanelDesiredState) {
	dns, err := parseDNSAddrStrings("desired.dnsServers", ds.DNSServers)
	if err != nil {
		p.l.Warn("Invalid DNS in desired.json; falling back to config defaults", "error", err)
		p.mu.Lock()
		dns = slices.Clone(p.dnsServers)
		p.mu.Unlock()
	}
	bypass, err := parseBypassPrefixStrings("desired.bypassCIDRs", ds.BypassCIDRs)
	if err != nil {
		p.l.Warn("Invalid bypassCIDRs in desired.json; falling back to config defaults", "error", err)
		p.mu.Lock()
		bypass = slices.Clone(p.bypassCIDRs)
		p.mu.Unlock()
	}

	var snap ExitClientSnapshot
	if ec := p.exitClient(); ec != nil {
		if err := configureExitClientFromDesired(ec, ds); err != nil {
			p.l.Warn("Failed to restore exit_client from desired.json", "error", err)
		}
		snap = ec.Snapshot(time.Now())
	} else {
		snap = ExitClientSnapshot{
			DefaultEnabled: ds.DefaultEnabled,
			SplitRoutes:    slices.Clone(ds.SplitRoutes),
		}
	}

	p.mu.Lock()
	p.alwaysOn = ds.AlwaysOn
	p.killswitch = ds.Killswitch
	p.blockIPv6 = ds.BlockIPv6
	p.manageDNS = ds.ManageDNS
	p.dnsServers = dns
	p.bypassCIDRs = bypass
	p.mu.Unlock()

	applyReq := p.buildOSApplyRequest(snap, ds.Killswitch, ds.BlockIPv6, ds.ManageDNS, dns, bypass)
	if err := p.applyOS(applyReq); err != nil {
		p.l.Error("Failed to re-apply Always-On desired OS state on startup", "error", err)
		return
	}
	p.l.Info("Restored vpn_panel Always-On desired state in-place",
		"defaultEnabled", snap.DefaultEnabled,
		"killswitch", ds.Killswitch,
		"splitRoutes", len(snap.SplitRoutes),
	)
}

func configureExitClientFromDesired(ec *exitClient, ds vpnPanelDesiredState) error {
	req := vpnPanelUpdateRequest{
		DefaultEnabled: &ds.DefaultEnabled,
		Exits:          &ds.Exits,
		AutoFailover:   &ds.AutoFailover,
		AutoFailback:   &ds.AutoFailback,
	}
	if ds.ActiveExit != "" {
		active := ds.ActiveExit
		req.ActiveExit = &active
	}
	upd, err := buildExitClientUpdate(req)
	if err != nil {
		return err
	}
	routes := slices.Clone(ds.SplitRoutes)
	upd.SplitRoutes = &routes
	return ec.Configure(upd)
}

// RestoreVpnPanelState recovers any persisted host OS routing, PF killswitch,
// and DNS state under stateDir and removes desired.json so an operator can
// always escape an Always-On killswitch even when the daemon is stopped.
func RestoreVpnPanelState(l *slog.Logger, stateDir string) error {
	return restoreVpnPanelStateWithDriver(l, stateDir, nil)
}

func restoreVpnPanelStateWithDriver(l *slog.Logger, stateDir string, driver vpnOSDriver) error {
	if l == nil {
		l = slog.Default()
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = defaultVpnPanelStateDir
	}
	if driver == nil {
		driver = newVpnOSDriver(l, stateDir)
	}
	var errs []error
	if err := driver.Recover(); err != nil {
		errs = append(errs, fmt.Errorf("recover vpn_panel OS state: %w", err))
	}
	desiredPath := vpnPanelDesiredPath(stateDir)
	if err := os.Remove(desiredPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove %s: %w", desiredPath, err))
	}
	return errors.Join(errs...)
}
