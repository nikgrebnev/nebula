package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
)

const (
	defaultMuxTunIP     = "100.64.250.2"
	maxMuxNetworks      = 8
	maxMuxNetworkIDLen  = 64
	maxFlowEntries      = 4096
	flowIdleTTL         = 60 * time.Second
	flowUnresolvedTTL   = 2 * time.Second
	flowRefreshThrottle = int64(time.Second)
	muxTunReadBufSize   = 65536
	muxToTunQueueCap    = 512
	muxBindWaitTimeout  = 500 * time.Millisecond
	muxBindWaitInterval = 10 * time.Millisecond
)

type rawMuxConfig struct {
	TunIP            string            `json:"tun_ip"`
	DefaultNetworkID string            `json:"default_network_id"`
	Networks         []rawMuxNetwork   `json:"networks"`
	AppRoutes        []rawMuxAppRoute  `json:"app_routes"`
}

type rawMuxNetwork struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	QR            string   `json:"qr"`
	Primary       bool     `json:"primary"`
	PanelListen   string   `json:"panel_listen"`
	StatusListen  string   `json:"status_listen"`
	PreferredExit string   `json:"preferred_exit,omitempty"`
	AllowedExits  []string `json:"allowed_exits,omitempty"`
}

type rawMuxAppRoute struct {
	UID       *int32   `json:"uid"`
	NetworkID string   `json:"network_id"`
	Exits     []string `json:"exits"`
}

type rawMuxAppRoutesEnvelope struct {
	Routes []rawMuxAppRoute `json:"routes"`
}

type muxAppRoute struct {
	uid       int32
	networkID string
	exits     []netip.Addr
}

type parsedMuxNetwork struct {
	id            string
	name          string
	primary       bool
	qr            string
	profile       *nebula.PhoneProfile
	vpnIP         netip.Addr
	vpnIP4        [4]byte
	panelListen   string
	statusListen  string
	preferredExit string
	allowedExits  []string
}

type parsedMuxConfig struct {
	tunIP            netip.Addr
	tunIPStr         string
	tunIP4           [4]byte
	defaultNetworkID string
	networks         []parsedMuxNetwork
	appRoutes        []muxAppRoute
}

type flowKey struct {
	proto      uint8
	localPort  uint16
	remoteIP   [4]byte
	remotePort uint16
}

type flowEntry struct {
	uid      int32
	netID    string
	lastSeen int64
}

type flowTableEntry struct {
	uid      int32
	netID    string
	ttlNanos int64
	lastSeen atomic.Int64
}

type flowTable struct {
	mu         sync.RWMutex
	maxEntries int
	ttlNanos   int64
	entries    map[flowKey]*flowTableEntry
}

func newFlowTable(maxEntries int, ttl time.Duration) *flowTable {
	if maxEntries <= 0 {
		maxEntries = maxFlowEntries
	}
	if ttl <= 0 {
		ttl = flowIdleTTL
	}
	return &flowTable{
		maxEntries: maxEntries,
		ttlNanos:   int64(ttl),
		entries:    make(map[flowKey]*flowTableEntry),
	}
}

func (ft *flowTable) len() int {
	if ft == nil {
		return 0
	}
	ft.mu.RLock()
	n := len(ft.entries)
	ft.mu.RUnlock()
	return n
}

func (ft *flowTable) lookup(key flowKey, nowNano int64) (flowEntry, bool) {
	if ft == nil {
		return flowEntry{}, false
	}
	ft.mu.RLock()
	e, ok := ft.entries[key]
	if !ok {
		ft.mu.RUnlock()
		return flowEntry{}, false
	}
	last := e.lastSeen.Load()
	ttl := e.ttlNanos
	if ttl <= 0 {
		ttl = ft.ttlNanos
	}
	if nowNano-last >= ttl {
		ft.mu.RUnlock()
		return flowEntry{}, false
	}
	// Refresh active resolved flows so long-lived streams don't expire mid-stream;
	// keep unresolved (uid < 0) flows unrefreshed so they retry after flowUnresolvedTTL.
	if e.uid >= 0 {
		throttle := flowRefreshThrottle
		if q := ttl / 4; q > 0 && q < throttle {
			throttle = q
		}
		for {
			cur := e.lastSeen.Load()
			if nowNano <= cur || nowNano-cur < throttle {
				break
			}
			if e.lastSeen.CompareAndSwap(cur, nowNano) {
				last = nowNano
				break
			}
		}
	}
	snap := flowEntry{
		uid:      e.uid,
		netID:    e.netID,
		lastSeen: last,
	}
	ft.mu.RUnlock()
	return snap, true
}

func (ft *flowTable) put(key flowKey, entry flowEntry, nowNano int64) {
	if ft == nil {
		return
	}
	ttl := ft.ttlNanos
	if entry.uid < 0 {
		unresolved := int64(flowUnresolvedTTL)
		if ttl <= 0 || unresolved < ttl {
			ttl = unresolved
		}
	}
	te := &flowTableEntry{
		uid:      entry.uid,
		netID:    entry.netID,
		ttlNanos: ttl,
	}
	seen := entry.lastSeen
	if seen == 0 {
		seen = nowNano
	}
	te.lastSeen.Store(seen)

	ft.mu.Lock()
	if _, exists := ft.entries[key]; !exists && len(ft.entries) >= ft.maxEntries {
		ft.evictLocked(nowNano)
	}
	ft.entries[key] = te
	ft.mu.Unlock()
}

func (ft *flowTable) invalidateMatching(shouldDelete func(flowKey, flowEntry) bool) {
	if ft == nil {
		return
	}
	ft.mu.Lock()
	for k, e := range ft.entries {
		if shouldDelete == nil || shouldDelete(k, flowEntry{uid: e.uid, netID: e.netID}) {
			delete(ft.entries, k)
		}
	}
	ft.mu.Unlock()
}

func (ft *flowTable) evictLocked(nowNano int64) {
	for k, e := range ft.entries {
		ttl := e.ttlNanos
		if ttl <= 0 {
			ttl = ft.ttlNanos
		}
		if nowNano-e.lastSeen.Load() >= ttl {
			delete(ft.entries, k)
		}
	}
	for len(ft.entries) >= ft.maxEntries {
		var oldestKey flowKey
		var oldestSeen int64
		first := true
		for k, e := range ft.entries {
			seen := e.lastSeen.Load()
			if first || seen < oldestSeen {
				oldestKey = k
				oldestSeen = seen
				first = false
			}
		}
		if first {
			break
		}
		delete(ft.entries, oldestKey)
	}
}

type muxNetwork struct {
	id          string
	name        string
	primary     bool
	initialQR   string
	vpnIP       netip.Addr
	vpnIP4      [4]byte
	vpnNetworks []netip.Prefix
	ctrl        *nebula.Control
	memDev      *memDevice
	waitCh      chan struct{}
	probeHook   atomic.Pointer[probeInterceptor]
	loadTestMu  sync.Mutex
}

func (n *muxNetwork) containsOverlay(addr netip.Addr) bool {
	if n == nil || !addr.IsValid() {
		return false
	}
	for _, pfx := range n.vpnNetworks {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// MultiNode manages multiple concurrent Nebula overlay networks multiplexed
// over a single mobile TUN interface with per-app UID routing and NAT.
type MultiNode struct {
	cb           PlatformCallback
	tun          io.ReadWriteCloser
	tunIP        netip.Addr
	tunIPStr     string
	tunIP4       [4]byte
	protectToken uint64

	networks     []*muxNetwork
	networksByID map[string]*muxNetwork

	mu               sync.RWMutex
	defaultNetworkID string
	appRoutes        []muxAppRoute
	appNetworkMap    map[int32]string
	stopped          bool

	flowTable  *flowTable
	stats      *statsCollector
	dnsBridge  atomic.Pointer[mobileDNSBridge]
	syncBridge atomic.Pointer[mobileSyncBridge]
	toTunCh    chan []byte
	stopCh    chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
	nowFn     func() time.Time
}

// StartMultiNode parses the multi-network JSON configuration, attaches the
// mobile TUN file descriptor, acquires socket protection, and starts all
// configured Nebula networks concurrently. StartMultiNode takes ownership of
// tunFd and closes it on any startup error or when Stop() is called.
func StartMultiNode(configJSON string, tunFd int, dataDir string, cb PlatformCallback) (*MultiNode, error) {
	if tunFd < 0 {
		return nil, fmt.Errorf("invalid tun fd %d", tunFd)
	}
	activeMu.Lock()
	if activeStarting || activeNode != nil || activeMultiNode != nil {
		activeMu.Unlock()
		_ = syscall.Close(tunFd)
		return nil, errors.New("nebula mobile node is already running")
	}
	activeStarting = true
	activeMu.Unlock()

	finishStart := func(m *MultiNode) {
		activeMu.Lock()
		activeStarting = false
		if m != nil {
			activeMultiNode = m
		}
		activeMu.Unlock()
	}

	if err := syscall.SetNonblock(tunFd, true); err != nil {
		_ = syscall.Close(tunFd)
		finishStart(nil)
		return nil, fmt.Errorf("set tun fd %d non-blocking: %w", tunFd, err)
	}
	tunFile := os.NewFile(uintptr(tunFd), "/dev/net/tun")
	if tunFile == nil {
		_ = syscall.Close(tunFd)
		finishStart(nil)
		return nil, fmt.Errorf("failed to wrap tun fd %d", tunFd)
	}
	m, err := startMultiNodeWithIO(configJSON, tunFile, dataDir, cb)
	if err != nil {
		finishStart(nil)
		return nil, err
	}
	finishStart(m)
	return m, nil
}

func startMultiNodeWithIO(configJSON string, tun io.ReadWriteCloser, dataDir string, cb PlatformCallback) (*MultiNode, error) {
	if tun == nil {
		return nil, errors.New("tun device must not be nil")
	}

	cfg, err := parseMuxConfigJSON(configJSON)
	if err != nil {
		_ = tun.Close()
		return nil, err
	}

	trimmedDataDir := strings.TrimSpace(dataDir)
	logger := newCallbackLogger(cb)
	protectToken := acquireProtect(cb)

	m := &MultiNode{
		cb:               cb,
		tun:              tun,
		tunIP:            cfg.tunIP,
		tunIPStr:         cfg.tunIPStr,
		tunIP4:           cfg.tunIP4,
		protectToken:     protectToken,
		networks:         make([]*muxNetwork, 0, len(cfg.networks)),
		networksByID:     make(map[string]*muxNetwork, len(cfg.networks)),
		defaultNetworkID: cfg.defaultNetworkID,
		appNetworkMap:    make(map[int32]string),
		flowTable:        newFlowTable(maxFlowEntries, flowIdleTTL),
		stats:            newStatsCollector(time.Now),
		toTunCh:          make(chan []byte, muxToTunQueueCap),
		stopCh:           make(chan struct{}),
		nowFn:            time.Now,
	}
	m.syncBridge.Store(newMobileSyncBridge(m))

	rollback := func() {
		if sb := m.syncBridge.Swap(nil); sb != nil {
			_ = sb.Close()
		}
		if db := m.dnsBridge.Swap(nil); db != nil {
			_ = db.Close()
		}
		for i := len(m.networks) - 1; i >= 0; i-- {
			mn := m.networks[i]
			if mn.ctrl != nil {
				mn.ctrl.Stop()
			}
			if mn.memDev != nil {
				_ = mn.memDev.Close()
			}
			if mn.waitCh != nil {
				<-mn.waitCh
			}
		}
		releaseProtect(m.protectToken)
		_ = m.tun.Close()
	}

	pendingExits := make([]struct {
		allowed   []string
		preferred string
	}, 0, len(cfg.networks))

	for _, netCfg := range cfg.networks {
		stateDir := ""
		if trimmedDataDir != "" {
			stateDir = filepath.Join(trimmedDataDir, "nets", netCfg.id)
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				rollback()
				return nil, fmt.Errorf("create state dir for network %q: %w", netCfg.id, err)
			}
		}

		yamlStr, err := nebula.RenderPhoneProfileConfigYAML(netCfg.profile, nebula.PhoneConfigOptions{
			VpnPanelListen: netCfg.panelListen,
			StatusListen:   netCfg.statusListen,
			StateDir:       stateDir,
			MTU:            defaultMobileMTU,
			TunDisabled:    false,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("render config for network %q: %w", netCfg.id, err)
		}

		c := config.NewC(logger)
		if err := c.LoadString(yamlStr); err != nil {
			rollback()
			return nil, fmt.Errorf("load config for network %q: %w", netCfg.id, err)
		}

		isPrimary := netCfg.primary
		mn := &muxNetwork{
			id:        netCfg.id,
			name:      netCfg.name,
			primary:   isPrimary,
			initialQR: netCfg.qr,
			vpnIP:     netCfg.vpnIP,
			vpnIP4:    netCfg.vpnIP4,
		}

		var memDev *memDevice
		deviceFactory := newMemDeviceFactory(func(pkt []byte) {
			m.onFromNebulaNet(mn, pkt)
		}, &memDev)

		ctrl, err := nebula.Main(c, false, buildVersion, logger, deviceFactory)
		if err != nil {
			if memDev != nil {
				_ = memDev.Close()
			}
			rollback()
			return nil, fmt.Errorf("init network %q: %w", netCfg.id, err)
		}
		if memDev == nil {
			ctrl.Stop()
			_ = ctrl.Wait()
			rollback()
			return nil, fmt.Errorf("network %q did not initialize memDevice", netCfg.id)
		}

		netID := netCfg.id
		ctrl.SetConnectionUIDResolver(m.makeUIDResolver(cb))
		ctrl.SetTrafficSampleCallback(func(outbound bool, peerIP netip.Addr, pkt []byte) {
			m.recordTrafficSample(netID, outbound, peerIP, pkt)
		})
		ctrl.SetExitLoadRunner(func(ctx context.Context, body []byte) ([]byte, error) {
			return m.runExitLoadTestJSON(ctx, netID, body)
		})

		vpnNets := memDev.Networks()
		if len(vpnNets) == 0 {
			vpnNets = []netip.Prefix{netCfg.profile.VpnPrefix.Masked()}
		}

		mn.vpnNetworks = vpnNets
		mn.ctrl = ctrl
		mn.memDev = memDev
		m.networks = append(m.networks, mn)
		m.networksByID[mn.id] = mn
		pendingExits = append(pendingExits, struct {
			allowed   []string
			preferred string
		}{allowed: netCfg.allowedExits, preferred: netCfg.preferredExit})
	}

	if err := m.initDNSBridge(); err != nil {
		rollback()
		return nil, err
	}

	for i, mn := range m.networks {
		if err := mn.ctrl.Start(); err != nil {
			mn.ctrl.Stop()
			_ = mn.memDev.Close()
			_ = mn.ctrl.Wait()
			rollback()
			return nil, fmt.Errorf("start network %q: %w", mn.id, err)
		}

		waitCh := make(chan struct{})
		go func(ch chan struct{}, ctl *nebula.Control) {
			defer close(ch)
			_ = ctl.Wait()
		}(waitCh, mn.ctrl)
		mn.waitCh = waitCh

		waitListenersBound(mn.ctrl, muxBindWaitTimeout)

		if len(pendingExits[i].allowed) > 0 {
			if err := mn.ctrl.SetExitPool(pendingExits[i].allowed); err != nil {
				rollback()
				return nil, fmt.Errorf("set exit pool for network %q: %w", mn.id, err)
			}
		}
		if pendingExits[i].preferred != "" {
			if err := mn.ctrl.SelectExit(pendingExits[i].preferred); err != nil {
				rollback()
				return nil, fmt.Errorf("select preferred exit for network %q: %w", mn.id, err)
			}
		}
	}

	if err := m.applyAppRoutes(cfg.appRoutes, cfg.defaultNetworkID); err != nil {
		rollback()
		return nil, err
	}

	m.wg.Add(2)
	go m.tunWriter()
	go m.tunReader()

	if cb != nil {
		cb.OnStateChanged("running")
	}
	return m, nil
}

// Wait waitListenersBound polls ctrl.MobileStatus() until neither panel nor
// status listener reports an unresolved ":0" port or the timeout elapses.
func waitListenersBound(ctrl *nebula.Control, timeout time.Duration) {
	if ctrl == nil {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		snap := ctrl.MobileStatus()
		if !strings.HasSuffix(snap.PanelListen, ":0") && !strings.HasSuffix(snap.StatusListen, ":0") {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(muxBindWaitInterval)
	}
}

func (m *MultiNode) recordTrafficSample(netID string, outbound bool, peerIP netip.Addr, pkt []byte) {
	if m == nil || m.stats == nil || !peerIP.IsValid() {
		return
	}
	uid := int32(-1)
	if proto, localPort, remoteIP, remotePort, ok := parseFlowKey(pkt, outbound); ok {
		if entry, hit := m.flowTable.lookup(flowKey{
			proto:      proto,
			localPort:  localPort,
			remoteIP:   remoteIP,
			remotePort: remotePort,
		}, m.nowFn().UnixNano()); hit {
			uid = entry.uid
		}
	}
	m.stats.record(netID, peerIP.String(), uid, outbound, len(pkt))
}

func (m *MultiNode) makeUIDResolver(cb PlatformCallback) nebula.ConnectionUIDResolver {
	return func(proto uint8, _ netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) int32 {
		if dst4 := dstAddr.Unmap(); dst4.Is4() {
			fk := flowKey{
				proto:      proto,
				localPort:  srcPort,
				remoteIP:   dst4.As4(),
				remotePort: dstPort,
			}
			if entry, ok := m.flowTable.lookup(fk, m.nowFn().UnixNano()); ok {
				return entry.uid
			}
		}
		if cb == nil {
			return -1
		}
		return int32(cb.ResolveConnectionUID(int(proto), m.tunIPStr, int(srcPort), dstAddr.String(), int(dstPort)))
	}
}

// Stop shuts down all managed Nebula networks, closes the TUN device, drains
// multiplexer goroutines, and releases socket protection. Safe and idempotent.
func (m *MultiNode) Stop() error {
	if m == nil {
		return nil
	}
	m.stopOnce.Do(func() {
		m.mu.Lock()
		m.stopped = true
		m.mu.Unlock()

		close(m.stopCh)
		_ = m.tun.Close()

		for _, mn := range m.networks {
			if mn.ctrl != nil {
				mn.ctrl.Stop()
			}
			if mn.memDev != nil {
				_ = mn.memDev.Close()
			}
		}
		for _, mn := range m.networks {
			if mn.waitCh != nil {
				<-mn.waitCh
			}
		}
		if sb := m.syncBridge.Swap(nil); sb != nil {
			_ = sb.Close()
		}
		if db := m.dnsBridge.Swap(nil); db != nil {
			_ = db.Close()
		}

		m.wg.Wait()
		activeMu.Lock()
		if activeMultiNode == m {
			activeMultiNode = nil
		}
		activeMu.Unlock()
		releaseProtect(m.protectToken)

		if m.cb != nil {
			m.cb.OnStateChanged("stopped")
		}
	})
	return nil
}

// Rebind rebinds underlay UDP sockets across all active networks.
func (m *MultiNode) Rebind() error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	var errs []error
	for _, mn := range m.networks {
		if mn.ctrl != nil {
			if err := mn.ctrl.Rebind(); err != nil {
				errs = append(errs, fmt.Errorf("network %s: %w", mn.id, err))
			}
		}
	}
	return errors.Join(errs...)
}

// SelectExit selects an explicit default exit IP on the specified network, or
// clears manual pinning when exitIP is empty.
func (m *MultiNode) SelectExit(networkID string, exitIP string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	id := strings.TrimSpace(networkID)
	mn := m.networkByID(id)
	if mn == nil || mn.ctrl == nil {
		return fmt.Errorf("unknown network %q", networkID)
	}
	return mn.ctrl.SelectExit(exitIP)
}

// SetExitPool updates the eligible exit pool for automatic exit selection and
// failover on the specified network live with zero reconnect. exitsJSON is a
// JSON array of IP strings (e.g. ["10.0.0.1","10.0.0.2"]); "[]" or empty
// clears the filter so all configured and discovered exits are eligible.
func (m *MultiNode) SetExitPool(networkID string, exitsJSON string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	id := strings.TrimSpace(networkID)
	mn := m.networkByID(id)
	if mn == nil || mn.ctrl == nil {
		return fmt.Errorf("unknown network %q", networkID)
	}
	ips, err := parseMuxExitPoolJSON(exitsJSON)
	if err != nil {
		return err
	}
	return mn.ctrl.SetExitPool(ips)
}

func parseMuxExitPoolJSON(exitsJSON string) ([]string, error) {
	trimmed := strings.TrimSpace(exitsJSON)
	if trimmed == "" {
		return nil, nil
	}
	var ips []string
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&ips); err != nil {
		return nil, fmt.Errorf("invalid exit pool JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid exit pool JSON: unexpected trailing data")
	}
	if ips == nil {
		return nil, errors.New("exit pool JSON must be an array")
	}
	return ips, nil
}

// SetAppRoutes updates per-app network routing and pushes per-network exit
// rules across all active networks. Accepts either {"routes":[...]} or [...].
func (m *MultiNode) SetAppRoutes(routesJSON string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	routes, err := parseMuxAppRoutesJSON(routesJSON, m.networksByID)
	if err != nil {
		return err
	}
	m.mu.RLock()
	defID := m.defaultNetworkID
	m.mu.RUnlock()
	return m.applyAppRoutes(routes, defID)
}

// SetDefaultNetwork switches the default network for apps without a specific
// network_id override and re-applies app exit rules across all networks.
func (m *MultiNode) SetDefaultNetwork(networkID string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	id := strings.TrimSpace(networkID)
	if id == "" || m.networkByID(id) == nil {
		return fmt.Errorf("unknown network %q", networkID)
	}
	m.mu.RLock()
	routes := append([]muxAppRoute(nil), m.appRoutes...)
	m.mu.RUnlock()
	return m.applyAppRoutes(routes, id)
}

func (m *MultiNode) initDNSBridge() error {
	specs := make([]dnsNetSpec, 0, len(m.networks))
	for _, mn := range m.networks {
		ctrl := mn.ctrl
		var exitHealthFn func() map[netip.Addr]bool
		if ctrl != nil {
			exitHealthFn = func() map[netip.Addr]bool {
				snap := ctrl.MobileStatus()
				out := make(map[netip.Addr]bool, len(snap.Exits))
				for _, ex := range snap.Exits {
					if ip, err := netip.ParseAddr(ex.IP); err == nil {
						out[ip.Unmap()] = ex.Healthy
					}
				}
				return out
			}
		}
		specs = append(specs, dnsNetSpec{
			id:         mn.id,
			vpnIP:      mn.vpnIP,
			vpnIP4:     mn.vpnIP4,
			target:     ctrl,
			probeCtrl:  ctrl,
			memDev:     mn.memDev,
			exitHealth: exitHealthFn,
		})
	}

	var protectFn func(int) bool
	if m.cb != nil {
		protectFn = m.cb.ProtectSocket
	}

	bridge, err := newMobileDNSBridge(specs, mobileDNSBridgeOpts{
		defaultNetFn: func() string {
			m.mu.RLock()
			id := m.defaultNetworkID
			m.mu.RUnlock()
			return id
		},
		uidNetFn: func(proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) string {
			if m.cb == nil {
				return ""
			}
			uid := int32(m.cb.ResolveConnectionUID(int(proto), m.tunIPStr, int(srcPort), dstIP.String(), int(dstPort)))
			if uid < 0 {
				return ""
			}
			return m.resolvePreferredNetID(uid)
		},
		protectFn: protectFn,
		writeToTun: func(pkt []byte) {
			select {
			case <-m.stopCh:
			case m.toTunCh <- pkt:
			}
		},
		nowFn: m.nowFn,
	})
	if err != nil {
		return err
	}
	m.dnsBridge.Store(bridge)
	return nil
}

func (m *MultiNode) applyAppRoutes(routes []muxAppRoute, defaultNetID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.stopped {
		return errors.New("nebula multi-node is stopped")
	}

	perNetRules := buildPerNetworkExitRules(m.networks, routes, defaultNetID)
	prevRules := make(map[string][]nebula.AppExitRule, len(m.networks))
	applied := make([]*muxNetwork, 0, len(m.networks))

	for _, mn := range m.networks {
		if mn.ctrl == nil {
			continue
		}
		prevRules[mn.id] = mn.ctrl.AppExitRules()
		if err := mn.ctrl.SetAppExitRules(perNetRules[mn.id]); err != nil {
			for _, prev := range applied {
				_ = prev.ctrl.SetAppExitRules(prevRules[prev.id])
			}
			return fmt.Errorf("apply app routes on network %q: %w", mn.id, err)
		}
		applied = append(applied, mn)
	}

	nextMap := make(map[int32]string, len(routes))
	for _, r := range routes {
		nextMap[r.uid] = r.networkID
	}

	m.defaultNetworkID = defaultNetID
	m.appRoutes = append([]muxAppRoute(nil), routes...)
	m.appNetworkMap = nextMap
	if m.flowTable != nil {
		m.flowTable.invalidateMatching(func(k flowKey, e flowEntry) bool {
			if e.uid < 0 {
				return true
			}
			preferredID := nextMap[e.uid]
			if preferredID == "" {
				preferredID = defaultNetID
			}
			target := m.pickNetwork(netip.AddrFrom4(k.remoteIP), preferredID)
			return target == nil || target.id != e.netID
		})
	}
	return nil
}

func buildPerNetworkExitRules(networks []*muxNetwork, routes []muxAppRoute, defaultNetID string) map[string][]nebula.AppExitRule {
	out := make(map[string][]nebula.AppExitRule, len(networks))
	for _, mn := range networks {
		out[mn.id] = []nebula.AppExitRule{}
	}
	for _, r := range routes {
		if len(r.exits) == 0 {
			continue
		}
		targetID := r.networkID
		if targetID == "" {
			targetID = defaultNetID
		}
		if _, ok := out[targetID]; !ok {
			continue
		}
		out[targetID] = append(out[targetID], nebula.AppExitRule{
			UID:   r.uid,
			Exits: append([]netip.Addr(nil), r.exits...),
		})
	}
	return out
}

type muxNetworkStatusJSON struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Primary    bool            `json:"primary"`
	VpnIP      string          `json:"vpn_ip"`
	PanelAddr  string          `json:"panel_addr"`
	StatusAddr string          `json:"status_addr"`
	Status     json.RawMessage `json:"status"`
}

type muxStatusJSON struct {
	Running          bool                   `json:"running"`
	TunIP            string                 `json:"tun_ip"`
	DefaultNetworkID string                 `json:"default_network_id"`
	Networks         []muxNetworkStatusJSON `json:"networks"`
}

// GetStatusJSON returns the combined status of all managed networks as JSON.
func (m *MultiNode) GetStatusJSON() string {
	if m == nil {
		return `{"running":false,"tun_ip":"","default_network_id":"","networks":[]}`
	}
	m.mu.RLock()
	stopped := m.stopped
	defID := m.defaultNetworkID
	m.mu.RUnlock()

	if stopped {
		raw, _ := json.Marshal(muxStatusJSON{
			Running:          false,
			TunIP:            m.tunIPStr,
			DefaultNetworkID: defID,
			Networks:         []muxNetworkStatusJSON{},
		})
		return string(raw)
	}

	netStatuses := make([]muxNetworkStatusJSON, 0, len(m.networks))
	for _, mn := range m.networks {
		var statusRaw string
		var panelAddr, statusAddr string
		if mn.ctrl != nil {
			snap := mn.ctrl.MobileStatus()
			panelAddr = filterUnresolvedListen(snap.PanelListen)
			statusAddr = filterUnresolvedListen(snap.StatusListen)
			statusRaw = mn.ctrl.MobileStatusJSON()
		}
		if !json.Valid([]byte(statusRaw)) {
			statusRaw = `{"running":false,"exits":[]}`
		}
		netStatuses = append(netStatuses, muxNetworkStatusJSON{
			ID:         mn.id,
			Name:       mn.name,
			Primary:    mn.primary,
			VpnIP:      mn.vpnIP.String(),
			PanelAddr:  panelAddr,
			StatusAddr: statusAddr,
			Status:     json.RawMessage(statusRaw),
		})
	}

	raw, err := json.Marshal(muxStatusJSON{
		Running:          true,
		TunIP:            m.tunIPStr,
		DefaultNetworkID: defID,
		Networks:         netStatuses,
	})
	if err != nil {
		return `{"running":false,"tun_ip":"","default_network_id":"","networks":[]}`
	}
	return string(raw)
}

func filterUnresolvedListen(addr string) string {
	if strings.HasSuffix(addr, ":0") {
		return ""
	}
	return addr
}

// GetLiveStatsJSON returns a JSON traffic snapshot over the requested window.
func (m *MultiNode) GetLiveStatsJSON(windowSec int) string {
	if m == nil {
		return (*statsCollector)(nil).snapshotLiveJSON(windowSec)
	}
	return m.stats.snapshotLiveJSON(windowSec)
}

// DrainStatsDeltasJSON drains and returns per-(network_id, exit_ip, uid) byte
// deltas accumulated since the previous call.
func (m *MultiNode) DrainStatsDeltasJSON() string {
	if m == nil {
		return (*statsCollector)(nil).drainDeltasJSON()
	}
	return m.stats.drainDeltasJSON()
}

// ConfigureControlPlaneSync configures and starts in-mesh Control Plane config
// sync and certificate auto-renewal for networkID.
func (m *MultiNode) ConfigureControlPlaneSync(networkID string, syncConfigJSON string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	sb := m.syncBridge.Load()
	if sb == nil {
		return errors.New("sync bridge is unavailable")
	}
	return sb.configure(networkID, syncConfigJSON)
}

// TriggerSyncNow wakes the Control Plane sync loop immediately for networkID.
func (m *MultiNode) TriggerSyncNow(networkID string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	sb := m.syncBridge.Load()
	if sb == nil {
		return errors.New("sync bridge is unavailable")
	}
	return sb.triggerSyncNow(networkID)
}

// SetSyncAutoApply switches whether incoming verified bundles apply immediately
// or wait for ApprovePendingSync on networkID.
func (m *MultiNode) SetSyncAutoApply(networkID string, autoApply bool) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	sb := m.syncBridge.Load()
	if sb == nil {
		return errors.New("sync bridge is unavailable")
	}
	return sb.setAutoApply(networkID, autoApply)
}

// ApprovePendingSync applies a buffered pending config bundle for networkID.
func (m *MultiNode) ApprovePendingSync(networkID string) error {
	if err := m.ensureRunning(); err != nil {
		return err
	}
	sb := m.syncBridge.Load()
	if sb == nil {
		return errors.New("sync bridge is unavailable")
	}
	return sb.approvePending(networkID)
}

// GetSyncStatusJSON returns the current Control Plane sync and renewal status
// for networkID as JSON.
func (m *MultiNode) GetSyncStatusJSON(networkID string) string {
	if m == nil {
		return defaultSyncStatusJSON()
	}
	sb := m.syncBridge.Load()
	if sb == nil {
		return defaultSyncStatusJSON()
	}
	return sb.statusJSON(networkID)
}

func (m *MultiNode) ensureRunning() error {
	if m == nil {
		return errors.New("nebula multi-node is nil")
	}
	m.mu.RLock()
	stopped := m.stopped
	m.mu.RUnlock()
	if stopped {
		return errors.New("nebula multi-node is stopped")
	}
	return nil
}

func (m *MultiNode) networkByID(id string) *muxNetwork {
	if m == nil || id == "" {
		return nil
	}
	return m.networksByID[id]
}

func (m *MultiNode) resolvePreferredNetID(uid int32) string {
	m.mu.RLock()
	defID := m.defaultNetworkID
	mappedID := ""
	if uid >= 0 {
		mappedID = m.appNetworkMap[uid]
	}
	m.mu.RUnlock()
	if mappedID != "" && m.networkByID(mappedID) != nil {
		return mappedID
	}
	return defID
}

func (m *MultiNode) pickNetwork(dstAddr netip.Addr, preferredID string) *muxNetwork {
	preferred := m.networkByID(preferredID)
	if preferred != nil && preferred.containsOverlay(dstAddr) {
		return preferred
	}
	for _, mn := range m.networks {
		if mn.containsOverlay(dstAddr) {
			return mn
		}
	}
	if preferred != nil {
		return preferred
	}
	if len(m.networks) > 0 {
		return m.networks[0]
	}
	return nil
}

func (m *MultiNode) pickNetworkForOverlayOrKeep(dstAddr netip.Addr, current *muxNetwork) *muxNetwork {
	if current != nil && current.containsOverlay(dstAddr) {
		return current
	}
	for _, mn := range m.networks {
		if mn.containsOverlay(dstAddr) {
			return mn
		}
	}
	return current
}

func (m *MultiNode) tunReader() {
	defer m.wg.Done()
	buf := make([]byte, muxTunReadBufSize)
	for {
		n, err := m.tun.Read(buf)
		if err != nil {
			return
		}
		if n < ipv4MinHeaderLen {
			continue
		}
		pkt := buf[:n]
		if pkt[0]>>4 != 4 {
			continue
		}
		ihl := int(pkt[0]&0x0f) << 2
		if ihl < ipv4MinHeaderLen || len(pkt) < ihl {
			continue
		}
		if db := m.dnsBridge.Load(); db != nil && db.maybeHandlePacket(pkt) {
			continue
		}

		var dst4 [4]byte
		copy(dst4[:], pkt[16:20])
		dstAddr := netip.AddrFrom4(dst4)

		proto, localPort, remoteIP, remotePort, ok := parseFlowKey(pkt, true)
		isTCPSYN := pkt[9] == ipProtoTCP && ihl+14 <= len(pkt) && (pkt[ihl+13]&0x02) != 0 && (pkt[ihl+13]&0x10) == 0
		nowNano := m.nowFn().UnixNano()

		uid := int32(-1)
		var targetNet *muxNetwork

		if ok && !isTCPSYN {
			fk := flowKey{
				proto:      proto,
				localPort:  localPort,
				remoteIP:   remoteIP,
				remotePort: remotePort,
			}
			if entry, hit := m.flowTable.lookup(fk, nowNano); hit {
				if cachedNet := m.networkByID(entry.netID); cachedNet != nil {
					uid = entry.uid
					targetNet = m.pickNetworkForOverlayOrKeep(dstAddr, cachedNet)
				}
			}
		}

		if targetNet == nil {
			if (pkt[9] == ipProtoTCP || pkt[9] == ipProtoUDP) && ok {
				if m.cb != nil {
					uid = int32(m.cb.ResolveConnectionUID(int(pkt[9]), m.tunIPStr, int(localPort), dstAddr.String(), int(remotePort)))
				}
			}
			preferredID := m.resolvePreferredNetID(uid)
			targetNet = m.pickNetwork(dstAddr, preferredID)
			if targetNet == nil {
				continue
			}
			if ok {
				fk := flowKey{
					proto:      proto,
					localPort:  localPort,
					remoteIP:   remoteIP,
					remotePort: remotePort,
				}
				m.flowTable.put(fk, flowEntry{
					uid:      uid,
					netID:    targetNet.id,
					lastSeen: nowNano,
				}, nowNano)
			}
		}

		if !rewriteSrcIPv4(pkt, targetNet.vpnIP4) {
			continue
		}
		targetNet.memDev.injectToNebula(pkt)
	}
}

func (m *MultiNode) onFromNebula(pkt []byte) {
	m.onFromNebulaNet(nil, pkt)
}

func (m *MultiNode) onFromNebulaNet(mn *muxNetwork, pkt []byte) {
	if len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return
	}
	if mn != nil {
		if hook := mn.probeHook.Load(); hook != nil {
			if hook.maybeIntercept(pkt) {
				return
			}
		}
		if db := m.dnsBridge.Load(); db != nil && db.maybeInterceptFromNebula(mn.id, pkt) {
			return
		}
		if sb := m.syncBridge.Load(); sb != nil && sb.maybeInterceptFromNebula(mn.id, pkt) {
			return
		}
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	if !rewriteDstIPv4(cp, m.tunIP4) {
		return
	}
	select {
	case <-m.stopCh:
	case m.toTunCh <- cp:
	default:
	}
}

func (m *MultiNode) tunWriter() {
	defer m.wg.Done()
	for {
		select {
		case <-m.stopCh:
			return
		case pkt := <-m.toTunCh:
			if _, err := m.tun.Write(pkt); err != nil {
				select {
				case <-m.stopCh:
					return
				default:
				}
			}
		}
	}
}

func parseMuxConfigJSON(configJSON string) (parsedMuxConfig, error) {
	var out parsedMuxConfig
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return out, errors.New("config JSON must not be empty")
	}

	var raw rawMuxConfig
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return out, fmt.Errorf("invalid multi-node config JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return out, errors.New("invalid multi-node config JSON: unexpected trailing data")
	}

	tunIPStr := strings.TrimSpace(raw.TunIP)
	if tunIPStr == "" {
		tunIPStr = defaultMuxTunIP
	}
	tunIP, err := netip.ParseAddr(tunIPStr)
	if err != nil || tunIP.Is4In6() || !tunIP.Is4() || tunIP.IsUnspecified() {
		return out, fmt.Errorf("invalid tun_ip %q: must be a valid non-unspecified IPv4 address", tunIPStr)
	}
	out.tunIP = tunIP
	out.tunIPStr = tunIP.String()
	out.tunIP4 = tunIP.As4()

	if len(raw.Networks) < 1 || len(raw.Networks) > maxMuxNetworks {
		return out, fmt.Errorf("networks must contain 1..%d entries, got %d", maxMuxNetworks, len(raw.Networks))
	}

	primaryIdx := -1
	for i, n := range raw.Networks {
		if n.Primary {
			primaryIdx = i
			break
		}
	}
	if primaryIdx < 0 {
		primaryIdx = 0
	}

	seenIDs := make(map[string]struct{}, len(raw.Networks))
	networksByID := make(map[string]*muxNetwork, len(raw.Networks))
	out.networks = make([]parsedMuxNetwork, 0, len(raw.Networks))

	for i, n := range raw.Networks {
		if err := validateMuxNetworkID(n.ID); err != nil {
			return out, fmt.Errorf("networks[%d].id %q: %w", i, n.ID, err)
		}
		if _, dup := seenIDs[n.ID]; dup {
			return out, fmt.Errorf("duplicate network id %q", n.ID)
		}
		seenIDs[n.ID] = struct{}{}
		networksByID[n.ID] = &muxNetwork{id: n.ID}

		prof, err := nebula.DecodePhoneProfileQR(n.QR)
		if err != nil {
			return out, fmt.Errorf("networks[%d] (%s) invalid QR: %w", i, n.ID, err)
		}
		vpnIP := prof.VpnPrefix.Addr()
		if !vpnIP.IsValid() || vpnIP.Is4In6() || !vpnIP.Is4() || vpnIP.IsUnspecified() {
			return out, fmt.Errorf("networks[%d] (%s) must have an IPv4 VPN address", i, n.ID)
		}

		isPrimary := i == primaryIdx
		panelListen := strings.TrimSpace(n.PanelListen)
		if panelListen == "" {
			if isPrimary {
				panelListen = defaultPanelListen
			} else {
				panelListen = "127.0.0.1:0"
			}
		}
		statusListen := strings.TrimSpace(n.StatusListen)
		if statusListen == "" {
			if isPrimary {
				statusListen = defaultStatusListen
			} else {
				statusListen = "127.0.0.1:0"
			}
		}

		name := strings.TrimSpace(n.Name)
		if name == "" {
			name = prof.Name
		}

		prefExit := strings.TrimSpace(n.PreferredExit)
		if prefExit != "" {
			ip, err := netip.ParseAddr(prefExit)
			if err != nil || ip.IsUnspecified() {
				return out, fmt.Errorf("networks[%d] (%s) invalid preferred_exit %q", i, n.ID, n.PreferredExit)
			}
			prefExit = ip.Unmap().String()
		}

		var allowedExits []string
		if len(n.AllowedExits) > 0 {
			allowedExits = make([]string, 0, len(n.AllowedExits))
			for j, rawIP := range n.AllowedExits {
				s := strings.TrimSpace(rawIP)
				ip, err := netip.ParseAddr(s)
				if err != nil || ip.IsUnspecified() {
					return out, fmt.Errorf("networks[%d] (%s) invalid allowed_exits[%d] %q", i, n.ID, j, rawIP)
				}
				allowedExits = append(allowedExits, ip.Unmap().String())
			}
		}

		out.networks = append(out.networks, parsedMuxNetwork{
			id:            n.ID,
			name:          name,
			primary:       isPrimary,
			qr:            strings.TrimSpace(n.QR),
			profile:       prof,
			vpnIP:         vpnIP,
			vpnIP4:        vpnIP.As4(),
			panelListen:   panelListen,
			statusListen:  statusListen,
			preferredExit: prefExit,
			allowedExits:  allowedExits,
		})
	}

	defID := strings.TrimSpace(raw.DefaultNetworkID)
	if defID == "" {
		defID = out.networks[primaryIdx].id
	} else if _, ok := seenIDs[defID]; !ok {
		return out, fmt.Errorf("default_network_id %q does not match any configured network", defID)
	}
	out.defaultNetworkID = defID

	if len(raw.AppRoutes) > 0 {
		routes, err := validateRawMuxAppRoutes(raw.AppRoutes, networksByID)
		if err != nil {
			return out, err
		}
		out.appRoutes = routes
	}

	return out, nil
}

func validateMuxNetworkID(id string) error {
	if len(id) == 0 || len(id) > maxMuxNetworkIDLen {
		return fmt.Errorf("must be 1..%d characters", maxMuxNetworkIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return errors.New("must contain only [A-Za-z0-9_-]")
	}
	return nil
}

func parseMuxAppRoutesJSON(routesJSON string, networksByID map[string]*muxNetwork) ([]muxAppRoute, error) {
	trimmed := strings.TrimSpace(routesJSON)
	if trimmed == "" {
		return nil, errors.New("app routes JSON must not be empty")
	}

	var raw []rawMuxAppRoute
	switch trimmed[0] {
	case '[':
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("invalid app routes JSON: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, errors.New("invalid app routes JSON: unexpected trailing data")
		}
		if raw == nil {
			return nil, errors.New("app routes JSON must not be null")
		}
	case '{':
		var env rawMuxAppRoutesEnvelope
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&env); err != nil {
			return nil, fmt.Errorf("invalid app routes JSON: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, errors.New("invalid app routes JSON: unexpected trailing data")
		}
		if env.Routes == nil {
			return nil, errors.New("app routes JSON object requires routes array")
		}
		raw = env.Routes
	default:
		return nil, errors.New("app routes JSON must be an array or {\"routes\":[...]}")
	}

	return validateRawMuxAppRoutes(raw, networksByID)
}

func validateRawMuxAppRoutes(raw []rawMuxAppRoute, networksByID map[string]*muxNetwork) ([]muxAppRoute, error) {
	seenUIDs := make(map[int32]int, len(raw))
	out := make([]muxAppRoute, 0, len(raw))
	for i, item := range raw {
		if item.UID == nil || *item.UID < 0 {
			return nil, fmt.Errorf("app_routes[%d] requires non-negative uid", i)
		}
		if prevIdx, dup := seenUIDs[*item.UID]; dup {
			return nil, fmt.Errorf("app_routes[%d] duplicate uid %d (already defined at index %d)", i, *item.UID, prevIdx)
		}
		seenUIDs[*item.UID] = i
		netID := strings.TrimSpace(item.NetworkID)
		if netID != "" {
			if _, ok := networksByID[netID]; !ok {
				return nil, fmt.Errorf("app_routes[%d] references unknown network_id %q", i, netID)
			}
		}
		exits := make([]netip.Addr, 0, len(item.Exits))
		for j, rawIP := range item.Exits {
			ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
			if err != nil {
				return nil, fmt.Errorf("app_routes[%d].exits[%d] invalid IP %q: %w", i, j, rawIP, err)
			}
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsUnspecified() {
				return nil, fmt.Errorf("app_routes[%d].exits[%d] invalid IP %q", i, j, rawIP)
			}
			exits = append(exits, ip)
		}
		out = append(out, muxAppRoute{
			uid:       *item.UID,
			networkID: netID,
			exits:     exits,
		})
	}
	return out, nil
}
