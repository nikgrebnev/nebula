package nebula

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
)

const (
	defaultExitFailoverInterval      = 3 * time.Second
	defaultExitFailoverThreshold     = 3
	minExitColdGrace                 = 15 * time.Second
	defaultExitRebindGrace           = 8 * time.Second
	defaultExitStandbyWarmupInterval = 20 * time.Second
	defaultExitStandbyWarmupCount    = 2
	maxExitStandbyWarmupCount        = 3
	maxDynamicSplitRoutes            = 4096
	failbackMinRTTImproveMs          = 10.0
	failbackMinRTTFraction           = 0.2
)

var ipv4BroadcastAddr = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// ExitSplitRoute overrides default exit routing for destinations matching CIDR.
// Either Direct is true (bypass default exit) or Via names a single exit VPN IP.
type ExitSplitRoute struct {
	CIDR    netip.Prefix `json:"cidr"`
	Via     netip.Addr   `json:"via,omitzero"`
	Direct  bool         `json:"direct,omitempty"`
	Comment string       `json:"comment,omitempty"`
}

// DynamicSplitRouteEntry describes a temporary DNS-resolved split route
// injected into exitClient's longest-prefix table until TTL expires.
type DynamicSplitRouteEntry struct {
	Prefix netip.Prefix
	Route  ExitSplitRoute
	TTL    time.Duration
	Domain string
}

type dynamicSplitRoute struct {
	route     ExitSplitRoute
	expiresAt time.Time
	domain    string
}

// ExitClientConfig holds configuration for client-side Active-Standby exit
// gateway routing and CIDR split policies. Traffic is never ECMP-balanced across
// exits; only one exit is active for default traffic at any time.
type ExitClientConfig struct {
	DefaultEnabled        bool
	Exits                 []netip.Addr
	PinManualExit         bool
	AutoFailover          bool
	AutoFailback          bool
	FailoverInterval      time.Duration
	FailoverThreshold     int
	StandbyWarmupInterval time.Duration
	StandbyWarmupCount    int
	SplitRoutes           []ExitSplitRoute
}

// ExitClientUpdate carries a partial or full runtime update for exitClient.
// Nil pointer fields retain their current values; non-nil slice pointers replace
// the list (an empty non-nil slice clears it).
type ExitClientUpdate struct {
	DefaultEnabled        *bool             `json:"defaultEnabled,omitempty"`
	Exits                 *[]netip.Addr     `json:"exits,omitempty"`
	ActiveExit            *netip.Addr       `json:"activeExit,omitempty"`
	PinManualExit         *bool             `json:"pinManualExit,omitempty"`
	AutoFailover          *bool             `json:"autoFailover,omitempty"`
	AutoFailback          *bool             `json:"autoFailback,omitempty"`
	FailoverInterval      *time.Duration    `json:"failoverInterval,omitempty"`
	FailoverThreshold     *int              `json:"failoverThreshold,omitempty"`
	StandbyWarmupInterval *time.Duration    `json:"standbyWarmupInterval,omitempty"`
	StandbyWarmupCount    *int              `json:"standbyWarmupCount,omitempty"`
	SplitRoutes           *[]ExitSplitRoute `json:"splitRoutes,omitempty"`
}

// ExitNodeView is a live view of one candidate exit gateway (from mesh map
// linkFlagExitNat discovery and/or exit_client.exits configuration).
type ExitNodeView struct {
	VPNIP      netip.Addr `json:"vpnIp"`
	Name       string     `json:"name,omitempty"`
	Active     bool       `json:"active,omitempty"`
	Configured bool       `json:"configured,omitempty"`
	Discovered bool       `json:"discovered,omitempty"`
	Direct     bool       `json:"direct"`
	Uplink     uint32     `json:"uplink,omitempty"`
	Via        netip.Addr `json:"via,omitzero"`
	Chain      netip.Addr `json:"chain,omitzero"`
	RTTMs      float64    `json:"rttMs,omitempty"`
	LossPct    float64    `json:"lossPct"`
	BulkState  string     `json:"bulkState,omitempty"`
	LowMTU     bool       `json:"lowMtu,omitempty"`
	AmRelay    bool       `json:"amRelay,omitempty"`
	AgeS       int        `json:"ageS,omitempty"`
	HasTunnel  bool       `json:"hasTunnel"`
	Healthy    bool       `json:"healthy"`
}

// ExitClientSnapshot is an immutable point-in-time view of exitClient state and
// enriched candidate exit health for runtime control APIs and the web panel.
type ExitClientSnapshot struct {
	DefaultEnabled        bool             `json:"defaultEnabled"`
	ActiveExit            netip.Addr       `json:"activeExit,omitzero"`
	Exits                 []netip.Addr     `json:"exits"`
	AutoFailover          bool             `json:"autoFailover"`
	AutoFailback          bool             `json:"autoFailback"`
	FailoverInterval      time.Duration    `json:"failoverInterval"`
	FailoverThreshold     int              `json:"failoverThreshold"`
	StandbyWarmupInterval time.Duration    `json:"standbyWarmupInterval"`
	StandbyWarmupCount    int              `json:"standbyWarmupCount"`
	LastSwitchReason      string           `json:"lastSwitchReason,omitempty"`
	LastSwitchAt          time.Time        `json:"lastSwitchAt,omitzero"`
	SplitRoutes           []ExitSplitRoute `json:"splitRoutes"`
	AvailableExits        []ExitNodeView   `json:"availableExits"`
}

// statusExitClient reports live exit_client state for /status.json when configured.
type statusExitClient struct {
	DefaultEnabled   bool             `json:"defaultEnabled"`
	ActiveExit       string           `json:"activeExit,omitempty"`
	Exits            []string         `json:"exits"`
	AutoFailover     bool             `json:"autoFailover"`
	AutoFailback     bool             `json:"autoFailback"`
	LastSwitchReason string           `json:"lastSwitchReason,omitempty"`
	LastSwitchAt     string           `json:"lastSwitchAt,omitempty"`
	SplitRoutes      []ExitSplitRoute `json:"splitRoutes"`
	AvailableExits   []ExitNodeView   `json:"availableExits"`
}

// exitPeerHealth summarizes live tunnel health for one exit candidate.
type exitPeerHealth struct {
	Reachable   bool
	Direct      bool
	RTTMs       float64
	LossPct     float64
	LastProbeAt time.Time
	BulkState   string
	HasTunnel   bool
	Name        string
	Uplink      uint32
	Via         netip.Addr
	Chain       netip.Addr
}

// isHealthy reports whether an exit node is eligible to carry traffic. A cold
// exit with no tunnel yet is treated as healthy so selecting it immediately
// initiates a handshake instead of immediately failing over away from it.
func (h exitPeerHealth) isHealthy() bool {
	if !h.HasTunnel {
		return true
	}
	if !h.Reachable {
		return false
	}
	if h.LossPct >= 100 {
		return false
	}
	if h.BulkState == "cut" || h.BulkState == "fail" {
		return false
	}
	return true
}

func (h exitPeerHealth) hasMeasuredRTT() bool {
	return h.HasTunnel && h.RTTMs > 0 && !math.IsNaN(h.RTTMs) && !math.IsInf(h.RTTMs, 0)
}

func failoverReasonDetail(h exitPeerHealth) string {
	switch {
	case !h.HasTunnel:
		return "no-tunnel"
	case h.BulkState == "cut" || h.BulkState == "fail":
		return "bulk=" + h.BulkState
	case h.LossPct >= 100:
		return "loss=100%"
	case !h.Reachable:
		return "unreachable"
	default:
		return "unhealthy"
	}
}

// exitRouteSnapshot is swapped atomically so packet-path RouteFor stays lock-free.
type exitRouteSnapshot struct {
	splitTable     *bart.Table[ExitSplitRoute]
	defaultEnabled bool
	activeExit     netip.Addr
	exits          map[netip.Addr]struct{}
}

type exitClientOptions struct {
	Config        ExitClientConfig
	PinManualExit bool
	Logger        *slog.Logger
	Now           func() time.Time
	RebindGrace   time.Duration
	Probe         func(ip netip.Addr, now time.Time) exitPeerHealth
	MapNodes      func(now time.Time) []exitNatMapNode
	IsSelf        func(ip netip.Addr) bool
	OnChange      func(ExitClientSnapshot)
	WarmPeer      func(ip netip.Addr)
}

// exitClient manages strict single-exit Active-Standby failover and longest-prefix
// split routing on a Nebula client node.
type exitClient struct {
	l               *slog.Logger
	nowFn           func() time.Time
	probeFn         func(ip netip.Addr, now time.Time) exitPeerHealth
	mapFn           func(now time.Time) []exitNatMapNode
	hasMapDiscovery bool
	isSelfFn        func(ip netip.Addr) bool
	onChange        func(ExitClientSnapshot)
	warmPeerFn      func(ip netip.Addr)

	routeSnap          atomic.Pointer[exitRouteSnapshot]
	appRulesSnap       atomic.Pointer[appRulesSnapshot]
	uidResolver        atomic.Pointer[uidResolverHolder]
	healthSnap         atomic.Pointer[exitHealthSnapshot]
	probePortOverrides atomic.Pointer[map[uint16]netip.Addr]

	appMu       sync.Mutex
	appGen      uint64
	flowCache   *appFlowCache
	probeMu     sync.Mutex
	probePortMu sync.Mutex

	mu                  sync.Mutex
	cfg                 ExitClientConfig
	pinManualExit       bool
	exitPool            map[netip.Addr]struct{}
	exitPoolOrder       []netip.Addr
	activeExit          netip.Addr
	manualExit          netip.Addr
	gen                 uint64
	unhealthyTicks      int
	lastUnhealthyAt     time.Time
	coldSince           time.Time
	rebindGraceDuration time.Duration
	rebindAt            time.Time
	rebindGraceUntil    time.Time
	failbackCandidate   netip.Addr
	failbackTicks       int
	lastSwitchReason    string
	lastSwitchAt        time.Time
	dynamicRoutes       map[netip.Prefix]dynamicSplitRoute

	started    bool
	closed     bool
	stopCh     chan struct{}
	wakeCh     chan struct{}
	degradedCh chan struct{}
	wg         sync.WaitGroup
}

func defaultExitClientConfig() ExitClientConfig {
	return ExitClientConfig{
		DefaultEnabled:        false,
		AutoFailover:          true,
		AutoFailback:          false,
		FailoverInterval:      defaultExitFailoverInterval,
		FailoverThreshold:     defaultExitFailoverThreshold,
		StandbyWarmupInterval: defaultExitStandbyWarmupInterval,
		StandbyWarmupCount:    defaultExitStandbyWarmupCount,
	}
}

func newExitClient(opts exitClientOptions) (*exitClient, error) {
	cfg, err := normalizeExitClientConfig(opts.Config, opts.IsSelf)
	if err != nil {
		return nil, err
	}
	l := opts.Logger
	if l == nil {
		l = slog.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	probeFn := opts.Probe
	if probeFn == nil {
		probeFn = func(netip.Addr, time.Time) exitPeerHealth { return exitPeerHealth{} }
	}
	mapFn := opts.MapNodes
	if mapFn == nil {
		mapFn = func(time.Time) []exitNatMapNode { return nil }
	}

	rebindGrace := opts.RebindGrace
	if rebindGrace <= 0 {
		rebindGrace = defaultExitRebindGrace
	}

	pinManualExit := opts.PinManualExit || cfg.PinManualExit
	cfg.PinManualExit = pinManualExit

	ec := &exitClient{
		l:                   l,
		nowFn:               nowFn,
		probeFn:             probeFn,
		mapFn:               mapFn,
		hasMapDiscovery:     opts.MapNodes != nil,
		isSelfFn:            opts.IsSelf,
		onChange:            opts.OnChange,
		warmPeerFn:          opts.WarmPeer,
		cfg:                 cfg,
		pinManualExit:       pinManualExit,
		rebindGraceDuration: rebindGrace,
		flowCache:           newAppFlowCache(appFlowCacheMaxEntries),
		stopCh:              make(chan struct{}),
		wakeCh:              make(chan struct{}, 1),
		degradedCh:          make(chan struct{}, 1),
	}
	if len(cfg.Exits) > 0 {
		ec.activeExit = cfg.Exits[0]
	}
	ec.publishSnapshotLocked()
	return ec, nil
}

func newExitClientForInterface(l *slog.Logger, c *config.C, ifce *Interface, initial ExitClientConfig) (*exitClient, error) {
	// Reusable goroutine-local buffers for zero-alloc standby keepalive/warmup probes.
	var warmMu sync.Mutex
	warmNB := make([]byte, 12)
	warmOut := make([]byte, mtu)

	ec, err := newExitClient(exitClientOptions{
		Config: initial,
		Logger: l,
		Probe: func(ip netip.Addr, now time.Time) exitPeerHealth {
			return probeInterfacePeerHealth(ifce, ip, now)
		},
		MapNodes: func(now time.Time) []exitNatMapNode {
			if ifce == nil || ifce.lightHouse == nil {
				return nil
			}
			return ifce.lightHouse.exitNatMapNodes(now)
		},
		IsSelf: func(ip netip.Addr) bool {
			return ifce != nil && ifce.myVpnAddrsTable != nil && ifce.myVpnAddrsTable.Contains(ip)
		},
		WarmPeer: func(ip netip.Addr) {
			if ifce == nil || !ip.IsValid() {
				return
			}
			warmMu.Lock()
			ifce.SendMessageToVpnAddr(header.Test, header.TestRequest, ip, nil, warmNB, warmOut)
			warmMu.Unlock()
		},
	})
	if err != nil {
		return nil, err
	}
	if c != nil {
		c.RegisterReloadCallback(ec.ReloadConfig)
	}
	return ec, nil
}

// RouteFor returns the single exit gateway for dst, or (zero, true) when an
// explicit Direct split rule matched so the caller skips default exit routing.
// Returns (zero, false) when exitClient does not handle dst.
func (ec *exitClient) RouteFor(dst netip.Addr) (netip.Addr, bool) {
	if ec == nil || !dst.IsValid() {
		return netip.Addr{}, false
	}
	snap := ec.routeSnap.Load()
	if snap == nil {
		return netip.Addr{}, false
	}
	dst = dst.Unmap()
	if snap.splitTable != nil {
		if rule, ok := snap.splitTable.Lookup(dst); ok {
			if rule.Direct {
				return netip.Addr{}, true
			}
			return rule.Via, true
		}
	}
	if snap.defaultEnabled && snap.activeExit.IsValid() {
		return snap.activeExit, true
	}
	return netip.Addr{}, false
}

// Configure validates and applies a partial or full update atomically.
func (ec *exitClient) Configure(update ExitClientUpdate) error {
	now := ec.now()
	ec.mu.Lock()
	next := ec.cfg
	next.Exits = slices.Clone(ec.cfg.Exits)
	next.SplitRoutes = slices.Clone(ec.cfg.SplitRoutes)

	if update.DefaultEnabled != nil {
		next.DefaultEnabled = *update.DefaultEnabled
	}
	if update.Exits != nil {
		next.Exits = slices.Clone(*update.Exits)
	}
	if update.PinManualExit != nil {
		next.PinManualExit = *update.PinManualExit
	}
	if update.AutoFailover != nil {
		next.AutoFailover = *update.AutoFailover
	}
	if update.AutoFailback != nil {
		next.AutoFailback = *update.AutoFailback
	}
	if update.FailoverInterval != nil {
		next.FailoverInterval = *update.FailoverInterval
	}
	if update.FailoverThreshold != nil {
		next.FailoverThreshold = *update.FailoverThreshold
	}
	if update.StandbyWarmupInterval != nil {
		next.StandbyWarmupInterval = *update.StandbyWarmupInterval
	}
	if update.StandbyWarmupCount != nil {
		next.StandbyWarmupCount = *update.StandbyWarmupCount
	}
	if update.SplitRoutes != nil {
		next.SplitRoutes = slices.Clone(*update.SplitRoutes)
	}

	norm, err := normalizeExitClientConfig(next, ec.isSelfFn)
	if err != nil {
		ec.mu.Unlock()
		return err
	}

	nextActive, activeChanged, err := ec.resolveNextActiveLocked(norm.Exits, update.ActiveExit)
	if err != nil {
		ec.mu.Unlock()
		return err
	}

	ec.cfg = norm
	ec.pinManualExit = norm.PinManualExit
	ec.gen++
	ec.reconcileAppExitRulesLocked(norm.Exits)
	if update.ActiveExit != nil {
		if !(*update.ActiveExit).IsValid() || nextActive != ec.manualExit {
			ec.manualExit = netip.Addr{}
		}
	} else if ec.manualExit.IsValid() && !slices.Contains(norm.Exits, ec.manualExit) {
		ec.manualExit = netip.Addr{}
	}
	if activeChanged {
		ec.activeExit = nextActive
		ec.unhealthyTicks = 0
		ec.lastUnhealthyAt = time.Time{}
		ec.coldSince = time.Time{}
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		if update.ActiveExit != nil && nextActive.IsValid() {
			if (*update.ActiveExit).IsValid() {
				ec.lastSwitchReason = "manual"
			} else {
				ec.lastSwitchReason = "auto"
			}
			ec.lastSwitchAt = now
		}
	}
	ec.publishSnapshotLocked()
	onChange := ec.onChange
	ec.mu.Unlock()

	ec.nudgeMonitor()
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
	return nil
}

func (ec *exitClient) inExitPoolLocked(addr netip.Addr) bool {
	if len(ec.exitPool) == 0 {
		return true
	}
	_, ok := ec.exitPool[addr.Unmap()]
	return ok
}

func (ec *exitClient) poolExitsLocked(exits []netip.Addr) []netip.Addr {
	if len(ec.exitPool) == 0 {
		return exits
	}
	out := make([]netip.Addr, 0, len(exits)+len(ec.exitPoolOrder))
	seen := make(map[netip.Addr]struct{}, len(ec.exitPool))
	for _, ip := range exits {
		if ec.inExitPoolLocked(ip) {
			out = append(out, ip)
			seen[ip] = struct{}{}
		}
	}
	for _, ip := range ec.exitPoolOrder {
		if _, ok := seen[ip]; !ok {
			out = append(out, ip)
			seen[ip] = struct{}{}
		}
	}
	return out
}

func (ec *exitClient) pickBestInPoolLocked(exits []netip.Addr) netip.Addr {
	pool := ec.poolExitsLocked(exits)
	if len(pool) == 0 {
		return netip.Addr{}
	}
	if snap := ec.healthSnap.Load(); snap != nil && len(snap.peers) > 0 {
		if cand, ok := bestHealthyCandidate(pool, netip.Addr{}, snap.peers); ok {
			return cand
		}
	}
	return pool[0]
}

// SetExitPool restricts automatic exit selection, auto_failover, and
// auto_failback to addrs. An empty slice clears the filter so all exits are
// eligible. Excluded exits remain in Exits and AvailableExits (MobileStatus).
func (ec *exitClient) SetExitPool(addrs []netip.Addr) {
	if ec == nil {
		return
	}
	dedup := make([]netip.Addr, 0, len(addrs))
	pool := make(map[netip.Addr]struct{}, len(addrs))
	for _, raw := range addrs {
		ip, err := validateExitAddr(raw, ec.isSelfFn)
		if err != nil {
			continue
		}
		if _, dup := pool[ip]; dup {
			continue
		}
		pool[ip] = struct{}{}
		dedup = append(dedup, ip)
	}

	now := ec.now()
	ec.mu.Lock()
	ec.exitPool = pool
	ec.exitPoolOrder = dedup
	ec.gen++
	manualValid := ec.manualExit.IsValid()
	active := ec.activeExit
	inPool := ec.inExitPoolLocked(active)
	needSwitch := !manualValid && len(pool) > 0 && !inPool
	gen := ec.gen
	ec.mu.Unlock()

	if needSwitch {
		health := make(map[netip.Addr]exitPeerHealth, len(dedup))
		for _, ip := range dedup {
			health[ip] = ec.probeFn(ip, now)
		}
		cand, ok := bestHealthyCandidate(dedup, netip.Addr{}, health)
		if !ok && len(dedup) > 0 {
			cand = dedup[0]
		}

		ec.mu.Lock()
		if ec.gen == gen && !ec.manualExit.IsValid() && len(ec.exitPool) > 0 && !ec.inExitPoolLocked(ec.activeExit) && cand.IsValid() {
			prev := ec.activeExit
			ec.switchActiveLocked(cand, "exit pool updated", now)
			onChange := ec.onChange
			ec.mu.Unlock()

			if prev != cand {
				ec.l.Info("Switched active exit gateway", "from", prev, "to", cand, "reason", "exit pool updated")
			}
			ec.nudgeMonitor()
			if onChange != nil {
				onChange(ec.Snapshot(now))
			}
			return
		}
		ec.mu.Unlock()
	}

	ec.nudgeMonitor()
}

func (ec *exitClient) resolveNextActiveLocked(exits []netip.Addr, explicit *netip.Addr) (netip.Addr, bool, error) {
	if explicit != nil {
		ip := *explicit
		if !ip.IsValid() {
			cand := ec.pickBestInPoolLocked(exits)
			return cand, ec.activeExit != cand, nil
		}
		ip, err := validateExitAddr(ip, ec.isSelfFn)
		if err != nil {
			return netip.Addr{}, false, err
		}
		return ip, ec.activeExit != ip, nil
	}
	if ec.activeExit.IsValid() && slices.Contains(exits, ec.activeExit) {
		if ec.manualExit.IsValid() || ec.inExitPoolLocked(ec.activeExit) {
			return ec.activeExit, false, nil
		}
	}
	cand := ec.pickBestInPoolLocked(exits)
	return cand, ec.activeExit != cand, nil
}

// SelectActiveExit manually switches the single active exit gateway to ip.
// If ip is not yet in the configured exits list, it is appended so discovered
// mesh exits can be selected directly from the UI without a second call.
func (ec *exitClient) SelectActiveExit(ip netip.Addr) error {
	addr, err := validateExitAddr(ip, ec.isSelfFn)
	if err != nil {
		return err
	}
	now := ec.now()

	ec.mu.Lock()
	if !slices.Contains(ec.cfg.Exits, addr) {
		ec.cfg.Exits = append(slices.Clone(ec.cfg.Exits), addr)
	}
	prev := ec.activeExit
	ec.activeExit = addr
	ec.manualExit = addr
	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	ec.coldSince = time.Time{}
	ec.failbackCandidate = netip.Addr{}
	ec.failbackTicks = 0
	ec.gen++
	if prev != addr {
		ec.lastSwitchReason = "manual"
		ec.lastSwitchAt = now
	}
	ec.publishSnapshotLocked()
	onChange := ec.onChange
	ec.mu.Unlock()

	if prev != addr {
		ec.l.Info("Selected active exit gateway", "from", prev, "to", addr, "reason", "manual")
	}
	ec.nudgeMonitor()
	if onChange != nil {
		onChange(ec.Snapshot(now))
	}
	return nil
}

// Snapshot returns a thread-safe point-in-time snapshot of exitClient settings
// and enriched live views of all configured and mesh-map discovered exit nodes.
func (ec *exitClient) Snapshot(now time.Time) ExitClientSnapshot {
	ec.mu.Lock()
	cfg := ec.cfg
	exits := slices.Clone(cfg.Exits)
	routes := slices.Clone(cfg.SplitRoutes)
	active := ec.activeExit
	reason := ec.lastSwitchReason
	switchAt := ec.lastSwitchAt
	ec.mu.Unlock()

	if exits == nil {
		exits = []netip.Addr{}
	}
	if routes == nil {
		routes = []ExitSplitRoute{}
	}

	return ExitClientSnapshot{
		DefaultEnabled:        cfg.DefaultEnabled,
		ActiveExit:            active,
		Exits:                 exits,
		AutoFailover:          cfg.AutoFailover,
		AutoFailback:          cfg.AutoFailback,
		FailoverInterval:      cfg.FailoverInterval,
		FailoverThreshold:     cfg.FailoverThreshold,
		StandbyWarmupInterval: cfg.StandbyWarmupInterval,
		StandbyWarmupCount:    cfg.StandbyWarmupCount,
		LastSwitchReason:      reason,
		LastSwitchAt:          switchAt,
		SplitRoutes:           routes,
		AvailableExits:        ec.buildAvailableExits(exits, active, now),
	}
}

func (ec *exitClient) buildAvailableExits(exits []netip.Addr, active netip.Addr, now time.Time) []ExitNodeView {
	discovered := ec.mapFn(now)
	mapByIP := make(map[netip.Addr]exitNatMapNode, len(discovered))
	for _, n := range discovered {
		if !n.VPNAddr.IsValid() || (ec.isSelfFn != nil && ec.isSelfFn(n.VPNAddr)) {
			continue
		}
		mapByIP[n.VPNAddr.Unmap()] = n
	}

	seen := make(map[netip.Addr]struct{}, len(exits)+len(mapByIP))
	out := make([]ExitNodeView, 0, len(exits)+len(mapByIP))

	appendView := func(ip netip.Addr, configured bool) {
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		mn, isMap := mapByIP[ip]
		h := ec.probeFn(ip, now)
		name := h.Name
		if name == "" {
			name = mn.Name
		}
		out = append(out, ExitNodeView{
			VPNIP:      ip,
			Name:       name,
			Active:     ip == active,
			Configured: configured,
			Discovered: isMap,
			Direct:     h.Direct,
			Uplink:     h.Uplink,
			Via:        h.Via,
			Chain:      h.Chain,
			RTTMs:      h.RTTMs,
			LossPct:    h.LossPct,
			BulkState:  h.BulkState,
			LowMTU:     mn.LowMTU,
			AmRelay:    mn.AmRelay,
			AgeS:       mn.AgeS,
			HasTunnel:  h.HasTunnel,
			Healthy:    h.isHealthy(),
		})
	}

	for _, ip := range exits {
		appendView(ip, true)
	}
	if active.IsValid() {
		appendView(active, false)
	}
	extra := make([]netip.Addr, 0, len(mapByIP))
	for ip := range mapByIP {
		if _, dup := seen[ip]; !dup {
			extra = append(extra, ip)
		}
	}
	slices.SortFunc(extra, netip.Addr.Compare)
	for _, ip := range extra {
		appendView(ip, false)
	}
	return out
}

// Status returns a compact /status.json representation when exit_client is
// configured (default enabled, exits listed, or split routes set), or nil when idle.
func (ec *exitClient) Status(now time.Time) *statusExitClient {
	if ec == nil {
		return nil
	}
	snap := ec.Snapshot(now)
	if !snap.DefaultEnabled && len(snap.Exits) == 0 && len(snap.SplitRoutes) == 0 && !snap.ActiveExit.IsValid() {
		return nil
	}
	exitStrs := make([]string, len(snap.Exits))
	for i, ip := range snap.Exits {
		exitStrs[i] = ip.String()
	}
	st := &statusExitClient{
		DefaultEnabled:   snap.DefaultEnabled,
		Exits:            exitStrs,
		AutoFailover:     snap.AutoFailover,
		AutoFailback:     snap.AutoFailback,
		LastSwitchReason: snap.LastSwitchReason,
		SplitRoutes:      snap.SplitRoutes,
		AvailableExits:   snap.AvailableExits,
	}
	if snap.ActiveExit.IsValid() {
		st.ActiveExit = snap.ActiveExit.String()
	}
	if !snap.LastSwitchAt.IsZero() {
		st.LastSwitchAt = snap.LastSwitchAt.UTC().Format(time.RFC3339)
	}
	return st
}

// Start launches the Active-Standby health monitor goroutine. It is idempotent
// and exits cleanly when ctx is canceled or Close is called.
func (ec *exitClient) Start(ctx context.Context) {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	if ec.started || ec.closed {
		ec.mu.Unlock()
		return
	}
	ec.started = true
	ec.wg.Add(1)
	ec.mu.Unlock()

	go ec.monitorLoop(ctx)
}

// Close stops the health monitor goroutine and waits for it to exit.
func (ec *exitClient) Close() error {
	if ec == nil {
		return nil
	}
	ec.mu.Lock()
	if !ec.closed {
		ec.closed = true
		close(ec.stopCh)
	}
	ec.mu.Unlock()
	ec.wg.Wait()
	return nil
}

func (ec *exitClient) monitorSchedule() (interval, warmup time.Duration, active bool) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	appSnap := ec.appRulesSnap.Load()
	hasAppExits := appSnap != nil && len(appSnap.extraExits) > 0
	globalActive := ec.cfg.AutoFailover && (len(ec.cfg.Exits) >= 2 || len(ec.poolExitsLocked(ec.cfg.Exits)) >= 2)
	if !ec.cfg.DefaultEnabled || (!globalActive && !hasAppExits) {
		return 0, 0, false
	}
	return ec.cfg.FailoverInterval, ec.cfg.StandbyWarmupInterval, true
}

func (ec *exitClient) nudgeMonitor() {
	select {
	case ec.wakeCh <- struct{}{}:
	default:
	}
}

// NotifyRebind opens a grace window and clears transient degradation counters
// so temporary UDP/relay drops during Wi-Fi/cellular roaming do not trigger
// an unwanted exit failover.
func (ec *exitClient) NotifyRebind() {
	if ec == nil {
		return
	}
	now := ec.now()
	ec.mu.Lock()
	grace := ec.rebindGraceDuration
	if grace <= 0 {
		grace = defaultExitRebindGrace
	}
	ec.rebindAt = now
	ec.rebindGraceUntil = now.Add(grace)
	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	ec.coldSince = time.Time{}
	ec.failbackCandidate = netip.Addr{}
	ec.failbackTicks = 0
	ec.mu.Unlock()
}

// NotifyPeerDegraded wakes the failover monitor immediately when the active exit
// or any exit referenced by an active AppExitRule enters pendingDeletion or fails
// a 32KB bulk probe, avoiding waiting for the next failover_interval tick.
func (ec *exitClient) NotifyPeerDegraded(vpnIP netip.Addr) {
	if ec == nil || !vpnIP.IsValid() {
		return
	}
	ip := vpnIP.Unmap()
	snap := ec.routeSnap.Load()
	if snap == nil || !snap.defaultEnabled {
		return
	}
	relevant := snap.activeExit == ip
	if !relevant {
		if appSnap := ec.appRulesSnap.Load(); appSnap != nil {
			_, relevant = appSnap.extraSet[ip]
		}
	}
	if !relevant {
		return
	}
	select {
	case ec.degradedCh <- struct{}{}:
	default:
	}
}

func stopExitTimer(t **time.Timer) {
	if *t == nil {
		return
	}
	if !(*t).Stop() {
		select {
		case <-(*t).C:
		default:
		}
	}
	*t = nil
}

func (ec *exitClient) monitorLoop(ctx context.Context) {
	defer ec.wg.Done()
	var failoverTimer, warmupTimer *time.Timer
	var curFailoverInterval, curWarmupInterval time.Duration
	defer stopExitTimer(&failoverTimer)
	defer stopExitTimer(&warmupTimer)

	for {
		interval, warmupInterval, active := ec.monitorSchedule()
		if !active {
			stopExitTimer(&failoverTimer)
			stopExitTimer(&warmupTimer)
			curFailoverInterval = 0
			curWarmupInterval = 0
			select {
			case <-ctx.Done():
				return
			case <-ec.stopCh:
				return
			case <-ec.wakeCh:
				continue
			case <-ec.degradedCh:
				continue
			}
		}
		if failoverTimer == nil || curFailoverInterval != interval {
			stopExitTimer(&failoverTimer)
			failoverTimer = time.NewTimer(interval)
			curFailoverInterval = interval
		}
		if warmupInterval > 0 && ec.warmPeerFn != nil {
			if warmupTimer == nil || curWarmupInterval != warmupInterval {
				stopExitTimer(&warmupTimer)
				warmupTimer = time.NewTimer(warmupInterval)
				curWarmupInterval = warmupInterval
			}
		} else {
			stopExitTimer(&warmupTimer)
			curWarmupInterval = 0
		}

		var warmupC <-chan time.Time
		if warmupTimer != nil {
			warmupC = warmupTimer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-ec.stopCh:
			return
		case <-ec.wakeCh:
			stopExitTimer(&failoverTimer)
			continue
		case <-ec.degradedCh:
			stopExitTimer(&failoverTimer)
			ec.evaluateFailover(ec.now())
		case <-failoverTimer.C:
			failoverTimer = nil
			ec.evaluateFailover(ec.now())
		case <-warmupC:
			warmupTimer = nil
			ec.warmStandbyExits()
		}
	}
}

// warmStandbyExits sends a lightweight probe to the top standby exits and all
// exits referenced by active per-app rules so their tunnels and path_probe stats
// remain warm and failover requires zero handshake RTT.
func (ec *exitClient) warmStandbyExits() {
	ec.mu.Lock()
	appSnap := ec.appRulesSnap.Load()
	var appExits []netip.Addr
	if appSnap != nil {
		appExits = appSnap.extraExits
	}
	if !ec.cfg.DefaultEnabled || ec.cfg.StandbyWarmupInterval <= 0 || ec.warmPeerFn == nil {
		ec.mu.Unlock()
		return
	}
	hasGlobalStandby := ec.cfg.AutoFailover && len(ec.cfg.Exits) >= 2 && ec.cfg.StandbyWarmupCount > 0
	if !hasGlobalStandby && len(appExits) == 0 {
		ec.mu.Unlock()
		return
	}
	seen := make(map[netip.Addr]struct{}, len(ec.cfg.Exits)+len(appExits))
	var targets []netip.Addr
	if hasGlobalStandby {
		limit := min(ec.cfg.StandbyWarmupCount, len(ec.cfg.Exits)-1)
		targets = make([]netip.Addr, 0, limit+len(appExits))
		for _, ip := range ec.cfg.Exits {
			if ip == ec.activeExit {
				continue
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			targets = append(targets, ip)
			if len(targets) >= limit {
				break
			}
		}
	}
	for _, ip := range appExits {
		if ip == ec.activeExit {
			continue
		}
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		targets = append(targets, ip)
	}
	warmFn := ec.warmPeerFn
	ec.mu.Unlock()

	for _, ip := range targets {
		warmFn(ip)
	}
}

// evaluateFailover performs one synchronous Active-Standby health check cycle
// and refreshes the atomic peer health snapshot used by per-app routing.
// Safe to call directly in deterministic unit tests without sleeping.
func (ec *exitClient) evaluateFailover(now time.Time) {
	ec.mu.Lock()
	appSnap := ec.appRulesSnap.Load()
	var appExits []netip.Addr
	if appSnap != nil {
		appExits = appSnap.extraExits
	}
	globalFailover := ec.cfg.DefaultEnabled && ec.cfg.AutoFailover && (len(ec.cfg.Exits) >= 2 || len(ec.poolExitsLocked(ec.cfg.Exits)) >= 2)
	probeAppExits := ec.cfg.DefaultEnabled && len(appExits) > 0
	if !globalFailover && !probeAppExits {
		ec.unhealthyTicks = 0
		ec.lastUnhealthyAt = time.Time{}
		ec.coldSince = time.Time{}
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		ec.mu.Unlock()
		return
	}
	exits := slices.Clone(ec.cfg.Exits)
	poolOrder := slices.Clone(ec.exitPoolOrder)
	active := ec.activeExit
	gen := ec.gen
	ec.mu.Unlock()

	ec.probeMu.Lock()
	health := make(map[netip.Addr]exitPeerHealth, len(exits)+len(poolOrder)+len(appExits)+1)
	if active.IsValid() {
		health[active] = ec.probeFn(active, now)
	}
	for _, ip := range exits {
		if _, ok := health[ip]; !ok {
			health[ip] = ec.probeFn(ip, now)
		}
	}
	for _, ip := range poolOrder {
		if _, ok := health[ip]; !ok {
			health[ip] = ec.probeFn(ip, now)
		}
	}
	for _, ip := range appExits {
		if _, ok := health[ip]; !ok {
			health[ip] = ec.probeFn(ip, now)
		}
	}
	if latestAppSnap := ec.appRulesSnap.Load(); latestAppSnap != nil {
		for _, ip := range latestAppSnap.extraExits {
			if _, ok := health[ip]; !ok {
				health[ip] = ec.probeFn(ip, now)
			}
		}
	}
	ec.healthSnap.Store(&exitHealthSnapshot{peers: health})
	ec.probeMu.Unlock()

	if !globalFailover {
		return
	}

	ec.mu.Lock()
	if ec.gen != gen || !ec.cfg.DefaultEnabled || !ec.cfg.AutoFailover || (len(ec.cfg.Exits) < 2 && len(ec.poolExitsLocked(ec.cfg.Exits)) < 2) {
		ec.mu.Unlock()
		return
	}
	switched, from, to, reason := ec.applyFailoverLocked(now, health)
	onChange := ec.onChange
	ec.mu.Unlock()

	if switched {
		ec.l.Info("Switched active exit gateway", "from", from, "to", to, "reason", reason)
		if onChange != nil {
			onChange(ec.Snapshot(now))
		}
	}
}

func (ec *exitClient) coldGraceLocked() time.Duration {
	return max(minExitColdGrace, time.Duration(ec.cfg.FailoverThreshold)*ec.cfg.FailoverInterval)
}

func (ec *exitClient) applyFailoverLocked(now time.Time, health map[netip.Addr]exitPeerHealth) (switched bool, from, to netip.Addr, reason string) {
	active := ec.activeExit
	if ec.pinManualExit && ec.manualExit.IsValid() {
		ec.unhealthyTicks = 0
		ec.lastUnhealthyAt = time.Time{}
		ec.coldSince = time.Time{}
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		if ec.activeExit != ec.manualExit {
			ec.activeExit = ec.manualExit
			ec.publishSnapshotLocked()
		}
		return false, netip.Addr{}, netip.Addr{}, ""
	}
	poolExits := ec.poolExitsLocked(ec.cfg.Exits)
	if !active.IsValid() {
		if len(poolExits) == 0 {
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		cand, ok := bestHealthyCandidate(poolExits, netip.Addr{}, health)
		if !ok {
			cand = poolExits[0]
		}
		reason = fmt.Sprintf("auto: %s selected", cand)
		ec.switchActiveLocked(cand, reason, now)
		return true, netip.Addr{}, cand, reason
	}
	if !ec.manualExit.IsValid() && len(ec.exitPool) > 0 && !ec.inExitPoolLocked(active) && len(poolExits) > 0 {
		cand, ok := bestHealthyCandidate(poolExits, netip.Addr{}, health)
		if !ok {
			cand = poolExits[0]
		}
		reason = "exit pool updated"
		ec.switchActiveLocked(cand, reason, now)
		return true, active, cand, reason
	}
	activeHealth := health[active]
	if !ec.rebindGraceUntil.IsZero() {
		earlyClear := !ec.rebindAt.IsZero() &&
			activeHealth.LastProbeAt.After(ec.rebindAt) &&
			(activeHealth.isHealthy() || activeHealth.LossPct >= 100)
		if !earlyClear && now.Before(ec.rebindGraceUntil) {
			ec.unhealthyTicks = 0
			ec.lastUnhealthyAt = time.Time{}
			ec.coldSince = time.Time{}
			ec.failbackCandidate = netip.Addr{}
			ec.failbackTicks = 0
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		ec.rebindGraceUntil = time.Time{}
	}
	threshold := ec.cfg.FailoverThreshold

	activeHealthy := activeHealth.isHealthy()
	if !activeHealth.HasTunnel {
		if ec.coldSince.IsZero() {
			ec.coldSince = now
		}
		if now.Sub(ec.coldSince) >= ec.coldGraceLocked() {
			activeHealthy = false
		}
	} else {
		ec.coldSince = time.Time{}
	}

	if !activeHealthy {
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		minSpacing := ec.cfg.FailoverInterval / 2
		if ec.unhealthyTicks == 0 || ec.lastUnhealthyAt.IsZero() || now.Sub(ec.lastUnhealthyAt) >= minSpacing {
			ec.unhealthyTicks++
			ec.lastUnhealthyAt = now
		}
		if ec.unhealthyTicks < threshold {
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		cand, ok := bestHealthyCandidate(poolExits, active, health)
		if !ok {
			ec.unhealthyTicks = threshold
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		reason = fmt.Sprintf("failover: %s %s", active, failoverReasonDetail(activeHealth))
		ec.switchActiveLocked(cand, reason, now)
		return true, active, cand, reason
	}

	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	if !ec.cfg.AutoFailback {
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		return false, netip.Addr{}, netip.Addr{}, ""
	}

	var cand netip.Addr
	var ok bool
	if ec.manualExit.IsValid() {
		if active == ec.manualExit {
			ec.failbackCandidate = netip.Addr{}
			ec.failbackTicks = 0
			return false, netip.Addr{}, netip.Addr{}, ""
		}
		if slices.Contains(ec.cfg.Exits, ec.manualExit) && health[ec.manualExit].isHealthy() {
			cand = ec.manualExit
			ok = true
		}
	} else {
		cand, ok = bestFailbackCandidate(poolExits, active, activeHealth, health)
	}
	if !ok {
		ec.failbackCandidate = netip.Addr{}
		ec.failbackTicks = 0
		return false, netip.Addr{}, netip.Addr{}, ""
	}
	if cand == ec.failbackCandidate {
		ec.failbackTicks++
	} else {
		ec.failbackCandidate = cand
		ec.failbackTicks = 1
	}
	if ec.failbackTicks < threshold {
		return false, netip.Addr{}, netip.Addr{}, ""
	}
	candHealth := health[cand]
	if cand == ec.manualExit {
		reason = fmt.Sprintf("failback: %s healthy (manual)", cand)
	} else if activeHealth.hasMeasuredRTT() && candHealth.hasMeasuredRTT() {
		reason = fmt.Sprintf("failback: %s healthy (%.1fms vs %.1fms)", cand, candHealth.RTTMs, activeHealth.RTTMs)
	} else {
		reason = fmt.Sprintf("failback: %s healthy", cand)
	}
	ec.switchActiveLocked(cand, reason, now)
	return true, active, cand, reason
}

func (ec *exitClient) switchActiveLocked(next netip.Addr, reason string, now time.Time) {
	ec.activeExit = next
	ec.unhealthyTicks = 0
	ec.lastUnhealthyAt = time.Time{}
	ec.coldSince = time.Time{}
	ec.failbackCandidate = netip.Addr{}
	ec.failbackTicks = 0
	ec.lastSwitchReason = reason
	ec.lastSwitchAt = now
	ec.publishSnapshotLocked()
}

// bestHealthyCandidate picks the best healthy exit != skip from exits using
// strict 3-tier priority:
//  1. Healthy warm exits with measured RTT (HasTunnel && RTTMs > 0): lowest RTT
//     wins, preserving configured exits order on ties.
//  2. Healthy warm exits without measured RTT yet (HasTunnel == true): first in
//     configured exits order.
//  3. Healthy cold exits (HasTunnel == false) as a last resort: first in
//     configured exits order.
func bestHealthyCandidate(exits []netip.Addr, skip netip.Addr, health map[netip.Addr]exitPeerHealth) (netip.Addr, bool) {
	var bestMeasured, firstWarmUnmeasured, firstCold netip.Addr
	var bestRTT float64
	var haveMeasured, haveWarmUnmeasured, haveCold bool

	for _, ip := range exits {
		if ip == skip {
			continue
		}
		h := health[ip]
		if !h.isHealthy() {
			continue
		}
		if h.hasMeasuredRTT() {
			if !haveMeasured || h.RTTMs < bestRTT {
				bestMeasured = ip
				bestRTT = h.RTTMs
				haveMeasured = true
			}
			continue
		}
		if h.HasTunnel {
			if !haveWarmUnmeasured {
				firstWarmUnmeasured = ip
				haveWarmUnmeasured = true
			}
			continue
		}
		if !haveCold {
			firstCold = ip
			haveCold = true
		}
	}
	if haveMeasured {
		return bestMeasured, true
	}
	if haveWarmUnmeasured {
		return firstWarmUnmeasured, true
	}
	if haveCold {
		return firstCold, true
	}
	return netip.Addr{}, false
}

// bestFailbackCandidate picks a better healthy candidate when auto_failback is
// enabled in automatic mode. A candidate qualifies if:
//   - it has higher priority in exits than active and its RTT is no worse than
//     active (measured <= activeRTT, or unmeasured when active is unmeasured, or
//     measured when active is unmeasured), OR
//   - both candidate and active have measured RTT and the candidate is faster
//     beyond hysteresis: candRTT + max(10ms, activeRTT/5) < activeRTT.
//
// Among qualifying candidates, measured exits with lowest RTT win (tie-break by
// configured exits order), falling back to unmeasured candidates in order.
func bestFailbackCandidate(exits []netip.Addr, active netip.Addr, activeHealth exitPeerHealth, health map[netip.Addr]exitPeerHealth) (netip.Addr, bool) {
	activeIdx := slices.Index(exits, active)
	activeMeasured := activeHealth.hasMeasuredRTT()

	var bestMeasured, firstUnmeasured netip.Addr
	var bestRTT float64
	var haveMeasured, haveUnmeasured bool

	for i, ip := range exits {
		if ip == active {
			continue
		}
		h := health[ip]
		if !h.isHealthy() {
			continue
		}
		higherPriority := activeIdx < 0 || i < activeIdx
		candMeasured := h.hasMeasuredRTT()

		qualifies := false
		if candMeasured && activeMeasured {
			if higherPriority && h.RTTMs <= activeHealth.RTTMs {
				qualifies = true
			} else {
				margin := max(failbackMinRTTImproveMs, activeHealth.RTTMs*failbackMinRTTFraction)
				if h.RTTMs+margin < activeHealth.RTTMs {
					qualifies = true
				}
			}
		} else if higherPriority && !activeMeasured {
			qualifies = true
		}

		if !qualifies {
			continue
		}
		if candMeasured {
			if !haveMeasured || h.RTTMs < bestRTT {
				bestMeasured = ip
				bestRTT = h.RTTMs
				haveMeasured = true
			}
			continue
		}
		if !haveUnmeasured {
			firstUnmeasured = ip
			haveUnmeasured = true
		}
	}
	if haveMeasured {
		return bestMeasured, true
	}
	if haveUnmeasured {
		return firstUnmeasured, true
	}
	return netip.Addr{}, false
}

// ActiveExitForDNS returns the active exit IP when default exit routing is
// enabled and an active exit is selected, or (zero, false) otherwise.
func (ec *exitClient) ActiveExitForDNS() (netip.Addr, bool) {
	if ec == nil {
		return netip.Addr{}, false
	}
	snap := ec.routeSnap.Load()
	if snap == nil || !snap.defaultEnabled || !snap.activeExit.IsValid() {
		return netip.Addr{}, false
	}
	return snap.activeExit, true
}

// UpsertDynamicSplitRoutes validates and upserts temporary DNS-driven split
// routes into the dynamic route map, prunes expired entries, and rebuilds the
// atomic route snapshot only when forwarding state actually changes.
func (ec *exitClient) UpsertDynamicSplitRoutes(entries []DynamicSplitRouteEntry) int {
	if ec == nil {
		return 0
	}

	now := ec.now()
	ec.mu.Lock()
	defer ec.mu.Unlock()

	knownExits := ec.knownExitIPsLocked()
	valid := make([]DynamicSplitRouteEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.TTL <= 0 || !entry.Prefix.IsValid() || entry.Prefix.Addr().Is4In6() {
			continue
		}
		r := entry.Route
		r.CIDR = entry.Prefix
		nr, err := validateSplitRoute(r, ec.isSelfFn)
		if err != nil {
			continue
		}
		if !isSafeDynamicSplitPrefix(nr.CIDR, nr, ec.isSelfFn, knownExits) {
			continue
		}
		valid = append(valid, DynamicSplitRouteEntry{
			Prefix: nr.CIDR,
			Route:  nr,
			TTL:    entry.TTL,
			Domain: entry.Domain,
		})
	}

	pruned := ec.pruneDynamicSplitRoutesLocked(now)
	changed := pruned > 0
	if len(valid) == 0 {
		if changed {
			ec.publishSnapshotLocked()
		}
		return 0
	}
	if ec.dynamicRoutes == nil {
		ec.dynamicRoutes = make(map[netip.Prefix]dynamicSplitRoute, min(len(valid), maxDynamicSplitRoutes))
	}
	for _, entry := range valid {
		exp := now.Add(entry.TTL)
		if existing, ok := ec.dynamicRoutes[entry.Prefix]; ok {
			if existing.route.Direct == entry.Route.Direct && existing.route.Via == entry.Route.Via {
				if existing.expiresAt.After(exp) {
					exp = existing.expiresAt
				}
				existing.expiresAt = exp
				existing.domain = entry.Domain
				ec.dynamicRoutes[entry.Prefix] = existing
				continue
			}
			ec.dynamicRoutes[entry.Prefix] = dynamicSplitRoute{
				route:     entry.Route,
				expiresAt: exp,
				domain:    entry.Domain,
			}
			changed = true
			continue
		}
		if len(ec.dynamicRoutes) >= maxDynamicSplitRoutes {
			ec.evictEarliestDynamicRouteLocked()
			changed = true
		}
		ec.dynamicRoutes[entry.Prefix] = dynamicSplitRoute{
			route:     entry.Route,
			expiresAt: exp,
			domain:    entry.Domain,
		}
		changed = true
	}
	if changed {
		ec.publishSnapshotLocked()
	}
	return len(valid)
}

func (ec *exitClient) knownExitIPsLocked() map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{}, len(ec.cfg.Exits)+len(ec.exitPool)+len(ec.cfg.SplitRoutes)+1)
	if ec.activeExit.IsValid() {
		out[ec.activeExit.Unmap()] = struct{}{}
	}
	for _, ip := range ec.cfg.Exits {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for ip := range ec.exitPool {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for _, r := range ec.cfg.SplitRoutes {
		if !r.Direct && r.Via.IsValid() {
			out[r.Via.Unmap()] = struct{}{}
		}
	}
	return out
}

func (ec *exitClient) evictEarliestDynamicRouteLocked() {
	var oldestPfx netip.Prefix
	var oldestAt time.Time
	first := true
	for pfx, dr := range ec.dynamicRoutes {
		if first || dr.expiresAt.Before(oldestAt) {
			oldestPfx = pfx
			oldestAt = dr.expiresAt
			first = false
		}
	}
	if !first {
		delete(ec.dynamicRoutes, oldestPfx)
	}
}

func isSafeDynamicSplitAddr(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Is4In6() {
		return false
	}
	if ip.IsUnspecified() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip == ipv4BroadcastAddr {
		return false
	}
	return true
}

func isSafeDynamicSplitPrefix(pfx netip.Prefix, route ExitSplitRoute, isSelf func(netip.Addr) bool, knownExits map[netip.Addr]struct{}) bool {
	if !pfx.IsValid() || pfx.Bits() == 0 || !isSafeDynamicSplitAddr(pfx.Addr()) {
		return false
	}
	if !route.Direct && route.Via.IsValid() && pfx.Contains(route.Via) {
		return false
	}
	if isSelf != nil && isSelf(pfx.Addr()) {
		return false
	}
	for exitIP := range knownExits {
		if pfx.Contains(exitIP) {
			return false
		}
	}
	return true
}

// PruneDynamicSplitRoutes removes expired dynamic split routes and rebuilds
// the atomic route snapshot only if at least one entry was removed.
func (ec *exitClient) PruneDynamicSplitRoutes(now time.Time) int {
	if ec == nil {
		return 0
	}
	if now.IsZero() {
		now = ec.now()
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()

	removed := ec.pruneDynamicSplitRoutesLocked(now)
	if removed > 0 {
		ec.publishSnapshotLocked()
	}
	return removed
}

func (ec *exitClient) pruneDynamicSplitRoutesLocked(now time.Time) int {
	if len(ec.dynamicRoutes) == 0 {
		return 0
	}
	removed := 0
	for pfx, dr := range ec.dynamicRoutes {
		if !dr.expiresAt.After(now) {
			delete(ec.dynamicRoutes, pfx)
			removed++
		}
	}
	return removed
}

// ClearDynamicSplitRoutes removes all dynamic split routes and rebuilds the
// atomic route snapshot if any entries were present.
func (ec *exitClient) ClearDynamicSplitRoutes() {
	if ec == nil {
		return
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if len(ec.dynamicRoutes) == 0 {
		return
	}
	clear(ec.dynamicRoutes)
	ec.publishSnapshotLocked()
}

// DynamicSplitRouteCount returns the number of currently unexpired dynamic
// split routes.
func (ec *exitClient) DynamicSplitRouteCount() int {
	if ec == nil {
		return 0
	}
	now := ec.now()
	ec.mu.Lock()
	defer ec.mu.Unlock()

	count := 0
	for _, dr := range ec.dynamicRoutes {
		if dr.expiresAt.After(now) {
			count++
		}
	}
	return count
}

func (ec *exitClient) publishSnapshotLocked() {
	if !ec.cfg.DefaultEnabled && len(ec.cfg.SplitRoutes) == 0 && len(ec.dynamicRoutes) == 0 {
		ec.routeSnap.Store(nil)
		return
	}
	now := ec.now()
	var staticTbl *bart.Table[ExitSplitRoute]
	var tbl *bart.Table[ExitSplitRoute]
	ensureTable := func() *bart.Table[ExitSplitRoute] {
		if tbl == nil {
			tbl = new(bart.Table[ExitSplitRoute])
		}
		return tbl
	}
	if len(ec.cfg.SplitRoutes) > 0 {
		staticTbl = new(bart.Table[ExitSplitRoute])
		for _, r := range ec.cfg.SplitRoutes {
			staticTbl.Insert(r.CIDR, r)
		}
	}
	var dynPeers map[netip.Addr]struct{}
	for pfx, dr := range ec.dynamicRoutes {
		if !dr.expiresAt.After(now) {
			continue
		}
		// Any covering static split_route (including broader CIDRs like 192.168.0.0/16)
		// shadows dynamic DNS-injected routes in both RouteFor and RouteForPacket.
		if staticTbl != nil {
			if sr, ok := staticTbl.Lookup(pfx.Addr()); ok && sr.CIDR.Bits() <= pfx.Bits() {
				continue
			}
		}
		ensureTable().Insert(pfx, dr.route)
		if !dr.route.Direct && dr.route.Via.IsValid() {
			if dynPeers == nil {
				dynPeers = make(map[netip.Addr]struct{})
			}
			dynPeers[dr.route.Via.Unmap()] = struct{}{}
		}
	}
	if len(ec.cfg.SplitRoutes) > 0 {
		t := ensureTable()
		for _, r := range ec.cfg.SplitRoutes {
			t.Insert(r.CIDR, r)
		}
	}
	exits := buildExitPeerSet(ec.activeExit, ec.cfg.Exits, ec.cfg.SplitRoutes)
	if len(dynPeers) > 0 {
		if exits == nil {
			exits = dynPeers
		} else {
			for ip := range dynPeers {
				exits[ip] = struct{}{}
			}
		}
	}
	ec.routeSnap.Store(&exitRouteSnapshot{
		splitTable:     tbl,
		defaultEnabled: ec.cfg.DefaultEnabled,
		activeExit:     ec.activeExit,
		exits:          exits,
	})
}

func buildExitPeerSet(active netip.Addr, exits []netip.Addr, splitRoutes []ExitSplitRoute) map[netip.Addr]struct{} {
	if !active.IsValid() && len(exits) == 0 && len(splitRoutes) == 0 {
		return nil
	}
	out := make(map[netip.Addr]struct{}, len(exits)+len(splitRoutes)+1)
	if active.IsValid() {
		out[active.Unmap()] = struct{}{}
	}
	for _, ip := range exits {
		if ip.IsValid() {
			out[ip.Unmap()] = struct{}{}
		}
	}
	for _, r := range splitRoutes {
		if !r.Direct && r.Via.IsValid() {
			out[r.Via.Unmap()] = struct{}{}
		}
	}
	return out
}

func (ec *exitClient) hasExitPeer(ip netip.Addr) bool {
	if ec == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if snap := ec.routeSnap.Load(); snap != nil {
		if snap.activeExit == ip {
			return true
		}
		if _, ok := snap.exits[ip]; ok {
			return true
		}
	}
	if appSnap := ec.appRulesSnap.Load(); appSnap != nil {
		if _, ok := appSnap.extraSet[ip]; ok {
			return true
		}
	}
	return false
}

func (ec *exitClient) now() time.Time {
	return ec.nowFn()
}

// ReloadConfig applies live YAML reloads to exit_client settings, keeping the
// previous valid state and marking reload failure on invalid input.
func (ec *exitClient) ReloadConfig(c *config.C, r *config.Reload) {
	if !c.HasChanged("exit_client") {
		return
	}
	cfg, err := parseExitClientConfig(c)
	if err != nil {
		ec.l.Error("Failed to reload exit_client config, keeping previous policy", "error", err)
		if r != nil {
			r.Failed()
		}
		return
	}
	exits := cfg.Exits
	routes := cfg.SplitRoutes
	err = ec.Configure(ExitClientUpdate{
		DefaultEnabled:        &cfg.DefaultEnabled,
		Exits:                 &exits,
		PinManualExit:         &cfg.PinManualExit,
		AutoFailover:          &cfg.AutoFailover,
		AutoFailback:          &cfg.AutoFailback,
		FailoverInterval:      &cfg.FailoverInterval,
		FailoverThreshold:     &cfg.FailoverThreshold,
		StandbyWarmupInterval: &cfg.StandbyWarmupInterval,
		StandbyWarmupCount:    &cfg.StandbyWarmupCount,
		SplitRoutes:           &routes,
	})
	if err != nil {
		ec.l.Error("Failed to apply reloaded exit_client config, keeping previous policy", "error", err)
		if r != nil {
			r.Failed()
		}
		return
	}
	ec.l.Info("Reloaded exit_client config",
		"defaultEnabled", cfg.DefaultEnabled,
		"exits", len(cfg.Exits),
		"splitRoutes", len(cfg.SplitRoutes),
	)
}

// probeInterfacePeerHealth inspects HostMap, path_probe, and bulk_probe state
// for ip without mutating relayState or waking idle peers.
func probeInterfacePeerHealth(f *Interface, ip netip.Addr, now time.Time) exitPeerHealth {
	if f == nil || f.hostMap == nil || !ip.IsValid() {
		return exitPeerHealth{}
	}
	hi := f.hostMap.QueryVpnAddr(ip)
	if hi == nil {
		return exitPeerHealth{}
	}
	h := exitPeerHealth{HasTunnel: true}
	if hc := hi.GetCert(); hc != nil && hc.Certificate != nil {
		h.Name = trimOriginName(hc.Certificate.Name())
	}

	hasPath := resolveExitPeerPath(f.hostMap, hi, &h)
	h.Reachable = hasPath && (!hi.isPendingDeletion() || hi.hasInboundTraffic())

	if curKey, haveCur := hi.currentPathKey(); haveCur {
		hi.probeMu.Lock()
		st, ok := hi.statFor(curKey)
		hi.probeMu.Unlock()
		if ok && st.rounds > 0 {
			h.LastProbeAt = st.lastAt
			h.LossPct = roundTenth(st.lossRatio() * 100)
			if typ, okTyp := st.typical(); okTyp {
				h.RTTMs = roundTenth(float64(typ.Microseconds()) / 1000)
			}
		}
		if br, ok := hi.bulkResultFor(curKey); ok && now.Sub(br.At) <= bulkProbeBlockTTL {
			h.BulkState = br.State
		}
	}
	return h
}

func resolveExitPeerPath(hm *HostMap, hi *HostInfo, out *exitPeerHealth) bool {
	remote, uplink := hi.GetRemoteVia()
	pin := hi.PinnedRelay()
	hasDirect := remote.IsValid()

	if pin.IsValid() && hi.relayState.hasRelay(pin) {
		if rhi, r, err := hm.QueryVpnAddrsRelayFor(hi.vpnAddrs, pin); err == nil && rhi != nil {
			out.Direct = false
			out.Via = pin
			if next := hi.PinnedChainNext(); next.IsValid() {
				out.Chain = next
			} else if r != nil && r.ChainNext.IsValid() {
				out.Chain = r.ChainNext
			}
			return true
		}
	}
	if hasDirect {
		out.Direct = true
		out.Uplink = uint32(uplink)
		return true
	}
	for _, relayIP := range hi.relayState.CopyRelayIps() {
		if rhi, r, err := hm.QueryVpnAddrsRelayFor(hi.vpnAddrs, relayIP); err == nil && rhi != nil {
			out.Direct = false
			out.Via = relayIP
			if r != nil && r.ChainNext.IsValid() {
				out.Chain = r.ChainNext
			}
			return true
		}
	}
	return false
}

// parseExitClientConfig reads and validates the optional exit_client YAML section.
func parseExitClientConfig(c *config.C) (ExitClientConfig, error) {
	cfg := defaultExitClientConfig()
	if !c.IsSet("exit_client") {
		return cfg, nil
	}
	var err error
	if cfg.DefaultEnabled, err = parseExitNatBool(c, "exit_client.default_enabled", false); err != nil {
		return cfg, err
	}
	if cfg.PinManualExit, err = parseExitNatBool(c, "exit_client.pin_manual_exit", false); err != nil {
		return cfg, err
	}
	if cfg.AutoFailover, err = parseExitNatBool(c, "exit_client.auto_failover", true); err != nil {
		return cfg, err
	}
	if cfg.AutoFailback, err = parseExitNatBool(c, "exit_client.auto_failback", false); err != nil {
		return cfg, err
	}
	if cfg.FailoverInterval, err = parseExitNatDuration(c, "exit_client.failover_interval", defaultExitFailoverInterval); err != nil {
		return cfg, err
	}
	if cfg.FailoverThreshold, err = parseExitNatPosInt(c, "exit_client.failover_threshold", defaultExitFailoverThreshold); err != nil {
		return cfg, err
	}
	if cfg.StandbyWarmupInterval, err = parseExitClientNonNegDuration(c, "exit_client.standby_warmup_interval", defaultExitStandbyWarmupInterval); err != nil {
		return cfg, err
	}
	if cfg.StandbyWarmupCount, err = parseExitNatPosInt(c, "exit_client.standby_warmup_count", defaultExitStandbyWarmupCount); err != nil {
		return cfg, err
	}
	if cfg.Exits, err = parseExitClientExits(c); err != nil {
		return cfg, err
	}
	if cfg.SplitRoutes, err = parseExitClientSplitRoutes(c); err != nil {
		return cfg, err
	}
	return normalizeExitClientConfig(cfg, nil)
}

func parseExitClientNonNegDuration(c *config.C, key string, def time.Duration) (time.Duration, error) {
	raw := c.Get(key)
	if raw == nil {
		return def, nil
	}
	switch v := raw.(type) {
	case int:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case int64:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case uint64:
		if v == 0 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s must be a duration string or 0, got %d", key, v)
	case string:
		if v == "0" {
			return 0, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", key, err)
		}
		if d < 0 {
			return 0, fmt.Errorf("%s must be >= 0, got %s", key, d)
		}
		return d, nil
	default:
		return 0, fmt.Errorf("%s must be a duration string or 0, got %T", key, raw)
	}
}

func parseExitClientExits(c *config.C) ([]netip.Addr, error) {
	raw, err := c.GetStringSliceStrict("exit_client.exits")
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(raw))
	for i, s := range raw {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("exit_client.exits[%d] %q: %w", i, s, err)
		}
		out = append(out, ip)
	}
	return out, nil
}

func parseExitClientSplitRoutes(c *config.C) ([]ExitSplitRoute, error) {
	raw := c.Get("exit_client.split_routes")
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("exit_client.split_routes must be a list, got %T", raw)
	}
	out := make([]ExitSplitRoute, 0, len(list))
	for i, item := range list {
		rule, err := parseExitClientSplitRoute(item)
		if err != nil {
			return nil, fmt.Errorf("exit_client.split_routes[%d]: %w", i, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

func parseExitClientSplitRoute(item any) (ExitSplitRoute, error) {
	em, ok := item.(map[string]any)
	if !ok {
		return ExitSplitRoute{}, fmt.Errorf("entry must be a map, got %T", item)
	}
	var rule ExitSplitRoute
	rawCIDR, ok := em["cidr"].(string)
	if !ok || rawCIDR == "" {
		return ExitSplitRoute{}, errors.New("cidr is required")
	}
	pfx, err := netip.ParsePrefix(rawCIDR)
	if err != nil {
		return ExitSplitRoute{}, fmt.Errorf("invalid cidr %q: %w", rawCIDR, err)
	}
	rule.CIDR = pfx
	if rawDirect, exists := em["direct"]; exists && rawDirect != nil {
		if b, ok := config.AsBool(rawDirect); ok {
			rule.Direct = b
		} else if s, ok := rawDirect.(string); ok {
			b, err := strconv.ParseBool(s)
			if err != nil {
				return ExitSplitRoute{}, fmt.Errorf("direct must be a boolean, got %v", rawDirect)
			}
			rule.Direct = b
		} else {
			return ExitSplitRoute{}, fmt.Errorf("direct must be a boolean, got %T", rawDirect)
		}
	}
	if rawVia, exists := em["via"]; exists && rawVia != nil {
		s, ok := rawVia.(string)
		if !ok {
			return ExitSplitRoute{}, fmt.Errorf("via must be a string, got %T", rawVia)
		}
		if s != "" {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return ExitSplitRoute{}, fmt.Errorf("invalid via %q: %w", s, err)
			}
			rule.Via = ip
		}
	}
	if rawComment, exists := em["comment"]; exists && rawComment != nil {
		s, ok := rawComment.(string)
		if !ok {
			return ExitSplitRoute{}, fmt.Errorf("comment must be a string, got %T", rawComment)
		}
		rule.Comment = s
	}
	return rule, nil
}

func normalizeExitClientConfig(in ExitClientConfig, isSelf func(netip.Addr) bool) (ExitClientConfig, error) {
	out := in
	if out.FailoverInterval == 0 {
		out.FailoverInterval = defaultExitFailoverInterval
	} else if out.FailoverInterval < 0 {
		return ExitClientConfig{}, fmt.Errorf("failover_interval must be > 0, got %s", out.FailoverInterval)
	}
	if out.FailoverThreshold == 0 {
		out.FailoverThreshold = defaultExitFailoverThreshold
	} else if out.FailoverThreshold < 0 {
		return ExitClientConfig{}, fmt.Errorf("failover_threshold must be > 0, got %d", out.FailoverThreshold)
	}
	if out.StandbyWarmupInterval < 0 {
		return ExitClientConfig{}, fmt.Errorf("standby_warmup_interval must be >= 0, got %s", out.StandbyWarmupInterval)
	}
	if out.StandbyWarmupCount == 0 {
		out.StandbyWarmupCount = defaultExitStandbyWarmupCount
	} else if out.StandbyWarmupCount < 0 {
		return ExitClientConfig{}, fmt.Errorf("standby_warmup_count must be > 0, got %d", out.StandbyWarmupCount)
	} else if out.StandbyWarmupCount > maxExitStandbyWarmupCount {
		out.StandbyWarmupCount = maxExitStandbyWarmupCount
	}

	if len(in.Exits) > 0 {
		seen := make(map[netip.Addr]struct{}, len(in.Exits))
		dedup := make([]netip.Addr, 0, len(in.Exits))
		for i, raw := range in.Exits {
			ip, err := validateExitAddr(raw, isSelf)
			if err != nil {
				return ExitClientConfig{}, fmt.Errorf("exits[%d]: %w", i, err)
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			dedup = append(dedup, ip)
		}
		out.Exits = dedup
	} else {
		out.Exits = nil
	}

	if len(in.SplitRoutes) > 0 {
		seen := make(map[netip.Prefix]struct{}, len(in.SplitRoutes))
		routes := make([]ExitSplitRoute, 0, len(in.SplitRoutes))
		for i, r := range in.SplitRoutes {
			nr, err := validateSplitRoute(r, isSelf)
			if err != nil {
				return ExitClientConfig{}, fmt.Errorf("split_routes[%d]: %w", i, err)
			}
			if _, dup := seen[nr.CIDR]; dup {
				return ExitClientConfig{}, fmt.Errorf("split_routes[%d]: duplicate cidr %s", i, nr.CIDR)
			}
			seen[nr.CIDR] = struct{}{}
			routes = append(routes, nr)
		}
		out.SplitRoutes = routes
	} else {
		out.SplitRoutes = nil
	}
	return out, nil
}

func validateExitAddr(ip netip.Addr, isSelf func(netip.Addr) bool) (netip.Addr, error) {
	if !ip.IsValid() || ip.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("invalid exit IP %q", ip)
	}
	ip = ip.Unmap()
	if isSelf != nil && isSelf(ip) {
		return netip.Addr{}, fmt.Errorf("exit IP %s cannot be this node's own overlay address", ip)
	}
	return ip, nil
}

func validateSplitRoute(r ExitSplitRoute, isSelf func(netip.Addr) bool) (ExitSplitRoute, error) {
	if !r.CIDR.IsValid() {
		return ExitSplitRoute{}, errors.New("invalid cidr")
	}
	if r.CIDR.Addr().Is4In6() {
		return ExitSplitRoute{}, fmt.Errorf("cidr %s: IPv4-mapped IPv6 prefix is not allowed; use IPv4 CIDR", r.CIDR)
	}
	r.CIDR = r.CIDR.Masked()
	if r.Direct {
		if r.Via.IsValid() {
			return ExitSplitRoute{}, fmt.Errorf("cidr %s cannot set both direct=true and via=%s", r.CIDR, r.Via)
		}
		return r, nil
	}
	via, err := validateExitAddr(r.Via, isSelf)
	if err != nil {
		return ExitSplitRoute{}, fmt.Errorf("cidr %s requires direct=true or valid via: %w", r.CIDR, err)
	}
	r.Via = via
	return r, nil
}

// SetProbePortExit registers a temporary per-source-port exit override for
// internal probe/load-test traffic. Copy-on-write keeps RouteForPacket lock-free.
func (ec *exitClient) SetProbePortExit(srcPort uint16, exitIP netip.Addr) {
	if ec == nil || srcPort == 0 {
		return
	}
	exitIP = exitIP.Unmap()
	if !exitIP.IsValid() || exitIP.IsUnspecified() {
		ec.ClearProbePortExit(srcPort)
		return
	}
	ec.probePortMu.Lock()
	defer ec.probePortMu.Unlock()

	cur := ec.probePortOverrides.Load()
	n := 1
	if cur != nil {
		n = len(*cur) + 1
	}
	next := make(map[uint16]netip.Addr, n)
	if cur != nil {
		for k, v := range *cur {
			next[k] = v
		}
	}
	next[srcPort] = exitIP
	ec.probePortOverrides.Store(&next)
}

// ClearProbePortExit removes a previously registered probe port override and
// stores nil when the map becomes empty so hot-path checks stay a single nil test.
func (ec *exitClient) ClearProbePortExit(srcPort uint16) {
	if ec == nil || srcPort == 0 {
		return
	}
	ec.probePortMu.Lock()
	defer ec.probePortMu.Unlock()

	cur := ec.probePortOverrides.Load()
	if cur == nil {
		return
	}
	if _, ok := (*cur)[srcPort]; !ok {
		return
	}
	if len(*cur) <= 1 {
		ec.probePortOverrides.Store(nil)
		return
	}
	next := make(map[uint16]netip.Addr, len(*cur)-1)
	for k, v := range *cur {
		if k != srcPort {
			next[k] = v
		}
	}
	ec.probePortOverrides.Store(&next)
}

// ClearAllProbePorts removes all probe port overrides atomically.
func (ec *exitClient) ClearAllProbePorts() {
	if ec == nil {
		return
	}
	ec.probePortMu.Lock()
	ec.probePortOverrides.Store(nil)
	ec.probePortMu.Unlock()
}
