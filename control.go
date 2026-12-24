package nebula

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/commands"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/overlay"
)

type RunState int

const (
	StateUnknown RunState = iota
	StateReady
	StateStarted
	StateStopping
	StateStopped
)

var ErrAlreadyStarted = errors.New("nebula is already started")
var ErrAlreadyStopped = errors.New("nebula cannot be restarted")
var ErrUnknownState = errors.New("nebula state is invalid")

// Every interaction here needs to take extra care to copy memory and not return or use arguments "as is" when touching
// core. This means copying IP objects, slices, de-referencing pointers and taking the actual value, etc

type controlEach func(h *HostInfo)

type controlHostLister interface {
	QueryVpnAddr(vpnAddr netip.Addr) *HostInfo
	ForEachIndex(each controlEach)
	ForEachVpnAddr(each controlEach)
	GetPreferredRanges() []netip.Prefix
}

type exitLoadRunnerHolder struct {
	fn func(ctx context.Context, body []byte) ([]byte, error)
}

type Control struct {
	stateLock sync.Mutex
	state     RunState

	f                      *Interface
	l                      *slog.Logger
	commands               *commands.Registry
	ctx                    context.Context
	cancel                 context.CancelFunc
	sshStart               func()
	statsStart             func()
	statusStart            func()
	egressProxyStart       func()
	proxyRouterStart       func()
	vpnPanelStart          func()
	vpnPanelClose          func()
	dnsStart               func()
	hostDNSStart           func()
	hostDNSRestore         func()
	lighthouseStart        func()
	networkChangeStart     func(rebind func())
	connectionManagerStart func(context.Context)
	linkReportStart        func(context.Context)
	mapPushStart           func(context.Context)
	phoneRegistryStart     func(context.Context)
	exitClientStart        func(context.Context)
	meshDNSStart           func()
	meshDNSClose           func()
	controlPlaneStart      func()
	controlPlaneClose      func()
	syncAgentStart         func()
	syncAgentClose         func()
	runtimeWG              sync.WaitGroup
	panelListenAddr        func() string
	statusListenAddr       func() string
	statusListen           string
	exitLoadRunner         atomic.Pointer[exitLoadRunnerHolder]

	bulkMu         sync.Mutex
	bulkRunning    bool
	bulkLastAt     time.Time
	bulkLastReport BulkTestReport
}

type ControlHostInfo struct {
	VpnAddrs               []netip.Addr     `json:"vpnAddrs"`
	LocalIndex             uint32           `json:"localIndex"`
	RemoteIndex            uint32           `json:"remoteIndex"`
	RemoteAddrs            []netip.AddrPort `json:"remoteAddrs"`
	Cert                   cert.Certificate `json:"cert"`
	MessageCounter         uint64           `json:"messageCounter"`
	CurrentRemote          netip.AddrPort   `json:"currentRemote"`
	CurrentUplink          uint8            `json:"currentUplink,omitempty"` // listen.uplinks socket CurrentRemote is reached through, 0 when unset
	CurrentRelaysToMe      []netip.Addr     `json:"currentRelaysToMe"`
	CurrentRelaysThroughMe []netip.Addr     `json:"currentRelaysThroughMe"`
	// ForwardingFor lists peers whose relayed traffic this host actually forwards
	// (ForwardingType only), excluding relays where this host is the endpoint.
	ForwardingFor []netip.Addr `json:"forwardingFor,omitempty"`
	// PinnedRelay is the relay selected by timers.path_probe_interval, or invalid
	// when traffic follows the normal direct-first routing rules.
	PinnedRelay netip.Addr `json:"pinnedRelay,omitzero"`
	// PinnedChainNext is the second relay when PinnedRelay is a 2-hop chain; zero otherwise.
	PinnedChainNext netip.Addr `json:"pinnedChainNext,omitzero"`
	// ChainsThroughMe counts live 2-hop chain links carried on this peer's tunnel.
	ChainsThroughMe int `json:"chainsThroughMe,omitempty"`
	// Paths holds rolling per-path RTT and loss statistics learned by path probing.
	Paths []ControlPathStat `json:"paths,omitempty"`
	// Bulk holds the latest 32KB bulk transfer probe result for the active path.
	Bulk *ControlBulkStat `json:"bulk,omitempty"`
}

// ControlPathStat summarizes rolling path-probe measurements for one candidate path.
type ControlPathStat struct {
	Via     netip.Addr       `json:"via"`            // invalid means the direct path
	Chain   netip.Addr       `json:"chain,omitzero"` // second relay of a 2-hop chain through Via
	Uplink  uint8            `json:"uplink"`         // uplink of a direct path; 0 for a relay
	Current bool             `json:"current"`
	RttMs   float64          `json:"rttMs"`
	HaveRtt bool             `json:"haveRtt"`
	LossPct float64          `json:"lossPct"`
	AgeS    int              `json:"ageS"`
	Bulk    *ControlBulkStat `json:"bulk,omitempty"`
}

// Start actually runs nebula, this is a nonblocking call.
// Use Wait to block until nebula has fully stopped and to learn whether a fatal reader error caused the shutdown.
func (c *Control) Start() error {
	c.stateLock.Lock()
	defer c.stateLock.Unlock()
	switch c.state {
	case StateReady:
		//yay!
	case StateStopped, StateStopping:
		return ErrAlreadyStopped
	case StateStarted:
		return ErrAlreadyStarted
	default:
		return ErrUnknownState
	}

	// Activate the interface
	err := c.f.activate()
	if err != nil {
		// Cancel before Close so a caller returning from Wait always observes a dead Context
		c.cancel()
		_ = c.f.Close()
		c.state = StateStopped
		return err
	}

	// Call all the delayed funcs that waited patiently for the interface to be created.
	if c.sshStart != nil {
		go c.sshStart()
	}
	if c.statsStart != nil {
		go c.statsStart()
	}
	if c.statusStart != nil {
		go c.statusStart()
	}
	if c.egressProxyStart != nil {
		go c.egressProxyStart()
	}
	if c.proxyRouterStart != nil {
		go c.proxyRouterStart()
	}
	if c.vpnPanelStart != nil {
		go c.vpnPanelStart()
	}
	if c.dnsStart != nil {
		go c.dnsStart()
	}
	if c.hostDNSStart != nil {
		go c.hostDNSStart()
	}
	if c.networkChangeStart != nil {
		go c.networkChangeStart(c.RebindUDPServer)
	}
	if c.connectionManagerStart != nil {
		go c.connectionManagerStart(c.ctx)
	}
	if c.linkReportStart != nil {
		go c.linkReportStart(c.ctx)
	}
	if c.mapPushStart != nil {
		go c.mapPushStart(c.ctx)
	}
	if c.phoneRegistryStart != nil {
		go c.phoneRegistryStart(c.ctx)
	}
	if c.lighthouseStart != nil {
		c.lighthouseStart()
	}
	if c.exitClientStart != nil {
		c.exitClientStart(c.ctx)
	}
	if c.meshDNSStart != nil {
		c.runtimeWG.Add(1)
		go func() {
			defer c.runtimeWG.Done()
			c.meshDNSStart()
		}()
	}
	if c.controlPlaneStart != nil {
		c.runtimeWG.Add(1)
		go func() {
			defer c.runtimeWG.Done()
			c.controlPlaneStart()
		}()
	}
	if c.syncAgentStart != nil {
		c.runtimeWG.Add(1)
		go func() {
			defer c.runtimeWG.Done()
			c.syncAgentStart()
		}()
	}

	c.f.triggerShutdown = func() { go c.Stop() }

	// Start reading packets.
	c.f.run()
	c.state = StateStarted
	return nil
}

func (c *Control) State() RunState {
	c.stateLock.Lock()
	defer c.stateLock.Unlock()
	return c.state
}

func (c *Control) Context() context.Context {
	return c.ctx
}

// Stop tears nebula down, closing all tunnels and releasing everything it holds.
// Use Wait to block until the shutdown has completed.
// A Control that has been stopped cannot be started again, Start will return ErrAlreadyStopped.
func (c *Control) Stop() {
	c.stateLock.Lock()
	switch c.state {
	case StateStarted:
		// Fall through to the full teardown below

	case StateReady:
		// Never started
		c.closeVpnPanel()
		c.restoreHostDNS()
		c.cancel()
		c.closeControlPlaneRuntime()
		c.state = StateStopped
		if err := c.f.Close(); err != nil {
			c.l.Error("Close interface failed", "error", err)
		}
		c.stateLock.Unlock()
		return

	default:
		c.stateLock.Unlock()
		// We are stopping or stopped already
		return
	}

	c.state = StateStopping
	c.stateLock.Unlock()

	// Restore host VPN routes/PF/DNS before anything else comes down.
	c.closeVpnPanel()
	c.restoreHostDNS()

	// Closing tunnels can be slow with a large hostmap, don't hold the lock for it
	c.cancel()
	c.closeControlPlaneRuntime()
	c.CloseAllTunnels(false)

	c.stateLock.Lock()
	c.state = StateStopped
	if err := c.f.Close(); err != nil {
		c.l.Error("Close interface failed", "error", err)
	}
	c.stateLock.Unlock()
}

// restoreHostDNS restores the host's DNS configuration if we changed it.
func (c *Control) restoreHostDNS() {
	if c.hostDNSRestore != nil {
		c.hostDNSRestore()
	}
}

// closeVpnPanel stops the local VPN control panel and restores host routes/PF/DNS.
func (c *Control) closeVpnPanel() {
	if c.vpnPanelClose != nil {
		c.vpnPanelClose()
	}
}

// closeControlPlaneRuntime stops sync_agent, control_plane, and mesh_dns cleanly.
func (c *Control) closeControlPlaneRuntime() {
	if c.syncAgentClose != nil {
		c.syncAgentClose()
	}
	if c.controlPlaneClose != nil {
		c.controlPlaneClose()
	}
	if c.meshDNSClose != nil {
		c.meshDNSClose()
	}
	c.runtimeWG.Wait()
}

// Wait blocks until nebula has fully stopped, either via Stop or an internal fatal error,
// and returns the first fatal packet reader error if there was one.
// It is safe to call from multiple goroutines and at any point in the lifecycle,
// but a Wait on a Control that is never started and never stopped will block forever.
func (c *Control) Wait() error {
	return c.f.wait()
}

// ShutdownBlock will listen for and block on term and interrupt signals, calling Control.Stop() once signalled
func (c *Control) ShutdownBlock() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGTERM)
	signal.Notify(sigChan, syscall.SIGINT)

	rawSig := <-sigChan
	sig := rawSig.String()
	c.l.Info("Caught signal, shutting down", "signal", sig)
	c.Stop()
}

// RebindUDPServer asks the UDP listener to rebind it's listener. Mainly used on mobile clients when interfaces change.
func (c *Control) RebindUDPServer() {
	c.stateLock.Lock()
	defer c.stateLock.Unlock()

	if c.state != StateStarted {
		return
	}

	_ = c.rebindLocked()

	// Refresh host underlay routes and PF killswitch in-place if the VPN panel is active.
	if c.f.vpnPanel != nil {
		c.f.vpnPanel.OnNetworkChange()
	}
}

// Rebind rebinds the primary and uplink UDP sockets, triggers a lighthouse
// address update, bumps the rebind epoch, and wakes direct-path recovery probes.
func (c *Control) Rebind() error {
	if c == nil || c.f == nil {
		return errors.New("nebula control is not initialized")
	}
	c.stateLock.Lock()
	defer c.stateLock.Unlock()

	if c.state != StateStarted {
		return errors.New("nebula is not running")
	}
	return c.rebindLocked()
}

func (c *Control) rebindLocked() error {
	var errs []error
	// A failure here means we are likely still pinned to the interface we came up on, so the rest of this is
	// unlikely to help. Say so instead of silently carrying on as if we rebound.
	if c.f.outside != nil {
		if err := c.f.outside.Rebind(); err != nil {
			c.l.Error("Failed to rebind udp socket", "error", err)
			errs = append(errs, err)
		}
	}
	for k := 1; k < len(c.f.uplinks); k++ {
		if c.f.uplinks[k].Conn != nil {
			if err := c.f.uplinks[k].Conn.Rebind(); err != nil {
				c.l.Error("Failed to rebind uplink udp socket", "uplink", k, "error", err)
				errs = append(errs, err)
			}
		}
	}

	// Trigger a lighthouse update immediately instead of waiting for lighthouse.interval.
	// SendUpdate handles interval==0 (no update worker); TriggerUpdate wakes the worker
	// so whoami + update also run when interval > 0.
	if c.f.lightHouse != nil {
		c.f.lightHouse.SendUpdate()
		c.f.lightHouse.TriggerUpdate()
	}

	// Let the main interface know that we rebound so that underlying tunnels know to trigger punches from their remotes
	c.f.rebindEpoch.Add(1)

	if c.f != nil && c.f.exitClient != nil {
		c.f.exitClient.NotifyRebind()
	}

	// Immediately wake direct-path recovery and path probes for active/relay-only peers.
	c.f.ResetDirectRecoveryAndWakePathProbes()

	return errors.Join(errs...)
}

// ControlDetour describes one detour computed from this host's local link map:
// reach Target through Relay (and Chain when a 2-hop chain) at estimated CostUs.
type ControlDetour struct {
	Target netip.Addr `json:"target"`
	Relay  netip.Addr `json:"relay"`
	Chain  netip.Addr `json:"chain,omitzero"`
	CostUs uint32     `json:"costUs"`
}

// Detours returns the cached detour snapshot flattened, ordered by target and
// then cheapest relay first.
func (c *Control) Detours() []ControlDetour {
	if c.f == nil || c.f.lightHouse == nil {
		return nil
	}
	return flattenDetours(c.f.lightHouse.detourSnapshot(time.Now()))
}

func flattenDetours(snap *detourSnap) []ControlDetour {
	if snap == nil || len(snap.by) == 0 {
		return nil
	}
	targets := make([]netip.Addr, 0, len(snap.by))
	for t := range snap.by {
		targets = append(targets, t)
	}
	slices.SortFunc(targets, netip.Addr.Compare)
	var out []ControlDetour
	for _, t := range targets {
		for _, d := range snap.by[t] {
			out = append(out, ControlDetour{Target: d.Target, Relay: d.Relay, Chain: d.Chain, CostUs: d.CostUs})
		}
	}
	return out
}

// linkMapView returns a snapshot of the local route map (the lighthouse's
// linkMap on a lighthouse, or the pushed nodeMap on a regular node).
func (c *Control) linkMapView(now time.Time) ([]linkRowView, bool) {
	if c.f == nil || c.f.lightHouse == nil {
		return nil, false
	}
	rm := c.f.lightHouse.routeMap()
	if rm == nil {
		return nil, false
	}
	return rm.snapshot(now), true
}

// certNameFor returns the certificate name for vpnIp from local cert state or
// hostMap, or "" when unknown. Safe on partial test Interfaces.
func (c *Control) certNameFor(vpnIp netip.Addr) string {
	if c == nil || c.f == nil || !vpnIp.IsValid() {
		return ""
	}
	if len(c.f.myVpnAddrs) > 0 && c.f.myVpnAddrs[0] == vpnIp {
		if c.f.pki != nil {
			if cs := c.f.pki.getCertState(); cs != nil {
				if dc := cs.GetDefaultCertificate(); dc != nil {
					return trimOriginName(dc.Name())
				}
			}
		}
		return ""
	}
	if c.f.hostMap != nil {
		if hi := c.f.hostMap.QueryVpnAddr(vpnIp); hi != nil {
			if hc := hi.GetCert(); hc != nil && hc.Certificate != nil {
				return trimOriginName(hc.Certificate.Name())
			}
		}
	}
	return ""
}

// Lighthouses returns all known lighthouses (configured and roster-learned).
func (c *Control) Lighthouses() []ControlLighthouse {
	if c.f == nil || c.f.lightHouse == nil {
		return nil
	}
	return c.f.lightHouse.rosterView(time.Now())
}

// ListHostmapHosts returns details about the actual or pending (handshaking) hostmap by vpn ip
func (c *Control) ListHostmapHosts(pendingMap bool) []ControlHostInfo {
	if pendingMap {
		return listHostMapHosts(c.f.handshakeManager)
	} else {
		return listHostMapHosts(c.f.hostMap)
	}
}

// ListHostmapIndexes returns details about the actual or pending (handshaking) hostmap by local index id
func (c *Control) ListHostmapIndexes(pendingMap bool) []ControlHostInfo {
	if pendingMap {
		return listHostMapIndexes(c.f.handshakeManager)
	} else {
		return listHostMapIndexes(c.f.hostMap)
	}
}

// GetCertByVpnIp returns the authenticated certificate of the given vpn IP, or nil if not found
func (c *Control) GetCertByVpnIp(vpnIp netip.Addr) cert.Certificate {
	if c.f.myVpnAddrsTable.Contains(vpnIp) {
		// Only returning the default certificate since its impossible
		// for any other host but ourselves to have more than 1
		return c.f.pki.getCertState().GetDefaultCertificate().Copy()
	}
	hi := c.f.hostMap.QueryVpnAddr(vpnIp)
	if hi == nil {
		return nil
	}
	return hi.GetCert().Certificate.Copy()
}

// CreateTunnel creates a new tunnel to the given vpn ip.
func (c *Control) CreateTunnel(vpnIp netip.Addr) {
	c.f.handshakeManager.StartHandshake(vpnIp, nil)
}

// PrintTunnel creates a new tunnel to the given vpn ip.
func (c *Control) PrintTunnel(vpnIp netip.Addr) *ControlHostInfo {
	hi := c.f.hostMap.QueryVpnAddr(vpnIp)
	if hi == nil {
		return nil
	}
	chi := copyHostInfo(hi, c.f.hostMap.GetPreferredRanges())
	return &chi
}

// QueryLighthouse queries the lighthouse.
func (c *Control) QueryLighthouse(vpnIp netip.Addr) *CacheMap {
	hi := c.f.lightHouse.Query(vpnIp)
	if hi == nil {
		return nil
	}
	return hi.CopyCache()
}

// GetHostInfoByVpnAddr returns a single tunnels hostInfo, or nil if not found
// Caller should take care to Unmap() any 4in6 addresses prior to calling.
func (c *Control) GetHostInfoByVpnAddr(vpnAddr netip.Addr, pending bool) *ControlHostInfo {
	if pending {
		return c.f.handshakeManager.copyPending(vpnAddr)
	}

	h := c.f.hostMap.QueryVpnAddr(vpnAddr)
	if h == nil {
		return nil
	}

	ch := copyHostInfo(h, c.f.hostMap.GetPreferredRanges())
	return &ch
}

// ControlUplink describes one open socket from listen.uplinks.
type ControlUplink struct {
	Index    int
	Name     string
	Local    netip.AddrPort
	Mark     int
	Observed []netip.AddrPort
}

// ListUplinks returns the configured uplink sockets in config order, or nil
// when listen.uplinks is unset.
func (c *Control) ListUplinks() []ControlUplink {
	if len(c.f.uplinks) == 0 {
		return nil
	}
	out := make([]ControlUplink, 0, len(c.f.uplinks))
	now := time.Now()
	for i, u := range c.f.uplinks {
		local, _ := u.Conn.LocalAddr()
		var obs []netip.AddrPort
		if c.f.lightHouse != nil {
			obs = c.f.lightHouse.ObservedAddrs(uint8(i), now)
		}
		out = append(out, ControlUplink{Index: i, Name: u.Name, Local: local, Mark: u.Mark, Observed: obs})
	}
	return out
}

// SetRemoteForTunnel forces a tunnel to use a specific remote
// Caller should take care to Unmap() any 4in6 addresses prior to calling.
func (c *Control) SetRemoteForTunnel(vpnIp netip.Addr, addr netip.AddrPort) *ControlHostInfo {
	hostInfo := c.f.hostMap.QueryVpnAddr(vpnIp)
	if hostInfo == nil {
		return nil
	}

	_, up := hostInfo.GetRemoteVia()
	hostInfo.SetRemoteVia(addr, up)
	ch := copyHostInfo(hostInfo, c.f.hostMap.GetPreferredRanges())
	return &ch
}

// CloseTunnel closes a fully established tunnel. If localOnly is false it will notify the remote end as well.
// Caller should take care to Unmap() any 4in6 addresses prior to calling.
func (c *Control) CloseTunnel(vpnIp netip.Addr, localOnly bool) bool {
	hostInfo := c.f.hostMap.QueryVpnAddr(vpnIp)
	if hostInfo == nil {
		return false
	}

	if !localOnly {
		c.f.send(
			header.CloseTunnel,
			0,
			hostInfo.ConnectionState,
			hostInfo,
			[]byte{},
			make([]byte, 12, 12),
			make([]byte, mtu),
		)
	}

	c.f.closeTunnel(hostInfo)
	return true
}

// CloseAllTunnels is just like CloseTunnel except it goes through and shuts them all down, optionally you can avoid shutting down lighthouse tunnels
// the int returned is a count of tunnels closed
func (c *Control) CloseAllTunnels(excludeLighthouses bool) (closed int) {
	shutdown := func(h *HostInfo) {
		if excludeLighthouses && c.f.lightHouse.IsAnyLighthouseAddr(h.vpnAddrs) {
			return
		}
		c.f.send(header.CloseTunnel, 0, h.ConnectionState, h, []byte{}, make([]byte, 12, 12), make([]byte, mtu))
		c.f.closeTunnel(h)

		c.l.Debug("Sending close tunnel message",
			"vpnAddrs", h.vpnAddrs,
			"udpAddr", h.GetRemote(),
		)
		closed++
	}

	// Learn which hosts are being used as relays, so we can shut them down last.
	relayingHosts := map[netip.Addr]*HostInfo{}
	// Grab the hostMap lock to access the Relays map
	c.f.hostMap.Lock()
	for _, relayingHost := range c.f.hostMap.Relays {
		relayingHosts[relayingHost.vpnAddrs[0]] = relayingHost
	}
	c.f.hostMap.Unlock()

	hostInfos := []*HostInfo{}
	// Grab the hostMap lock to access the Hosts map
	c.f.hostMap.Lock()
	for _, relayHost := range c.f.hostMap.Indexes {
		if _, ok := relayingHosts[relayHost.vpnAddrs[0]]; !ok {
			hostInfos = append(hostInfos, relayHost)
		}
	}
	c.f.hostMap.Unlock()

	for _, h := range hostInfos {
		shutdown(h)
	}
	for _, h := range relayingHosts {
		shutdown(h)
	}
	return
}

// Commands returns the registry the daemon's surfaces serve from. It is the live
// registry, not a copy: a command registered on it is served to every ssh session that
// starts afterwards. Clone it to run commands without that reach.
func (c *Control) Commands() *commands.Registry {
	return c.commands
}

func (c *Control) Device() overlay.Device {
	return c.f.inside
}

// SetConnectionUIDResolver configures the platform UID resolver used by
// per-app multi-exit routing.
func (c *Control) SetConnectionUIDResolver(fn ConnectionUIDResolver) {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return
	}
	c.f.exitClient.SetConnectionUIDResolver(fn)
}

// SetTrafficSampleCallback configures an optional per-packet traffic sampling
// callback on the underlying interface. Passing nil disables sampling.
func (c *Control) SetTrafficSampleCallback(fn TrafficSampleFunc) {
	if c == nil || c.f == nil {
		return
	}
	c.f.setTrafficSampleCallback(fn)
}

// SetAppExitRules replaces the per-app UID exit override table on exitClient.
func (c *Control) SetAppExitRules(rules []AppExitRule) error {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return errors.New("exit_client is unavailable")
	}
	return c.f.exitClient.SetAppExitRules(rules)
}

// SetProbePortExit routes outbound packets from local src port through exitIP.
func (c *Control) SetProbePortExit(port uint16, exitIP netip.Addr) {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return
	}
	c.f.exitClient.SetProbePortExit(port, exitIP)
}

// ClearProbePortExit removes a probe port exit override.
func (c *Control) ClearProbePortExit(port uint16) {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return
	}
	c.f.exitClient.ClearProbePortExit(port)
}

// ClearAllProbePorts removes all probe port exit overrides.
func (c *Control) ClearAllProbePorts() {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return
	}
	c.f.exitClient.ClearAllProbePorts()
}

// ActiveExitForDNS returns the active exit IP when default exit routing is
// enabled and an active exit is selected, or (zero, false) otherwise.
func (c *Control) ActiveExitForDNS() (netip.Addr, bool) {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return netip.Addr{}, false
	}
	return c.f.exitClient.ActiveExitForDNS()
}

// UpsertDynamicSplitRoutes validates and upserts temporary DNS-driven split
// routes into exitClient's dynamic split table.
func (c *Control) UpsertDynamicSplitRoutes(entries []DynamicSplitRouteEntry) int {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return 0
	}
	return c.f.exitClient.UpsertDynamicSplitRoutes(entries)
}

// PruneDynamicSplitRoutes removes expired dynamic split routes from exitClient.
func (c *Control) PruneDynamicSplitRoutes(now time.Time) int {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return 0
	}
	return c.f.exitClient.PruneDynamicSplitRoutes(now)
}

// SetExitLoadRunner configures the callback invoked by the loopback /api/load-test endpoint.
func (c *Control) SetExitLoadRunner(fn func(ctx context.Context, body []byte) ([]byte, error)) {
	if c == nil {
		return
	}
	if fn == nil {
		c.exitLoadRunner.Store(nil)
	} else {
		c.exitLoadRunner.Store(&exitLoadRunnerHolder{fn: fn})
	}
	if c.f != nil && c.f.vpnPanel != nil {
		c.f.vpnPanel.SetExitLoadRunner(fn)
	}
}

// AppExitRules returns a defensive copy of the active per-app exit rules.
func (c *Control) AppExitRules() []AppExitRule {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return nil
	}
	return c.f.exitClient.AppExitRules()
}

// SelectExit switches the active default exit node on exitClient (routing via
// vpnPanel when enabled so desired state is persisted). An empty exitIP clears
// any manual pin and restores automatic exit selection.
func (c *Control) SelectExit(exitIP string) error {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return errors.New("exit_client is unavailable")
	}
	if c.f.vpnPanel != nil {
		return c.f.vpnPanel.selectExit(exitIP)
	}
	raw := strings.TrimSpace(exitIP)
	if raw == "" {
		auto := netip.Addr{}
		return c.f.exitClient.Configure(ExitClientUpdate{ActiveExit: &auto})
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return err
	}
	return c.f.exitClient.SelectActiveExit(ip.Unmap())
}

// SetExitPool restricts automatic exit selection, auto_failover, and
// auto_failback on exitClient to ipStrings. Passing an empty slice clears the
// filter so all configured and discovered exits are eligible.
func (c *Control) SetExitPool(ipStrings []string) error {
	if c == nil || c.f == nil || c.f.exitClient == nil {
		return errors.New("exit_client is unavailable")
	}
	addrs := make([]netip.Addr, 0, len(ipStrings))
	for i, raw := range ipStrings {
		s := strings.TrimSpace(raw)
		if s == "" {
			return fmt.Errorf("exit_pool[%d]: empty exit IP", i)
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("exit_pool[%d] %q: %w", i, raw, err)
		}
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() {
			return fmt.Errorf("exit_pool[%d]: invalid exit IP %q", i, raw)
		}
		if c.f.myVpnAddrsTable != nil && c.f.myVpnAddrsTable.Contains(ip) {
			return fmt.Errorf("exit_pool[%d]: exit IP %s cannot be this node's own overlay address", i, ip)
		}
		addrs = append(addrs, ip)
	}
	c.f.exitClient.SetExitPool(addrs)
	return nil
}

// MobileExitStatus describes one candidate exit gateway for mobile status consumers.
type MobileExitStatus struct {
	IP        string   `json:"ip"`
	Name      string   `json:"name,omitempty"`
	Healthy   bool     `json:"healthy"`
	RTTMs     float64  `json:"rtt_ms"`
	Selected  bool     `json:"selected"`
	HasTunnel bool     `json:"has_tunnel"`
	Direct    bool     `json:"direct"`
	Via       string   `json:"via,omitempty"`
	ViaName   string   `json:"via_name,omitempty"`
	Chain     []string `json:"chain,omitempty"`
	LossPct   float64  `json:"loss_pct,omitempty"`
}

// MobileStatusSnapshot summarizes the live mobile node and exit_client state.
type MobileStatusSnapshot struct {
	Running      bool               `json:"running"`
	VpnIP        string             `json:"vpn_ip,omitempty"`
	ActiveExit   string             `json:"active_exit,omitempty"`
	Exits        []MobileExitStatus `json:"exits"`
	PanelListen  string             `json:"panel_listen,omitempty"`
	StatusListen string             `json:"status_listen,omitempty"`
}

// MobileStatus returns a point-in-time snapshot of the node's mobile status.
func (c *Control) MobileStatus() MobileStatusSnapshot {
	snap := MobileStatusSnapshot{
		Exits: []MobileExitStatus{},
	}
	if c == nil {
		return snap
	}
	state := c.State()
	snap.Running = state == StateStarted
	if state != StateStopped && state != StateStopping {
		if c.panelListenAddr != nil {
			snap.PanelListen = c.panelListenAddr()
		}
		if c.statusListenAddr != nil {
			snap.StatusListen = c.statusListenAddr()
		} else {
			snap.StatusListen = c.statusListen
		}
	}
	if c.f == nil {
		return snap
	}
	if len(c.f.myVpnAddrs) > 0 && c.f.myVpnAddrs[0].IsValid() {
		snap.VpnIP = c.f.myVpnAddrs[0].String()
	}
	if c.f.exitClient != nil {
		now := time.Now()
		ecSnap := c.f.exitClient.Snapshot(now)
		if ecSnap.ActiveExit.IsValid() {
			snap.ActiveExit = ecSnap.ActiveExit.String()
		}
		peerName := c.peerNameResolver(now)
		exits := make([]MobileExitStatus, 0, len(ecSnap.AvailableExits))
		for _, ex := range ecSnap.AvailableExits {
			item := MobileExitStatus{
				IP:        ex.VPNIP.String(),
				Name:      ex.Name,
				Healthy:   ex.Healthy,
				RTTMs:     ex.RTTMs,
				Selected:  ex.Active,
				HasTunnel: ex.HasTunnel,
				Direct:    ex.Direct,
				LossPct:   ex.LossPct,
			}
			if !ex.Direct && ex.Via.IsValid() {
				item.Via = ex.Via.String()
				item.ViaName = peerName(ex.Via)
				if ex.Chain.IsValid() {
					hop1 := item.ViaName
					if hop1 == "" {
						hop1 = item.Via
					}
					hop2 := peerName(ex.Chain)
					if hop2 == "" {
						hop2 = ex.Chain.String()
					}
					item.Chain = []string{hop1, hop2}
				}
			}
			exits = append(exits, item)
		}
		snap.Exits = exits
	}
	return snap
}

func (c *Control) peerNameResolver(now time.Time) func(netip.Addr) string {
	var mapNames map[netip.Addr]string
	return func(ip netip.Addr) string {
		if !ip.IsValid() || c == nil || c.f == nil {
			return ""
		}
		ip = ip.Unmap()
		if reg := c.f.phoneRegistry; reg != nil {
			if dn := reg.DisplayNameForIP(ip); dn != "" {
				return dn
			}
		}
		if name := c.certNameFor(ip); name != "" {
			return name
		}
		if mapNames == nil {
			rows, ok := c.linkMapView(now)
			if ok {
				mapNames = make(map[netip.Addr]string, len(rows))
				for _, row := range rows {
					if row.Origin.IsValid() && row.Name != "" {
						mapNames[row.Origin.Unmap()] = trimOriginName(row.Name)
					}
				}
			} else {
				mapNames = map[netip.Addr]string{}
			}
		}
		return mapNames[ip]
	}
}

// MobileStatusJSON serializes MobileStatus() to JSON for gomobile callers.
func (c *Control) MobileStatusJSON() string {
	b, err := json.Marshal(c.MobileStatus())
	if err != nil {
		return `{"running":false,"exits":[]}`
	}
	return string(b)
}

func copyHostInfo(h *HostInfo, preferredRanges []netip.Prefix) ControlHostInfo {
	now := time.Now()
	remote, uplink := h.GetRemoteVia()
	chi := ControlHostInfo{
		VpnAddrs:               make([]netip.Addr, len(h.vpnAddrs)),
		LocalIndex:             h.localIndexId,
		RemoteIndex:            h.remoteIndexId,
		RemoteAddrs:            h.GetRemotes().CopyAddrs(preferredRanges),
		CurrentRelaysToMe:      h.relayState.CopyRelayIps(),
		CurrentRelaysThroughMe: h.relayState.CopyRelayForIps(),
		ForwardingFor:          h.relayState.CopyForwardingPeers(),
		CurrentRemote:          remote,
		CurrentUplink:          uplink,
		PinnedRelay:            h.PinnedRelay(),
		PinnedChainNext:        h.PinnedChainNext(),
		ChainsThroughMe:        len(h.relayState.CopyChainRelays()),
		Paths:                  controlPathStats(h, now),
	}
	if cur, ok := h.currentPathKey(); ok {
		if br, bok := h.bulkResultFor(cur); bok {
			chi.Bulk = controlBulkStatOf(br, now)
		}
	}

	for i, a := range h.vpnAddrs {
		chi.VpnAddrs[i] = a
	}

	if h.ConnectionState != nil {
		chi.MessageCounter = h.ConnectionState.messageCounter.Load()
	}

	if c := h.GetCert(); c != nil {
		chi.Cert = c.Certificate.Copy()
	}

	return chi
}

func roundTenth(x float64) float64 {
	return math.Round(x*10) / 10
}

func controlPathStats(h *HostInfo, now time.Time) []ControlPathStat {
	snaps := h.pathSnapshots(now)
	if len(snaps) == 0 {
		return nil
	}
	cur, haveCur := h.currentPathKey()
	exact := false
	if haveCur {
		for _, sn := range snaps {
			if sn.key == cur {
				exact = true
				break
			}
		}
	}
	out := make([]ControlPathStat, 0, len(snaps))
	matchedFallback := false
	for _, sn := range snaps {
		isCur := false
		if haveCur {
			if exact {
				isCur = sn.key == cur
			} else if !matchedFallback && cur.relay.IsValid() && !cur.chainNext.IsValid() && sn.key.relay == cur.relay {
				// Mirror statFor: an unpinned chain tunnel's currentPathKey
				// knows only the first relay, not chainNext.
				isCur = true
				matchedFallback = true
			}
		}
		ps := ControlPathStat{
			Via:     sn.key.relay,
			Chain:   sn.key.chainNext,
			Uplink:  sn.key.uplink,
			Current: isCur,
			RttMs:   roundTenth(float64(sn.typical) / float64(time.Millisecond)),
			HaveRtt: sn.haveTypical,
			LossPct: roundTenth(sn.loss * 100),
			AgeS:    int(sn.age / time.Second),
		}
		if br, bok := h.bulkResultFor(sn.key); bok {
			ps.Bulk = controlBulkStatOf(br, now)
		}
		out = append(out, ps)
	}
	return out
}

func listHostMapHosts(hl controlHostLister) []ControlHostInfo {
	hosts := make([]ControlHostInfo, 0)
	pr := hl.GetPreferredRanges()
	hl.ForEachVpnAddr(func(hostinfo *HostInfo) {
		hosts = append(hosts, copyHostInfo(hostinfo, pr))
	})
	return hosts
}

func listHostMapIndexes(hl controlHostLister) []ControlHostInfo {
	hosts := make([]ControlHostInfo, 0)
	pr := hl.GetPreferredRanges()
	hl.ForEachIndex(func(hostinfo *HostInfo) {
		hosts = append(hosts, copyHostInfo(hostinfo, pr))
	})
	return hosts
}
