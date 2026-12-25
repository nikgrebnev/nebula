package nebula

import (
	"bytes"
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
)

type trafficDecision int

const (
	doNothing      trafficDecision = 0
	deleteTunnel   trafficDecision = 1 // delete the hostinfo on our side, do not notify the remote
	closeTunnel    trafficDecision = 2 // delete the hostinfo and notify the remote
	swapPrimary    trafficDecision = 3
	migrateRelays  trafficDecision = 4
	tryRehandshake trafficDecision = 5
	sendTestPacket trafficDecision = 6
	checkIdleRelay trafficDecision = 7
	judgeProbe     trafficDecision = 8 // early wakeup during pendingDeletion to judge an emergency path probe
)

type connectionManager struct {
	// relayUsed holds which relay localIndexs are in use
	relayUsed     map[uint32]struct{}
	relayUsedLock *sync.RWMutex

	// sendControl replaces SendMessageToHostInfo for migration requests in unit tests.
	sendControl func(hi *HostInfo, msg []byte)

	hostMap         *HostMap
	trafficTimer    *LockingTimerWheel[uint32]
	earlyProbeTimer *LockingTimerWheel[uint32]
	intf            *Interface
	punchy          *Punchy

	// linkReporter may be nil (tests, configTest); Nudge is nil-safe.
	linkReporter *linkReporter

	// Configuration settings
	checkInterval           time.Duration
	pendingDeletionInterval time.Duration
	inactivityTimeout       atomic.Int64
	dropInactive            atomic.Bool
	// pathRecheckInterval, when non-zero, causes an established primary tunnel
	// to periodically re-handshake so a better path (such as a recovered direct
	// route) can replace a slower or relayed one. Zero (default) disables it.
	pathRecheckInterval atomic.Int64
	// relayDirectRetryInterval, when non-zero (default 3m when path probing is
	// enabled), attempts direct-only recovery handshakes with exponential backoff
	// for relay-only tunnels whose peer has a known public underlay address.
	relayDirectRetryInterval atomic.Int64

	// pathProbeInterval, when non-zero, actively probes every candidate path to
	// each active peer (direct and relays) and pins traffic to the fastest one.
	// Zero (default) disables path probing.
	pathProbeInterval atomic.Int64
	// pathProbeMargin is the minimum RTT advantage required before switching
	// paths, preventing oscillation between near-equal routes.
	pathProbeMargin atomic.Int64
	// pathProbeSpread is the percentage behind the fastest path that still counts
	// as equally good for stable per-pair relay distribution. Zero keeps strict
	// fastest-path pinning.
	pathProbeSpread atomic.Int64
	// probeRound numbers rounds monotonically so late replies from earlier rounds are ignored.
	probeRound atomic.Uint64

	// bulkProbeInterval controls staggered background 32KB bulk probing.
	// bulkProbeGate (default false) enables automatic routing exclusion and
	// direct-promotion gating on legs that fail 32KB bursts.
	bulkProbeInterval atomic.Int64
	bulkProbeGate     atomic.Bool
	bulkBgMu          sync.Mutex
	bulkBgNextAt      time.Time
	bulkBgBusy        bool
	bulkCtx           context.Context

	// rebindWakeCh wakes the connection manager loop after a local network change
	// or UDP socket rebind so direct-recovery probes and path probes run promptly.
	rebindWakeCh chan struct{}

	l *slog.Logger
}

func newConnectionManagerFromConfig(l *slog.Logger, c *config.C, hm *HostMap, p *Punchy) (*connectionManager, error) {
	checkInterval := time.Duration(c.GetInt("timers.connection_alive_interval", 5)) * time.Second
	pendingDeletionInterval := time.Duration(c.GetInt("timers.pending_deletion_interval", 10)) * time.Second

	if checkInterval <= 0 {
		return nil, fmt.Errorf("timers.connection_alive_interval must be greater than 0, got: %s", checkInterval)
	}
	if pendingDeletionInterval <= 0 {
		return nil, fmt.Errorf("timers.pending_deletion_interval must be greater than 0, got: %s", pendingDeletionInterval)
	}

	// We want at least a minimum resolution of 500ms per tick so that we can hit these intervals
	// pretty close to their configured duration.
	// The inactivity duration is checked each time a hostinfo ticks through so we don't need the wheel to contain it.
	minDuration := min(time.Millisecond*500, checkInterval, pendingDeletionInterval)
	maxDuration := max(checkInterval, pendingDeletionInterval)
	earlyMaxDuration := max(pathProbeWait+time.Second, lighthouseInitialProbeDelay+lighthouseEarlyJudgeDelay)

	cm := &connectionManager{
		hostMap:                 hm,
		l:                       l,
		punchy:                  p,
		relayUsed:               make(map[uint32]struct{}),
		relayUsedLock:           &sync.RWMutex{},
		checkInterval:           checkInterval,
		pendingDeletionInterval: pendingDeletionInterval,
		trafficTimer:            NewLockingTimerWheel[uint32](minDuration, maxDuration),
		earlyProbeTimer:         NewLockingTimerWheel[uint32](minDuration, earlyMaxDuration),
		rebindWakeCh:            make(chan struct{}, 1),
	}

	cm.reload(c, nil, true)
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		r.RestartRequiredIfChanged("timers.connection_alive_interval", "timers.pending_deletion_interval")
		cm.reload(c, r, false)
	})

	return cm, nil
}

// rehandshakeIntervalFromConfig parses timers.rehandshake_interval as a Go duration.
// Because other keys under timers (connection_alive_interval, pending_deletion_interval)
// are plain integers in seconds, operators may accidentally pass a bare number here.
// Logging a clear warning (and marking reload failed) avoids silently disabling the setting.
func rehandshakeIntervalFromConfig(c *config.C, l *slog.Logger) (time.Duration, bool) {
	raw := c.GetString("timers.rehandshake_interval", "")
	if raw == "" {
		return 0, true
	}

	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		l.Warn("timers.rehandshake_interval is not a valid duration and was ignored",
			"provided", raw,
			"example", "30m",
		)
		return 0, false
	}

	return d, true
}

func (cm *connectionManager) reload(c *config.C, r *config.Reload, initial bool) {
	if initial || c.HasChanged("timers.rehandshake_interval") {
		old := time.Duration(cm.pathRecheckInterval.Load())
		if d, ok := rehandshakeIntervalFromConfig(c, cm.l); ok {
			cm.pathRecheckInterval.Store(int64(d))
			if initial && d > 0 {
				cm.l.Info("Path recheck configured", "interval", d)
			}
			if !initial {
				cm.l.Info("Path recheck interval has changed",
					"oldDuration", old,
					"newDuration", d,
				)
			}
		} else if !initial && r != nil {
			r.Failed()
		}
	}

	if initial || c.HasChanged("timers.path_probe_interval") || c.HasChanged("timers.path_probe_margin") ||
		c.HasChanged("timers.path_probe_spread") || c.HasChanged("timers.relay_direct_retry_interval") ||
		c.HasChanged("timers.bulk_probe_interval") || c.HasChanged("timers.bulk_probe_gate") {
		oldInterval := time.Duration(cm.pathProbeInterval.Load())
		newInterval := c.GetDuration("timers.path_probe_interval", 0)
		newMargin := c.GetDuration("timers.path_probe_margin", 10*time.Millisecond)
		newSpread := c.GetInt("timers.path_probe_spread", 0)
		if newSpread < 0 {
			cm.l.Warn("timers.path_probe_spread cannot be negative, clamping to 0", "provided", newSpread)
			newSpread = 0
		}
		var relayRetry time.Duration
		if c.IsSet("timers.relay_direct_retry_interval") {
			relayRetry = max(c.GetDuration("timers.relay_direct_retry_interval", 0), 0)
		} else if newInterval > 0 {
			relayRetry = defaultRelayDirectRetryInterval
		}
		var bulkInt time.Duration
		if c.IsSet("timers.bulk_probe_interval") {
			bulkInt = max(c.GetDuration("timers.bulk_probe_interval", 0), 0)
		} else if newInterval > 0 {
			bulkInt = bulkDefaultInterval
		}
		bulkGate := c.GetBool("timers.bulk_probe_gate", false)
		cm.pathProbeInterval.Store(int64(newInterval))
		cm.pathProbeMargin.Store(int64(newMargin))
		cm.pathProbeSpread.Store(int64(newSpread))
		cm.relayDirectRetryInterval.Store(int64(relayRetry))
		cm.bulkProbeInterval.Store(int64(bulkInt))
		cm.bulkProbeGate.Store(bulkGate)
		if initial && (newInterval > 0 || relayRetry > 0 || bulkInt > 0) {
			cm.l.Info("Path probe configured",
				"interval", newInterval,
				"margin", newMargin,
				"spread", newSpread,
				"relayDirectRetry", relayRetry,
				"bulkInterval", bulkInt,
				"bulkGate", bulkGate,
			)
		} else if !initial {
			cm.l.Info("Path probe interval has changed",
				"oldDuration", oldInterval,
				"newDuration", newInterval,
				"margin", newMargin,
				"spread", newSpread,
				"relayDirectRetry", relayRetry,
				"bulkInterval", bulkInt,
				"bulkGate", bulkGate,
			)
		}
	}

	if initial || c.HasChanged("tunnels.inactivity_timeout") {
		old := cm.getInactivityTimeout()
		cm.inactivityTimeout.Store((int64)(c.GetDuration("tunnels.inactivity_timeout", 10*time.Minute)))
		if !initial {
			cm.l.Info("Inactivity timeout has changed",
				"oldDuration", old,
				"newDuration", cm.getInactivityTimeout(),
			)
		}
	}

	if initial || c.HasChanged("tunnels.drop_inactive") {
		old := cm.dropInactive.Load()
		cm.dropInactive.Store(c.GetBool("tunnels.drop_inactive", false))
		if !initial {
			cm.l.Info("Drop inactive setting has changed",
				"oldBool", old,
				"newBool", cm.dropInactive.Load(),
			)
		}
	}
}

func (cm *connectionManager) getInactivityTimeout() time.Duration {
	return (time.Duration)(cm.inactivityTimeout.Load())
}

func (cm *connectionManager) In(h *HostInfo) {
	h.markIn()
	if h.isPendingDeletion() {
		h.setPendingDeletion(false)
	}
}

// OutNoRebind records outbound traffic without consuming the rebind epoch, for relayed sends: the direct path
// to the relay consumes the edge, the via send must not.
func (cm *connectionManager) OutNoRebind(h *HostInfo) {
	h.markOutOnly()
}

// Out records outbound traffic and reports whether we rebound since this tunnel last sent
func (cm *connectionManager) Out(h *HostInfo) bool {
	return h.markOut(cm.intf.rebindEpoch.Load())
}

func (cm *connectionManager) RelayUsed(localIndex uint32) {
	cm.relayUsedLock.RLock()
	// If this already exists, return
	if _, ok := cm.relayUsed[localIndex]; ok {
		cm.relayUsedLock.RUnlock()
		return
	}
	cm.relayUsedLock.RUnlock()
	cm.relayUsedLock.Lock()
	cm.relayUsed[localIndex] = struct{}{}
	cm.relayUsedLock.Unlock()
}

// getAndResetTrafficCheck returns if there was any inbound or outbound traffic within the last tick and
// resets the state for this local index
func (cm *connectionManager) getAndResetTrafficCheck(h *HostInfo, now time.Time) (bool, bool) {
	in, out := h.takeTraffic()
	if in || out {
		h.lastUsed = now
	}
	return in, out
}

func (cm *connectionManager) wakeAfterNetworkChange() {
	if cm == nil || cm.rebindWakeCh == nil {
		return
	}
	select {
	case cm.rebindWakeCh <- struct{}{}:
	default:
	}
}

func (cm *connectionManager) runRebindRecoverySweep(nb, out []byte, now time.Time) {
	if cm.hostMap == nil {
		return
	}
	var hosts []*HostInfo
	cm.hostMap.RLock()
	for _, hi := range cm.hostMap.Hosts {
		if hi != nil {
			hosts = append(hosts, hi)
		}
	}
	cm.hostMap.RUnlock()

	for _, hi := range hosts {
		if hi.ConnectionState == nil || len(hi.vpnAddrs) == 0 {
			continue
		}
		if cm.relayDirectRetryInterval.Load() > 0 && cm.pathRecheckInterval.Load() == 0 &&
			(!hi.GetRemote().IsValid() || (hi.PinnedRelay().IsValid() && hi.allDirectLegsDead())) &&
			len(hi.relayState.CopyRelayIps()) > 0 {
			cm.maybeRetryDirectForRelayOnly(hi, nb, out, now)
		}
		if cm.pathProbeInterval.Load() > 0 &&
			(hi.PinnedRelay().IsValid() ||
				(hi.state.Load()&(stateIn|stateOut) != 0) ||
				(!hi.lastUsed.IsZero() && now.Sub(hi.lastUsed) <= 2*cm.checkInterval) ||
				cm.isExitPeer(hi)) {
			hi.abortPathProbe()
			if (cm.maybePathProbe(hi, nb, out, now, false) || hi.hasPendingProbe()) && cm.earlyProbeTimer != nil {
				// Judge via earlyProbeTimer instead of trafficTimer so post-rebind
				// probe evaluation never duplicates trafficTimer entries or marks
				// idle tunnels pendingDeletion.
				cm.earlyProbeTimer.Add(hi.localIndexId, lighthouseEarlyJudgeDelay)
			}
		}
	}
}

func (cm *connectionManager) isExitPeer(hi *HostInfo) bool {
	if cm.intf == nil || cm.intf.exitClient == nil || len(hi.vpnAddrs) == 0 {
		return false
	}
	return cm.intf.exitClient.hasExitPeer(hi.vpnAddrs[0])
}

func (cm *connectionManager) Start(ctx context.Context) {
	cm.bulkBgMu.Lock()
	cm.bulkCtx = ctx
	cm.bulkBgMu.Unlock()

	clockSource := time.NewTicker(cm.trafficTimer.t.tickDuration)
	defer clockSource.Stop()

	p := []byte("")
	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)

	for {
		select {
		case <-ctx.Done():
			return

		case <-cm.rebindWakeCh:
			cm.runRebindRecoverySweep(nb, out, time.Now())

		case now := <-clockSource.C:
			cm.trafficTimer.Advance(now)
			for {
				localIndex, has := cm.trafficTimer.Purge()
				if !has {
					break
				}

				cm.doTrafficCheck(localIndex, p, nb, out, now)
			}
			cm.runEarlyProbes(nb, out, now)
		}
	}
}

// isMultiUplinkLighthouse reports whether this node is a lighthouse with extra
// non-primary uplinks (u1..u3) that should carry data traffic so u0 (:4242)
// stays below DPI/TSPU per-flow byte thresholds.
func (cm *connectionManager) isMultiUplinkLighthouse() bool {
	return cm != nil && cm.intf != nil && cm.intf.lightHouse != nil &&
		cm.intf.lightHouse.amLighthouse && len(cm.intf.uplinks) > 1
}

// needsPrimaryMigration reports whether hostinfo is a direct tunnel on u0
// (:4242) of a multi-uplink lighthouse that should migrate onto u1..u3.
func (cm *connectionManager) needsPrimaryMigration(hostinfo *HostInfo) bool {
	if hostinfo == nil || !cm.isMultiUplinkLighthouse() || cm.pathProbeInterval.Load() <= 0 {
		return false
	}
	if hostinfo.PinnedRelay().IsValid() {
		return false
	}
	addr, up := hostinfo.GetRemoteVia()
	return addr.IsValid() && up == 0
}

// onHostAdded registers a newly added tunnel with the normal liveness timer
// and, on a multi-uplink lighthouse whose tunnel starts on u0 (:4242), schedules
// an early path probe so established tunnels migrate to u1..u3 promptly.
func (cm *connectionManager) onHostAdded(hostinfo *HostInfo) {
	if cm.trafficTimer != nil {
		cm.trafficTimer.Add(hostinfo.localIndexId, cm.checkInterval)
	}
	if cm.earlyProbeTimer != nil && cm.needsPrimaryMigration(hostinfo) {
		cm.earlyProbeTimer.Add(hostinfo.localIndexId, lighthouseInitialProbeDelay)
	}
}

func (cm *connectionManager) runEarlyProbes(nb, out []byte, now time.Time) {
	if cm.earlyProbeTimer == nil {
		return
	}
	cm.earlyProbeTimer.Advance(now)
	for {
		localIndex, has := cm.earlyProbeTimer.Purge()
		if !has {
			break
		}
		cm.doEarlyProbe(localIndex, nb, out, now)
	}
}

func (cm *connectionManager) doEarlyProbe(localIndex uint32, nb, out []byte, now time.Time) {
	if cm.pathProbeInterval.Load() <= 0 {
		return
	}
	cm.hostMap.RLock()
	hostinfo := cm.hostMap.Indexes[localIndex]
	isPrimary := hostinfo != nil && len(hostinfo.vpnAddrs) > 0 && cm.hostMap.Hosts[hostinfo.vpnAddrs[0]] == hostinfo
	cm.hostMap.RUnlock()
	if !isPrimary || hostinfo.ConnectionState == nil {
		return
	}
	if hostinfo.hasPendingProbe() {
		if !cm.judgeInFlightProbe(hostinfo, now, false) && hostinfo.hasPendingProbe() && cm.earlyProbeTimer != nil {
			cm.earlyProbeTimer.Add(localIndex, lighthouseEarlyJudgeDelay)
		}
		return
	}
	if !cm.needsPrimaryMigration(hostinfo) {
		return
	}
	if cm.maybePathProbe(hostinfo, nb, out, now, false) && cm.earlyProbeTimer != nil {
		cm.earlyProbeTimer.Add(localIndex, lighthouseEarlyJudgeDelay)
	}
}

func (cm *connectionManager) doTrafficCheck(localIndex uint32, p, nb, out []byte, now time.Time) {
	decision, hostinfo, primary := cm.makeTrafficDecision(localIndex, now)

	switch decision {
	case deleteTunnel:
		// Local delete only, clearing the lighthouse cache if this was the last hostinfo for the vpn addr
		cm.intf.closeTunnel(hostinfo)

	case closeTunnel:
		cm.intf.sendCloseTunnel(hostinfo)
		cm.intf.closeTunnel(hostinfo)

	case swapPrimary:
		cm.swapPrimary(hostinfo, primary)

	case migrateRelays:
		cm.migrateRelayUsed(hostinfo, primary)

	case tryRehandshake:
		cm.tryRehandshake(hostinfo)

	case sendTestPacket:
		cm.intf.SendMessageToHostInfo(header.Test, header.TestRequest, hostinfo, p, nb, out)

	case checkIdleRelay:
		cm.maybeRetryDirectForRelayOnly(hostinfo, nb, out, now)
	}

	// Only probe active primary tunnels (tryRehandshake, sendTestPacket, judgeProbe);
	// doNothing with a non-nil hostinfo is a dying secondary tunnel marked
	// pendingDeletion, which must not be kept alive by probe replies.
	switch decision {
	case sendTestPacket:
		if hostinfo != nil {
			before, prevUp := judgedPathKey(hostinfo), hostinfoUplink(hostinfo)
			probeOpen := cm.maybePathProbe(hostinfo, nb, out, now, true)
			cm.notifyRelayPathSwitch(hostinfo, before, prevUp)
			cm.maybeRetryDirectForRelayOnly(hostinfo, nb, out, now)
			cm.maybeBulkProbe(hostinfo, now)
			cm.schedulePendingDeletionCheck(hostinfo, now, probeOpen)
		}
	case tryRehandshake:
		if hostinfo != nil {
			cm.maybePathProbe(hostinfo, nb, out, now, false)
			cm.maybeRetryDirectForRelayOnly(hostinfo, nb, out, now)
			cm.maybeBulkProbe(hostinfo, now)
		}
	case judgeProbe:
		if hostinfo != nil {
			before, prevUp := judgedPathKey(hostinfo), hostinfoUplink(hostinfo)
			cm.maybePathProbe(hostinfo, nb, out, now, true)
			cm.notifyRelayPathSwitch(hostinfo, before, prevUp)
		}
	}

	cm.resetRelayTrafficCheck(hostinfo)
}

func hostinfoUplink(h *HostInfo) uint8 {
	_, up := h.GetRemoteVia()
	return up
}

func (cm *connectionManager) scheduleTrafficCheck(localIndex uint32, d time.Duration) {
	if cm.trafficTimer != nil {
		cm.trafficTimer.Add(localIndex, d)
	}
}

func (cm *connectionManager) schedulePendingDeletionCheck(hostinfo *HostInfo, now time.Time, probeOpen bool) {
	if probeOpen && emergencyProbeWakeup < cm.pendingDeletionInterval {
		hostinfo.deleteAfter = now.Add(cm.pendingDeletionInterval)
		cm.scheduleTrafficCheck(hostinfo.localIndexId, emergencyProbeWakeup)
		return
	}
	hostinfo.deleteAfter = time.Time{}
	cm.scheduleTrafficCheck(hostinfo.localIndexId, cm.pendingDeletionInterval)
}

// notifyRelayPathSwitch sends an empty TestRequest when a silent tunnel fails
// over onto or off a relay without changing its direct uplink (direct uplink
// moves already call notifyUplinkMove inside applyPathChoice), soliciting a
// 1-RTT reply to clear pendingDeletion before deleteAfter expires.
func (cm *connectionManager) notifyRelayPathSwitch(hostinfo *HostInfo, before pathKey, prevUp uint8) {
	after := judgedPathKey(hostinfo)
	if after == before {
		return
	}
	if after.relay.IsValid() || after.uplink == prevUp {
		cm.notifyUplinkMove(hostinfo)
	}
}

func (cm *connectionManager) resetRelayTrafficCheck(hostinfo *HostInfo) {
	if hostinfo != nil {
		cm.relayUsedLock.Lock()
		defer cm.relayUsedLock.Unlock()
		// No need to migrate any relays, delete usage info now.
		for _, idx := range hostinfo.relayState.CopyRelayForIdxs() {
			delete(cm.relayUsed, idx)
		}
	}
}

func (cm *connectionManager) migrateRelayUsed(oldhostinfo, newhostinfo *HostInfo) {
	oldHost := oldhostinfo.vpnAddrs[0]
	for _, r := range oldhostinfo.relayState.CopyAllRelayFor() {
		switch chainMigration(r, oldHost) {
		case migrateSkip:
			continue
		case migrateChainLink:
			cm.migrateChainLink(r, newhostinfo)
		default:
			cm.migrateRelay(r, newhostinfo)
		}
	}
}

func (cm *connectionManager) migrateRelay(r *Relay, newhostinfo *HostInfo) {
	chainNext, ok := cm.migratedChainNext(r, newhostinfo)
	if !ok {
		return
	}
	existing, found := newhostinfo.relayState.QueryRelayByTypeAndIp(r.Type, r.PeerAddr)
	var index uint32
	if found {
		if existing.Chain != r.Chain {
			return
		}
		index = existing.LocalIndex
		cm.repairForwardingPair(r, newhostinfo, index)
		if existing.State != Requested {
			return
		}
	} else {
		var ok bool
		if index, ok = cm.addMigratedRelay(r, newhostinfo, chainNext); !ok {
			return
		}
	}
	relayFrom, relayTo := cm.migratedEnds(r, newhostinfo)
	cm.sendMigrationRequest(newhostinfo, index, relayFrom, relayTo, chainNext, 0)
}

func (cm *connectionManager) addMigratedRelay(r *Relay, newhostinfo *HostInfo, chainNext netip.Addr) (uint32, bool) {
	if !cm.relayWasUsed(r) {
		return 0, false
	}
	index, err := AddRelay(cm.l, newhostinfo, cm.hostMap, r.PeerAddr, nil, r.Type, Requested)
	if err != nil {
		cm.l.Error("failed to migrate relay to new hostinfo", "error", err)
		return 0, false
	}
	if r.InChain() {
		newhostinfo.relayState.SetChain(index, r.Chain)
	}
	if chainNext.IsValid() {
		newhostinfo.relayState.SetChainNext(r.PeerAddr, chainNext)
	}
	cm.repairForwardingPair(r, newhostinfo, index)
	return index, true
}

func (cm *connectionManager) relayWasUsed(r *Relay) bool {
	cm.relayUsedLock.RLock()
	defer cm.relayUsedLock.RUnlock()
	if _, used := cm.relayUsed[r.LocalIndex]; used {
		return true
	}
	if r.InChain() && r.HasPair {
		_, used := cm.relayUsed[r.PairIdx]
		return used
	}
	return false
}

func (cm *connectionManager) migratedChainNext(r *Relay, newhostinfo *HostInfo) (netip.Addr, bool) {
	if r.Type != TerminalType || !r.ChainNext.IsValid() {
		return netip.Addr{}, true
	}
	if cm.intf.lightHouse == nil || !cm.intf.lightHouse.chainListed(r.PeerAddr, newhostinfo.vpnAddrs[0], r.ChainNext, time.Now()) {
		return netip.Addr{}, false
	}
	return r.ChainNext, true
}

func (cm *connectionManager) migratedEnds(r *Relay, newhostinfo *HostInfo) (from, to netip.Addr) {
	switch r.Type {
	case TerminalType:
		return cm.intf.myVpnAddrs[0], r.PeerAddr
	case ForwardingType:
		return r.PeerAddr, newhostinfo.vpnAddrs[0]
	default:
		panic(fmt.Sprintf("Migrating unknown relay type: %v", r.Type))
	}
}

func (cm *connectionManager) sendMigrationRequest(newhostinfo *HostInfo, index uint32, relayFrom, relayTo, chainNext netip.Addr, transits uint32) {
	c := newhostinfo.GetCert()
	if c == nil || c.Certificate == nil {
		cm.l.Error("failed to migrate relay: missing peer certificate", "vpnAddrs", newhostinfo.vpnAddrs)
		return
	}
	req, err := buildRelayRequest(c.Certificate.Version(), index, relayFrom, relayTo, chainNext)
	if err != nil {
		cm.l.Error("failed to build the CreateRelayRequest that migrates a relay", "error", err)
		return
	}
	req.Transits = transits
	msg, err := req.Marshal()
	if err != nil {
		cm.l.Error("failed to marshal Control message to migrate relay", "error", err)
		return
	}
	if cm.sendControl != nil {
		cm.sendControl(newhostinfo, msg)
	} else {
		cm.intf.SendMessageToHostInfo(header.Control, 0, newhostinfo, msg, make([]byte, 12), make([]byte, mtu))
	}
	cm.l.Info("send CreateRelayRequest",
		"relayFrom", relayFrom,
		"relayTo", relayTo,
		"initiatorRelayIndex", req.InitiatorRelayIndex,
		"responderRelayIndex", req.ResponderRelayIndex,
		"transits", transits,
		"chainNext", chainNext,
		"vpnAddrs", newhostinfo.vpnAddrs,
	)
}

func (cm *connectionManager) makeTrafficDecision(localIndex uint32, now time.Time) (trafficDecision, *HostInfo, *HostInfo) {
	// Read lock the main hostmap to order decisions based on tunnels being the primary tunnel
	cm.hostMap.RLock()
	defer cm.hostMap.RUnlock()

	hostinfo := cm.hostMap.Indexes[localIndex]
	if hostinfo == nil {
		cm.l.Debug("Not found in hostmap", "localIndex", localIndex)
		return doNothing, nil, nil
	}

	if cm.isInvalidCertificate(now, hostinfo) {
		return closeTunnel, hostinfo, nil
	}

	if hostinfo.ConnectionState != nil && hostinfo.ConnectionState.messageCounter.Load() >= RejectAfterMessages {
		// Send path can't encrypt a CloseTunnel notify, so just delete locally; the peer recovers via recv_error.
		hostinfo.logger(cm.l).Error("Dropping tunnel, message counter is exhausted")
		return deleteTunnel, hostinfo, nil
	}

	primary := cm.hostMap.Hosts[hostinfo.vpnAddrs[0]]
	mainHostInfo := true
	if primary != nil && primary != hostinfo {
		mainHostInfo = false
	}

	// Check for traffic on this hostinfo
	inTraffic, outTraffic := cm.getAndResetTrafficCheck(hostinfo, now)

	// A hostinfo is determined alive if there is incoming traffic
	if inTraffic {
		decision := doNothing
		if cm.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(cm.l).Debug("Tunnel status",
				"tunnelCheck", m{"state": "alive", "method": "passive"},
			)
		}
		hostinfo.setPendingDeletion(false)
		hostinfo.deleteAfter = time.Time{}

		if mainHostInfo {
			decision = tryRehandshake
		} else {
			if cm.shouldSwapPrimary(hostinfo) {
				decision = swapPrimary
			} else {
				// migrate the relays to the primary, if in use.
				decision = migrateRelays
			}
		}

		cm.scheduleTrafficCheck(hostinfo.localIndexId, cm.checkInterval)

		if !outTraffic {
			// Send a punch packet to keep the NAT state alive
			cm.punchy.SendPunch(hostinfo)
		}

		return decision, hostinfo, primary
	}

	if hostinfo.isPendingDeletion() {
		if !hostinfo.deleteAfter.IsZero() && now.Before(hostinfo.deleteAfter) {
			// Early emergency-probe wakeup: judge the probe without deleting
			// the tunnel before the full pendingDeletionInterval has elapsed.
			cm.scheduleTrafficCheck(hostinfo.localIndexId, hostinfo.deleteAfter.Sub(now))
			if mainHostInfo {
				return judgeProbe, hostinfo, nil
			}
			return doNothing, nil, nil
		}
		hostinfo.deleteAfter = time.Time{}
		// We have already sent a test packet and nothing was returned, this hostinfo is dead
		hostinfo.logger(cm.l).Info("Tunnel status",
			"tunnelCheck", m{"state": "dead", "method": "active"},
		)

		// A dead primary tunnel is as good a sign a gateway is down as a handshake timing out, so packets for a
		// multi-gateway route go to its other gateways right away instead of waiting on a handshake with this one
		if mainHostInfo {
			cm.intf.handshakeManager.ecmpGateways.markDown(hostinfo.vpnAddrs...)
		}

		return deleteTunnel, hostinfo, nil
	}

	decision := doNothing
	if hostinfo != nil && hostinfo.ConnectionState != nil && mainHostInfo {
		if !outTraffic {
			inactiveFor, isInactive := cm.isInactive(hostinfo, now)
			if isInactive {
				// Tunnel is inactive, tear it down
				hostinfo.logger(cm.l).Info("Dropping tunnel due to inactivity",
					"inactiveDuration", inactiveFor,
					"primary", mainHostInfo,
				)

				return closeTunnel, hostinfo, primary
			}

			// If we aren't sending or receiving traffic then its an unused tunnel and we don't to test the tunnel.
			// Just maintain NAT state if configured to do so, and still let relay-only
			// or relay-pinned tunnels with dead direct legs attempt direct recovery with backoff.
			cm.punchy.SendPunch(hostinfo)
			cm.scheduleTrafficCheck(hostinfo.localIndexId, cm.checkInterval)
			if cm.relayDirectRetryInterval.Load() > 0 && cm.pathRecheckInterval.Load() == 0 &&
				(!hostinfo.GetRemote().IsValid() || (hostinfo.PinnedRelay().IsValid() && hostinfo.allDirectLegsDead())) &&
				len(hostinfo.relayState.CopyRelayIps()) > 0 {
				return checkIdleRelay, hostinfo, nil
			}
			return doNothing, nil, nil
		}

		// We aren't receiving traffic but we are sending it. The outbound
		// traffic itself refreshes the primary remote's NAT state; this
		// fans out to non-primary remotes, but only if target_all_remotes
		// is configured.
		cm.punchy.SendPunchToAll(hostinfo)

		if cm.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(cm.l).Debug("Tunnel status",
				"tunnelCheck", m{"state": "testing", "method": "active"},
			)
		}

		// Send a test packet to trigger an authenticated tunnel test, this should suss out any lingering tunnel issues
		decision = sendTestPacket

	} else {
		if cm.l.Enabled(context.Background(), slog.LevelDebug) {
			hostinfo.logger(cm.l).Debug("Hostinfo sadness")
		}
	}

	hostinfo.setPendingDeletion(true)
	if cm.intf != nil && cm.intf.exitClient != nil && len(hostinfo.vpnAddrs) > 0 {
		cm.intf.exitClient.NotifyPeerDegraded(hostinfo.vpnAddrs[0])
	}
	if decision != sendTestPacket {
		hostinfo.deleteAfter = time.Time{}
		cm.scheduleTrafficCheck(hostinfo.localIndexId, cm.pendingDeletionInterval)
	}
	return decision, hostinfo, nil
}

func (cm *connectionManager) isInactive(hostinfo *HostInfo, now time.Time) (time.Duration, bool) {
	if cm.dropInactive.Load() == false {
		// We aren't configured to drop inactive tunnels
		return 0, false
	}

	inactiveDuration := now.Sub(hostinfo.lastUsed)
	if inactiveDuration < cm.getInactivityTimeout() {
		// It's not considered inactive
		return inactiveDuration, false
	}

	// The tunnel is inactive
	return inactiveDuration, true
}

func (cm *connectionManager) shouldSwapPrimary(current *HostInfo) bool {
	// The primary tunnel is the most recent handshake to complete locally and should work entirely fine.
	// If we are here then we have multiple tunnels for a host pair and neither side believes the same tunnel is primary.
	// Let's sort this out.

	// Only one side should swap because if both swap then we may never resolve to a single tunnel.
	// vpn addr is static across all tunnels for this host pair so lets
	// use that to determine if we should consider swapping.
	if current.vpnAddrs[0].Compare(cm.intf.myVpnAddrs[0]) < 0 {
		// Their primary vpn addr is less than mine. Do not swap.
		return false
	}

	if current.ConnectionState.messageCounter.Load() >= RehandshakeAfterMessages {
		// This tunnel is being rolled for counter exhaustion, never swap back onto its spent key.
		return false
	}

	crt := cm.intf.pki.getCertState().getCertificate(current.ConnectionState.myCert.Version())
	if crt == nil {
		//my cert was reloaded away. We should definitely swap from this tunnel
		return true
	}
	// If this tunnel is using the latest certificate then we should swap it to primary for a bit and see if things
	// settle down.
	return bytes.Equal(current.ConnectionState.myCert.Signature(), crt.Signature())
}

func (cm *connectionManager) swapPrimary(current, primary *HostInfo) {
	cm.hostMap.Lock()
	// Make sure the primary is still the same after the write lock. This avoids a race with a rehandshake.
	if cm.hostMap.Hosts[current.vpnAddrs[0]] == primary {
		carryPathPreference(primary, current)
		cm.hostMap.unlockedMakePrimary(current)
	}
	cm.hostMap.Unlock()
}

// isInvalidCertificate decides if we should destroy a tunnel.
// returns true if pki.disconnect_invalid is true and the certificate is no longer valid.
// Blocklisted certificates will skip the pki.disconnect_invalid check and return true.
func (cm *connectionManager) isInvalidCertificate(now time.Time, hostinfo *HostInfo) bool {
	remoteCert := hostinfo.GetCert()
	if remoteCert == nil {
		return false //don't tear down tunnels for handshakes in progress
	}

	caPool := cm.intf.pki.GetCAPool()
	err := caPool.VerifyCachedCertificate(now, remoteCert)
	if err == nil {
		if cm.intf.phoneRegistry != nil && cm.intf.phoneRegistry.IsRevokedCert(remoteCert) {
			hostinfo.logger(cm.l).Info("Remote certificate is revoked by phone registry, tearing down the tunnel",
				"fingerprint", remoteCert.Fingerprint,
			)
			return true
		}
		return false //cert is still valid! yay!
	} else if err == cert.ErrBlockListed { //avoiding errors.Is for speed
		// Block listed certificates should always be disconnected
		hostinfo.logger(cm.l).Info("Remote certificate is blocked, tearing down the tunnel",
			"error", err,
			"fingerprint", remoteCert.Fingerprint,
		)
		return true
	} else if cm.intf.disconnectInvalid.Load() {
		hostinfo.logger(cm.l).Info("Remote certificate is no longer valid, tearing down the tunnel",
			"error", err,
			"fingerprint", remoteCert.Fingerprint,
		)
		return true
	} else {
		//if we reach here, the cert is no longer valid, but we're configured to keep tunnels from now-invalid certs open
		return false
	}
}

// maybePathProbe judges a finished probe round, or opens a new round when due
// (or immediately for emergency failover when an active tunnel goes silent and
// an alternate path is available). Reports whether a multi-path probe round is
// currently open and awaiting replies.
func (cm *connectionManager) maybePathProbe(hostinfo *HostInfo, nb, out []byte, now time.Time, silent bool) bool {
	interval := time.Duration(cm.pathProbeInterval.Load())
	if interval <= 0 || hostinfo.ConnectionState == nil {
		return false
	}

	if cm.judgeInFlightProbe(hostinfo, now, silent) {
		return false
	}

	cm.mapEarlyWarning(hostinfo, now)

	var relays []netip.Addr
	if hostinfo.probeDue(now, interval) {
		relays = cm.probeCandidates(hostinfo, now)
	} else {
		if !silent || !hostinfo.emergencyProbeCanStart(now, emergencyProbeCooldown) {
			return hostinfo.hasInFlightProbe()
		}
		relays = cm.probeCandidates(hostinfo, now)
		if !hasAlternatePath(hostinfo, len(cm.intf.uplinks), relays) || !hostinfo.emergencyProbeDue(now, emergencyProbeCooldown) {
			return hostinfo.hasInFlightProbe()
		}
	}

	round := cm.probeRound.Add(1)
	legs := hostinfo.startPathProbeChains(round, now, relays, cm.chainLegs(hostinfo, relays), len(cm.intf.uplinks))
	if len(legs) == 0 {
		hostinfo.wantChain.Store(true)
		cm.l.Debug("Path probe skipped",
			"vpnAddrs", hostinfo.vpnAddrs,
			"reason", "no path",
			"haveDirectRemote", hostinfo.GetRemote().IsValid(),
			"relays", relays,
		)
		return false
	}
	cm.l.Debug("Path probe sent",
		"vpnAddrs", hostinfo.vpnAddrs,
		"round", round,
		"legs", len(legs),
	)
	cm.sendPathProbeLegs(hostinfo, round, legs, nb, out)
	return len(legs) > 1
}

// sendPathProbeLegs transmits one TestRequest per leg of a probe round.
func (cm *connectionManager) sendPathProbeLegs(hostinfo *HostInfo, round uint64, legs []probeLeg, nb, out []byte) {
	for i, l := range legs {
		payload := pathProbePayload(round, i)
		remote, via := remoteVia{}, l.relay
		if !l.relay.IsValid() {
			// Naming remote and uplink explicitly bypasses any active relay pin
			// and forces this leg out through its own uplink socket.
			remote = remoteVia{addr: hostinfo.GetRemote(), uplink: l.uplink}
		}
		cm.intf.sendNoMetricsVia(header.Test, header.TestRequest, hostinfo.ConnectionState,
			hostinfo, remote, via, payload, nb, out, 0)
	}
}

func (cm *connectionManager) judgeInFlightProbe(hostinfo *HostInfo, now time.Time, silent bool) bool {
	p := hostinfo.takePathProbe(now)
	if p == nil && silent {
		p = hostinfo.takeSilentPathProbe()
	}
	if p == nil {
		return false
	}
	before := judgedPathKey(hostinfo)
	cm.judgePathProbe(hostinfo, p)
	if silent && judgedPathKey(hostinfo) == before {
		// Stale pre-drop round kept the currently-silent active path; let
		// maybePathProbe open a fresh emergency probe (subject to cooldown).
		return false
	}
	return true
}

// probeCandidates returns the established relays that can currently carry
// traffic to hostinfo: relays already attached to the tunnel, locally
// configured relays, peer-announced relays from hostinfo's remotes, and (when
// relay.use_map is enabled) detours from the local link map. Missing relays are
// requested so lost or newly discovered paths can be established and measured.
func (cm *connectionManager) probeCandidates(hostinfo *HostInfo, now time.Time) []netip.Addr {
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})

	add := func(r netip.Addr) {
		if !r.IsValid() || slices.Contains(hostinfo.vpnAddrs, r) {
			return
		}
		if cm.intf.myVpnAddrsTable != nil && cm.intf.myVpnAddrsTable.Contains(r) {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		if _, _, err := cm.intf.hostMap.QueryVpnAddrsRelayFor(hostinfo.vpnAddrs, r); err != nil {
			cm.askForRelay(hostinfo, r)
			return
		}
		hostinfo.relayState.InsertRelayTo(r)
		out = append(out, r)
	}

	for _, r := range hostinfo.relayState.CopyRelayIps() {
		add(r)
	}
	if cm.intf.lightHouse != nil {
		for _, r := range cm.intf.lightHouse.GetRelaysForMe() {
			add(r)
		}
	}
	if cm.intf.relayManager != nil && cm.intf.relayManager.GetUseRelays() {
		if remotes := hostinfo.GetRemotes(); remotes != nil {
			var preferred []netip.Prefix
			if cm.intf.hostMap != nil {
				if p := cm.intf.hostMap.preferredRanges.Load(); p != nil {
					preferred = *p
				}
			}
			remotes.Rebuild(preferred)
			for _, r := range remotes.CopyRelays() {
				add(r)
			}
		}
	}
	for _, r := range cm.mapCandidates(hostinfo, now) {
		add(r)
	}
	for _, r := range cm.chainCandidates(hostinfo, now) {
		add(r)
	}
	return out
}

// chainCandidates requests 2-hop chains when the previous probe round found no
// responding direct or single-relay path, and returns first-hop relays of
// chains that are already Established.
func (cm *connectionManager) chainCandidates(hostinfo *HostInfo, now time.Time) []netip.Addr {
	rm, lh := cm.intf.relayManager, cm.intf.lightHouse
	if rm == nil || lh == nil || !hostinfo.wantChain.Load() || !rm.GetUseChains() || !rm.GetUseRelays() {
		return nil
	}
	target := hostinfo.vpnAddrs[0]
	var out []netip.Addr
	for _, d := range lh.chainDetours(target, now, maxChainsPerTarget) {
		if !rm.chainUsable(cm.intf, hostinfo, target, d) {
			continue
		}
		hiR1 := cm.intf.hostMap.QueryVpnAddr(d.Relay)
		if hiR1 == nil || !hiR1.GetRemote().IsValid() {
			cm.reachMapRelay(d.Relay)
			continue
		}
		if rec, ok := hiR1.relayState.QueryRelayForByIp(target); ok && rec.State == Established && rec.ChainNext == d.Chain {
			out = append(out, d.Relay)
			continue
		}
		rm.requestChainRelay(cm.intf, hostinfo.logger(cm.l), slog.LevelDebug, hiR1, target, d.Chain)
	}
	return out
}

// chainLegs maps each first-hop relay in relays to its second-hop relay when
// the terminal relay record for hostinfo is an Established 2-hop chain.
func (cm *connectionManager) chainLegs(hostinfo *HostInfo, relays []netip.Addr) map[netip.Addr]netip.Addr {
	var out map[netip.Addr]netip.Addr
	for _, r := range relays {
		hi := cm.intf.hostMap.QueryVpnAddr(r)
		if hi == nil {
			continue
		}
		rec, ok := hi.relayState.QueryRelayForByIp(hostinfo.vpnAddrs[0])
		if !ok || rec.State != Established || !rec.ChainNext.IsValid() {
			continue
		}
		if out == nil {
			out = map[netip.Addr]netip.Addr{}
		}
		out[r] = rec.ChainNext
	}
	return out
}

// maxMapRelays caps how many map-discovered relays are added per probe round.
const maxMapRelays = 3

// mapCandidates lists relays proposed by our local link map when relay.use_map
// is enabled. The map only proposes candidates; path probing measures and decides.
func (cm *connectionManager) mapCandidates(hostinfo *HostInfo, now time.Time) []netip.Addr {
	rm := cm.intf.relayManager
	if rm == nil || !rm.GetUseRelays() || !rm.GetUseMap() || cm.intf.lightHouse == nil {
		return nil
	}
	out := cm.intf.lightHouse.detourRelays(hostinfo.vpnAddrs[0], now, maxMapRelays)
	for _, r := range out {
		cm.reachMapRelay(r)
	}
	return out
}

// mapEarlyWarning checks local detours against this peer's currently pinned
// relay and schedules an immediate probe when the relay disappears or its
// estimated cost doubles.
func (cm *connectionManager) mapEarlyWarning(hostinfo *HostInfo, now time.Time) {
	rm, lh := cm.intf.relayManager, cm.intf.lightHouse
	if rm == nil || !rm.GetUseMap() || lh == nil {
		return
	}
	pinned := hostinfo.PinnedRelay()
	if !pinned.IsValid() {
		hostinfo.noteMap(mapObs{}, now)
		return
	}
	cost, listed, any := lh.detourCost(hostinfo.vpnAddrs[0], pinned, now)
	o := mapObs{pinned: pinned, cost: cost, listed: listed, any: any}
	if hostinfo.noteMap(o, now) {
		cm.l.Info("Map detours changed for the pinned relay, probing early",
			"vpnAddrs", hostinfo.vpnAddrs, "relay", pinned, "listed", listed, "costUs", cost)
	}
}

// reachMapRelay initiates a tunnel handshake to a map-proposed relay we do not
// yet have a tunnel with so subsequent probe rounds can request forwarding.
func (cm *connectionManager) reachMapRelay(relay netip.Addr) {
	if cm.intf.hostMap.QueryVpnAddr(relay) != nil {
		return
	}
	cm.intf.Handshake(relay)
}

// askForRelay requests or re-requests a relay for hostinfo through relay so
// that a recovered relay can return to the probe candidate list.
func (cm *connectionManager) askForRelay(hostinfo *HostInfo, relay netip.Addr) {
	if cm.intf.relayManager == nil || !cm.intf.relayManager.GetUseRelays() {
		return
	}
	relayHostInfo := cm.intf.hostMap.QueryVpnAddr(relay)
	if relayHostInfo == nil || !relayHostInfo.GetRemote().IsValid() {
		return
	}
	cm.l.Debug("Path probe is rebuilding a relay so the path can be measured again",
		"vpnAddrs", hostinfo.vpnAddrs,
		"relay", relay,
	)
	cm.intf.relayManager.requestRelay(cm.intf, hostinfo.logger(cm.l), slog.LevelDebug,
		relayHostInfo, hostinfo.vpnAddrs[0])
}

// probeInterval returns the configured path probe interval (0 when disabled).
func (cm *connectionManager) probeInterval() time.Duration {
	return time.Duration(cm.pathProbeInterval.Load())
}

// pairSeed produces a stable hash for the (local, peer) pair used to spread
// equally good relays across different pairs. Seeding from both ends ensures
// every host does not pick the same relay for a given target peer.
func (cm *connectionManager) pairSeed(hostinfo *HostInfo) uint64 {
	h := fnv.New64a()
	if cm.intf != nil {
		for _, a := range cm.intf.myVpnAddrs {
			b := a.As16()
			h.Write(b[:])
		}
	}
	for _, a := range hostinfo.vpnAddrs {
		b := a.As16()
		h.Write(b[:])
	}
	return h.Sum64()
}

// judgePathProbe records a completed round into rolling statistics and updates
// the peer's relay pin when another responding path beats the current path by
// more than pathProbeMargin, when a clean direct path recovers within the
// anti-flap cap, or when the current path stopped answering.
func (cm *connectionManager) judgePathProbe(hostinfo *HostInfo, p *pathProbeState) {
	margin := time.Duration(cm.pathProbeMargin.Load())
	spread := int(cm.pathProbeSpread.Load())
	pinned := hostinfo.PinnedRelay()

	if hostinfo.notePathRound(p) {
		cm.linkReporter.Nudge()
	}

	if p.measureOnly {
		hostinfo.wantChain.Store(!p.legs[0].got)
		if cm.l.Enabled(context.Background(), slog.LevelDebug) {
			cm.l.Debug("Path probe measured the only path",
				"vpnAddrs", hostinfo.vpnAddrs,
				"paths", p.describe(),
			)
		}
		return
	}

	// Only paths that answered in the current round are eligible to be selected,
	// so historical medians can never resurrect a path that just went silent.
	now := time.Now()
	live := liveLegs(hostinfo, p)
	if cm.bulkProbeGate.Load() {
		live = filterBulkBlocked(hostinfo, live, now)
	}
	live = dropChainsWhenSingleHop(live)
	avoidPrimaryUplink := cm.isMultiUplinkLighthouse()
	if avoidPrimaryUplink {
		live = dropPrimaryDirectWhenSecondaryAlive(live, func(k pathKey) bool {
			return hostinfo.bulkBlocked(k, now)
		})
	}

	// Within the configured spread, prefer direct paths and otherwise spread
	// pairs deterministically across equivalent relays.
	best, haveBest := chooseLeg(live, spread, cm.pairSeed(hostinfo))
	hostinfo.wantChain.Store(!haveBest)
	if !haveBest {
		cm.l.Info("Path probe got no replies",
			"vpnAddrs", hostinfo.vpnAddrs,
			"paths", p.describe(),
		)
		return
	}

	cur := judgedPathKey(hostinfo)
	current, haveCurrent := p.leg(cur)
	if haveCurrent {
		if typ, ok := hostinfo.pathTypical(current.key()); ok {
			current.rtt = typ
		}
	}
	onPrimaryUplink := avoidPrimaryUplink && !cur.relay.IsValid() && cur.uplink == 0
	if (!haveCurrent || onPrimaryUplink) && best.relay.IsValid() {
		// On failover from a dead active path (or when migrating a lighthouse
		// tunnel off u0), prefer a healthy direct uplink over a marginally
		// faster relay within path_probe_margin (spread% on low-RTT links can
		// be sub-millisecond and would otherwise pin a relay).
		if direct, ok := bestDirectWithinMargin(live, best.rtt+margin); ok {
			best = direct
		}
	}
	curBulkBlocked := cm.bulkProbeGate.Load() && hostinfo.bulkBlocked(cur, now) && best.key() != cur
	chainToSingle := haveCurrent && current.isChain() && !best.isChain()
	migrateOffPrimary := onPrimaryUplink && !best.relay.IsValid() && best.uplink > 0

	// Returning from a pinned relay to a direct path does not require beating
	// the relay by the full margin: direct avoids third-node relay load and
	// extra hops. Capping allowed slowdown above the relay at min(spread%,
	// margin/2) and requiring pathProbeRounds consecutive clean answers prevents
	// flapping, while moving back onto a relay still requires the full margin.
	spreadCap := current.rtt * time.Duration(spread) / 100
	if margin/2 < spreadCap {
		spreadCap = margin / 2
	}
	directReturn := haveCurrent && cur.relay.IsValid() && !best.relay.IsValid() &&
		best.rtt <= current.rtt+spreadCap &&
		hostinfo.pathCleanForReturn(best.key()) &&
		(!cm.bulkProbeGate.Load() || !hostinfo.bulkBlocked(best.key(), now))

	if (!curBulkBlocked && !migrateOffPrimary && haveCurrent && !chainToSingle && !directReturn && best.rtt+margin >= current.rtt) || best.key() == cur {
		cm.l.Debug("Path probe kept the same path",
			"vpnAddrs", hostinfo.vpnAddrs,
			"paths", p.describe(),
			"pinnedRelay", pinned,
			"margin", margin,
		)
		return
	}

	// When bulk_probe_gate is enabled, do not promote a direct leg over a working
	// relay until that direct leg has passed a 32KB bulk check within TTL.
	if cm.bulkProbeGate.Load() && !best.relay.IsValid() && pinned.IsValid() && haveCurrent && !curBulkBlocked {
		if !hostinfo.bulkPassedRecently(best.key(), now, bulkProbeBlockTTL) {
			cm.triggerAsyncBulkProbe(hostinfo, best.key(), now, false)
			cm.l.Info("Path probe holding direct promotion pending 32KB bulk check",
				"vpnAddrs", hostinfo.vpnAddrs,
				"pinnedRelay", pinned,
				"paths", p.describe(),
			)
			return
		}
	}

	reason := pathChoiceReason(p, cur, haveCurrent, curBulkBlocked, migrateOffPrimary, chainToSingle, directReturn && best.rtt+margin >= current.rtt)
	cm.applyPathChoice(hostinfo, best, reason, p.describe(), margin)
}

// liveLegs returns the legs that answered this round at their rolling median RTT.
func liveLegs(hostinfo *HostInfo, p *pathProbeState) []probeLeg {
	var live []probeLeg
	for _, l := range p.legs {
		if !l.got {
			continue
		}
		typ, ok := hostinfo.pathTypical(l.key())
		if !ok {
			continue
		}
		live = append(live, probeLeg{relay: l.relay, chainNext: l.chainNext, uplink: l.uplink, rtt: typ, got: true})
	}
	return live
}

// judgedPathKey returns the path currently in use as the judge compares it:
// the pinned relay (and chain next) if set, otherwise the direct path on the
// tunnel's active uplink.
func judgedPathKey(hostinfo *HostInfo) pathKey {
	if pin := hostinfo.PinnedRelay(); pin.IsValid() {
		return pathKey{relay: pin, chainNext: hostinfo.PinnedChainNext()}
	}
	_, up := hostinfo.GetRemoteVia()
	return pathKey{uplink: up}
}

// pathChoiceReason explains why path selection moved the tunnel.
func pathChoiceReason(p *pathProbeState, cur pathKey, haveCurrent, curBulkBlocked, migrateOffPrimary, chainToSingle, directReturn bool) string {
	switch {
	case curBulkBlocked:
		return "path in use failed 32KB bulk check"
	case migrateOffPrimary:
		return "migrating lighthouse tunnel off primary uplink"
	case chainToSingle:
		return "a chain gives way to a direct or one-hop path"
	case !haveCurrent:
		switch {
		case !cur.relay.IsValid() && p.directLegs() <= 1:
			return "no path was in use"
		case p.carries(cur):
			return "path in use stopped answering"
		default:
			return "path in use is gone"
		}
	case directReturn:
		return "direct path recovered and matches or beats pinned relay"
	default:
		return "faster by more than the margin"
	}
}

// applyPathChoice moves the peer onto best and logs the transition.
// For direct paths, moveToUplink runs before releasing the relay pin so no
// packet escapes through the old uplink in between.
func (cm *connectionManager) applyPathChoice(hostinfo *HostInfo, best probeLeg, reason, paths string, margin time.Duration) {
	pinned := hostinfo.PinnedRelay()
	if best.relay.IsValid() {
		hostinfo.pinPath(best.relay, best.chainNext)
		cm.l.Info("Path probe pinned a faster relay",
			"vpnAddrs", hostinfo.vpnAddrs,
			"relay", best.relay,
			"chainNext", best.chainNext,
			"wasPinned", pinned,
			"reason", reason,
			"paths", paths,
			"margin", margin,
		)
		return
	}
	from, moved := hostinfo.moveToUplink(best.uplink)
	hostinfo.pinRelay(netip.Addr{})
	if pinned.IsValid() {
		hostinfo.probeMu.Lock()
		hostinfo.relayDirectTries = 0
		hostinfo.relayDirectLastAt = time.Time{}
		hostinfo.probeMu.Unlock()
		cm.l.Info("Path probe released the pinned relay",
			"vpnAddrs", hostinfo.vpnAddrs,
			"wasPinned", pinned,
			"reason", reason,
			"paths", paths,
			"margin", margin,
		)
	}
	if moved {
		cm.notifyUplinkMove(hostinfo)
		cm.l.Info("Path probe moved the peer to another uplink",
			"vpnAddrs", hostinfo.vpnAddrs,
			"fromUplink", from,
			"toUplink", best.uplink,
			"reason", reason,
			"paths", paths,
			"margin", margin,
		)
	}
}

// notifyUplinkMove sends an empty TestRequest over the tunnel's new uplink so
// the peer sees our new source address/port and roams to it in 1 RTT even when
// data traffic is unidirectional. An empty payload (not pathProbePayloadLen)
// lets the peer roam on it instead of hitting skipRoam.
func (cm *connectionManager) notifyUplinkMove(hostinfo *HostInfo) {
	if cm.intf == nil || hostinfo.ConnectionState == nil {
		return
	}
	if len(cm.intf.writers) == 0 && len(cm.intf.uplinks) == 0 {
		return
	}
	cm.intf.SendMessageToHostInfo(header.Test, header.TestRequest, hostinfo, []byte{}, make([]byte, 12), make([]byte, mtu))
}

func (cm *connectionManager) tryRehandshake(hostinfo *HostInfo) {
	cs := cm.intf.pki.getCertState()
	curCrt := hostinfo.ConnectionState.myCert
	curCrtVersion := curCrt.Version()
	myCrt := cs.getCertificate(curCrtVersion)
	if myCrt == nil {
		cm.l.Info("Re-handshaking with remote",
			"vpnAddrs", hostinfo.vpnAddrs,
			"version", curCrtVersion,
			"reason", "local certificate removed",
		)
		cm.intf.handshakeManager.StartHandshake(hostinfo.vpnAddrs[0], nil)
		return
	}
	peerCrt := hostinfo.ConnectionState.peerCert
	if peerCrt != nil && curCrtVersion < peerCrt.Certificate.Version() {
		// if our certificate version is less than theirs, and we have a matching version available, rehandshake?
		if cs.getCertificate(peerCrt.Certificate.Version()) != nil {
			cm.l.Info("Re-handshaking with remote",
				"vpnAddrs", hostinfo.vpnAddrs,
				"version", curCrtVersion,
				"peerVersion", peerCrt.Certificate.Version(),
				"reason", "local certificate version lower than peer, attempting to correct",
			)
			cm.intf.handshakeManager.StartHandshake(hostinfo.vpnAddrs[0], func(hh *HandshakeHostInfo) {
				hh.initiatingVersionOverride = peerCrt.Certificate.Version()
			})
			return
		}
	}
	if !bytes.Equal(curCrt.Signature(), myCrt.Signature()) {
		cm.l.Info("Re-handshaking with remote",
			"vpnAddrs", hostinfo.vpnAddrs,
			"reason", "local certificate is not current",
		)

		cm.intf.handshakeManager.StartHandshake(hostinfo.vpnAddrs[0], nil)
		return
	}
	if curCrtVersion < cs.initiatingVersion {
		cm.l.Info("Re-handshaking with remote",
			"vpnAddrs", hostinfo.vpnAddrs,
			"reason", "current cert version < pki.initiatingVersion",
		)

		cm.intf.handshakeManager.StartHandshake(hostinfo.vpnAddrs[0], nil)
		return
	}
	if hostinfo.ConnectionState.messageCounter.Load() >= RehandshakeAfterMessages {
		cm.l.Info("Re-handshaking with remote",
			"vpnAddrs", hostinfo.vpnAddrs,
			"reason", "message counter rehandshake threshold reached",
		)

		cm.intf.handshakeManager.StartHandshake(hostinfo.vpnAddrs[0], nil)
		return
	}

	// Periodic path recheck. Only one end of a pair initiates it (the host with
	// the lower primary VPN address, matching shouldSwapPrimary's tie-break), so
	// both ends do not simultaneously re-handshake into each other.
	if interval := time.Duration(cm.pathRecheckInterval.Load()); interval > 0 {
		since := hostinfo.pathCheckedAt
		elapsed := time.Since(since)
		switch {
		case since.IsZero():
			hostinfo.logger(cm.l).Debug("Path recheck skipped", "reason", "tunnel carries no establish timestamp")
		case elapsed < interval:
			// Not due yet.
		case cm.intf.myVpnAddrs[0].Compare(hostinfo.vpnAddrs[0]) >= 0:
			hostinfo.logger(cm.l).Debug("Path recheck skipped",
				"reason", "peer drives this pair",
				"elapsed", elapsed,
				"mine", cm.intf.myVpnAddrs[0],
				"peer", hostinfo.vpnAddrs[0],
			)
		default:
			var from string
			if pin := hostinfo.PinnedRelay(); pin.IsValid() && hostinfo.relayState.hasRelay(pin) {
				from = "relay via " + pin.String()
			} else if r := hostinfo.GetRemote(); r.IsValid() {
				from = "direct " + r.String()
			} else if relays := hostinfo.relayState.CopyRelayIps(); len(relays) > 0 {
				from = "relay via " + relays[0].String()
			}

			cm.l.Info("Re-handshaking with remote",
				"vpnAddrs", hostinfo.vpnAddrs,
				"reason", "periodic path recheck",
				"interval", interval,
				"currentPath", from,
			)
			cm.intf.handshakeManager.StartHandshake(hostinfo.vpnAddrs[0], func(hh *HandshakeHostInfo) {
				hh.pathRecheck.Store(&from)
			})
			return
		}
	}
}

var directPunchPayload = []byte("PNCH")

func isDirectPunchPayload(b []byte) bool {
	return len(b) == len(directPunchPayload) && bytes.Equal(b, directPunchPayload)
}

const (
	defaultRelayDirectRetryInterval = 3 * time.Minute
	maxRelayDirectRetryBackoff      = 30 * time.Minute
	relayDirectHighPeerJitter       = 45 * time.Second
)

func relayDirectBackoff(base time.Duration, tries uint8) time.Duration {
	var mult time.Duration
	switch tries {
	case 0:
		mult = 1
	case 1:
		mult = 2
	case 2:
		mult = 5
	default:
		mult = 10
	}
	d := base * mult
	if d > maxRelayDirectRetryBackoff {
		return maxRelayDirectRetryBackoff
	}
	return d
}

func hasPublicRemoteList(rem *RemoteList) bool {
	return hasAllowedPublicRemoteList(rem, nil)
}

func hasAllowedPublicRemoteList(rem *RemoteList, ral *RemoteAllowList) bool {
	if rem == nil {
		return false
	}
	for _, ap := range rem.CopyAddrs(nil) {
		a := ap.Addr().Unmap()
		if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		if ral != nil {
			if len(rem.vpnAddrs) > 0 && !ral.AllowAll(rem.vpnAddrs, a) {
				continue
			}
			if len(rem.vpnAddrs) == 0 && !ral.AllowUnknownVpnAddr(a) {
				continue
			}
		}
		return true
	}
	return false
}

func hasPublicRemote(hostinfo *HostInfo) bool {
	if hostinfo == nil {
		return false
	}
	return hasPublicRemoteList(hostinfo.GetRemotes())
}

// remotesForDirectRecovery returns the freshest RemoteList available for
// hostinfo without mutating hostinfo's remotes. When the lighthouse cache holds a
// permitted public underlay address (e.g. learned after a relayed handshake or
// after CloseTunnel), it is preferred over any stale snapshot on hostinfo.
func (f *Interface) remotesForDirectRecovery(hostinfo *HostInfo) *RemoteList {
	if hostinfo == nil {
		return nil
	}
	cur := hostinfo.GetRemotes()
	if f != nil && f.lightHouse != nil && len(hostinfo.vpnAddrs) > 0 {
		ral := f.lightHouse.GetRemoteAllowList()
		if cached := f.lightHouse.QueryCache(hostinfo.vpnAddrs); cached != nil {
			if hasAllowedPublicRemoteList(cached, ral) || cur == nil {
				return cached
			}
		}
	}
	return cur
}

// maybeRetryDirectForRelayOnly attempts to upgrade a relay-only tunnel (no
// direct remote set) back to a direct path with exponential backoff and
// coordinated UDP hole punching. For relay-pinned tunnels whose direct remote
// is still set but every direct probe leg is dead (e.g. a peer's stateful
// firewall blocks a failover WAN IP), it dispatches non-disruptive in-tunnel
// "PNCH" hints over the pinned relay instead of re-handshaking. When
// timers.rehandshake_interval is configured, full periodic re-handshakes
// already handle recovery so this path yields.
func (cm *connectionManager) maybeRetryDirectForRelayOnly(hostinfo *HostInfo, nb, out []byte, now time.Time) {
	if cm.pathRecheckInterval.Load() > 0 {
		return
	}
	base := time.Duration(cm.relayDirectRetryInterval.Load())
	if base <= 0 || hostinfo == nil {
		return
	}
	if hostinfo.GetRemote().IsValid() {
		cm.maybePunchDirectForPinnedRelay(hostinfo, base, nb, out, now)
		return
	}
	if cm.intf == nil || cm.intf.handshakeManager == nil || len(hostinfo.vpnAddrs) == 0 {
		return
	}
	relays := hostinfo.relayState.CopyRelayIps()
	if len(relays) == 0 {
		return
	}
	if cm.intf.handshakeManager.hasPendingVpnAddr(hostinfo.vpnAddrs[0]) {
		return
	}

	rl := cm.intf.remotesForDirectRecovery(hostinfo)
	var ral *RemoteAllowList
	if cm.intf.lightHouse != nil {
		ral = cm.intf.lightHouse.GetRemoteAllowList()
	}
	hasPub := hasAllowedPublicRemoteList(rl, ral)

	hostinfo.probeMu.Lock()
	tries := hostinfo.relayDirectTries
	last := hostinfo.relayDirectLastAt
	pending := hostinfo.relayDirectPendingQuery
	immediate := hostinfo.relayDirectImmediate
	hostinfo.probeMu.Unlock()

	// If a lighthouse query triggered by an earlier pass just brought back a
	// permitted public underlay address, or a local network change just reset
	// recovery backoff, run direct-recovery right away without waiting 3m.
	if !(pending && hasPub) && !immediate {
		anchor := hostinfo.pathCheckedAt
		if last.After(anchor) {
			anchor = last
		}
		if anchor.IsZero() {
			return
		}

		wait := relayDirectBackoff(base, tries)
		if len(cm.intf.myVpnAddrs) > 0 && cm.intf.myVpnAddrs[0].Compare(hostinfo.vpnAddrs[0]) > 0 {
			wait += relayDirectHighPeerJitter
		}
		if now.Sub(anchor) < wait {
			return
		}
	}

	if !hasPub {
		// No public remote is cached yet: either the tunnel formed via relay
		// before a HostQueryReply arrived, or remote_allow_list filtered out the
		// peer's public IPs. Issue a non-disruptive lighthouse query without
		// touching the active tunnel; StartHandshake runs only if a permitted
		// public address appears.
		if cm.intf.lightHouse == nil {
			return
		}
		hostinfo.probeMu.Lock()
		if hostinfo.relayDirectTries < 10 {
			hostinfo.relayDirectTries++
		}
		hostinfo.relayDirectLastAt = now
		hostinfo.relayDirectPendingQuery = true
		hostinfo.relayDirectImmediate = false
		hostinfo.probeMu.Unlock()

		cm.intf.lightHouse.QueryServer(hostinfo.vpnAddrs[0])
		return
	}

	hostinfo.probeMu.Lock()
	if !pending && hostinfo.relayDirectTries < 10 {
		hostinfo.relayDirectTries++
	}
	attempt := hostinfo.relayDirectTries
	if attempt == 0 {
		attempt = 1
	}
	hostinfo.relayDirectLastAt = now
	hostinfo.relayDirectPendingQuery = false
	hostinfo.relayDirectImmediate = false
	hostinfo.probeMu.Unlock()

	var from string
	if pin := hostinfo.PinnedRelay(); pin.IsValid() && hostinfo.relayState.hasRelay(pin) {
		from = "relay via " + pin.String()
	} else {
		from = "relay via " + relays[0].String()
	}

	// Coordinate simultaneous UDP hole punching before the direct-only
	// handshake: ask the peer over the live relayed tunnel to punch our public
	// remotes (opening stateful firewall/NAT conntrack on its side), and punch
	// its public remotes locally. Because the handshake runs directOnly, a fast
	// relay reply cannot short-circuit hole punching and a failed attempt leaves
	// the live relayed tunnel completely undisturbed.
	if hostinfo.ConnectionState != nil && len(nb) > 0 && len(out) > 0 {
		cm.intf.SendMessageToHostInfo(header.Test, header.TestRequest, hostinfo, directPunchPayload, nb, out)
	}
	if cm.punchy != nil {
		cm.punchy.PunchPublicRemotes(rl)
	}

	cm.l.Info("Re-handshaking relay-only tunnel to recover direct path",
		"vpnAddrs", hostinfo.vpnAddrs,
		"attempt", attempt,
		"nextBackoff", relayDirectBackoff(base, attempt),
		"currentPath", from,
	)
	cm.intf.handshakeManager.startHandshakeIfNew(hostinfo.vpnAddrs[0], func(hh *HandshakeHostInfo) {
		hh.directOnly.Store(true)
		hh.pathRecheck.Store(&from)
	})
}

// maybePunchDirectForPinnedRelay sends an in-tunnel "PNCH" hint over a pinned
// relay (with relay_direct_retry_interval backoff) when every measured direct
// leg is dead. Unlike relay-only recovery, it does not start a handshake while
// the live tunnel is up: once the peer refreshes remotes and punches our
// failover WAN IP through its stateful firewall, routine path probes see the
// direct leg recover and migrate via applyPathChoice.
func (cm *connectionManager) maybePunchDirectForPinnedRelay(hostinfo *HostInfo, base time.Duration, nb, out []byte, now time.Time) {
	pinned := hostinfo.PinnedRelay()
	if !pinned.IsValid() || !hostinfo.relayState.hasRelay(pinned) || cm.intf == nil || len(hostinfo.vpnAddrs) == 0 {
		return
	}
	if !hostinfo.allDirectLegsDead() {
		return
	}

	hostinfo.probeMu.Lock()
	tries := hostinfo.relayDirectTries
	last := hostinfo.relayDirectLastAt
	immediate := hostinfo.relayDirectImmediate
	hostinfo.probeMu.Unlock()

	if !immediate {
		anchor := hostinfo.pathCheckedAt
		if last.After(anchor) {
			anchor = last
		}
		if anchor.IsZero() {
			return
		}
		wait := relayDirectBackoff(base, tries)
		if len(cm.intf.myVpnAddrs) > 0 && cm.intf.myVpnAddrs[0].Compare(hostinfo.vpnAddrs[0]) > 0 {
			wait += relayDirectHighPeerJitter
		}
		if now.Sub(anchor) < wait {
			return
		}
	}

	hostinfo.probeMu.Lock()
	if hostinfo.relayDirectTries < 10 {
		hostinfo.relayDirectTries++
	}
	attempt := hostinfo.relayDirectTries
	hostinfo.relayDirectLastAt = now
	hostinfo.relayDirectImmediate = false
	hostinfo.probeMu.Unlock()

	if hostinfo.ConnectionState != nil && len(nb) > 0 && len(out) > 0 {
		cm.intf.SendMessageToHostInfo(header.Test, header.TestRequest, hostinfo, directPunchPayload, nb, out)
	}
	if cm.punchy != nil {
		var ral *RemoteAllowList
		if cm.intf.lightHouse != nil {
			ral = cm.intf.lightHouse.GetRemoteAllowList()
		}
		if rl := cm.intf.remotesForDirectRecovery(hostinfo); hasAllowedPublicRemoteList(rl, ral) {
			cm.punchy.PunchPublicRemotes(rl)
		}
	}

	cm.l.Info("Requesting direct hole punch over pinned relay",
		"vpnAddrs", hostinfo.vpnAddrs,
		"pinnedRelay", pinned,
		"attempt", attempt,
		"nextBackoff", relayDirectBackoff(base, attempt),
	)
}
