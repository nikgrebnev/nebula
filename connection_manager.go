package nebula

import (
	"bytes"
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/netip"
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
)

type connectionManager struct {
	// relayUsed holds which relay localIndexs are in use
	relayUsed     map[uint32]struct{}
	relayUsedLock *sync.RWMutex

	// sendControl replaces the tunnel send of a migration request in tests.
	sendControl func(hi *HostInfo, msg []byte)

	hostMap      *HostMap
	trafficTimer *LockingTimerWheel[uint32]
	intf         *Interface
	punchy       *Punchy

	// linkReporter may be nil (tests, configTest); Nudge tolerates that.
	linkReporter *linkReporter

	// Configuration settings
	checkInterval           time.Duration
	pendingDeletionInterval time.Duration
	inactivityTimeout       atomic.Int64
	dropInactive            atomic.Bool
	// pathRecheckInterval, when non-zero, makes an established primary tunnel
	// re-run the handshake on that schedule so a better remote can win again.
	// Zero (the default) keeps the existing behaviour: the remote chosen at
	// handshake time is kept until the tunnel dies.
	pathRecheckInterval atomic.Int64

	// pathProbeInterval, when non-zero, measures every path to a peer — the
	// direct remote and each relay — and pins the one that answers fastest.
	// Zero (the default) keeps the existing behaviour: whatever the handshake
	// race produced is used until the tunnel dies.
	pathProbeInterval atomic.Int64
	// pathProbeMargin is how much faster a relay must be before traffic is
	// moved onto it, so a pair of near-equal paths is not swapped back and
	// forth on measurement noise.
	pathProbeMargin atomic.Int64

	// pathProbeSpread is how far behind the fastest path another path may
	// sit and still count as equally good, in percent. Zero keeps the old
	// behaviour of always pinning the single fastest path.
	pathProbeSpread atomic.Int64
	// probeRound numbers rounds so a late reply from a previous one is ignored.
	probeRound atomic.Uint64

	l *slog.Logger
}

func newConnectionManagerFromConfig(l *slog.Logger, c *config.C, hm *HostMap, p *Punchy) *connectionManager {
	cm := &connectionManager{
		hostMap:       hm,
		l:             l,
		punchy:        p,
		relayUsed:     make(map[uint32]struct{}),
		relayUsedLock: &sync.RWMutex{},
	}

	cm.reload(c, true)
	c.RegisterReloadCallback(func(c *config.C) {
		cm.reload(c, false)
	})

	return cm
}

func (cm *connectionManager) reload(c *config.C, initial bool) {
	if initial {
		cm.checkInterval = time.Duration(c.GetInt("timers.connection_alive_interval", 5)) * time.Second
		cm.pendingDeletionInterval = time.Duration(c.GetInt("timers.pending_deletion_interval", 10)) * time.Second

		// We want at least a minimum resolution of 500ms per tick so that we can hit these intervals
		// pretty close to their configured duration.
		// The inactivity duration is checked each time a hostinfo ticks through so we don't need the wheel to contain it.
		minDuration := min(time.Millisecond*500, cm.checkInterval, cm.pendingDeletionInterval)
		maxDuration := max(cm.checkInterval, cm.pendingDeletionInterval)
		cm.trafficTimer = NewLockingTimerWheel[uint32](minDuration, maxDuration)
	}

	if initial || c.HasChanged("timers.rehandshake_interval") {
		old := time.Duration(cm.pathRecheckInterval.Load())
		cm.pathRecheckInterval.Store((int64)(c.GetDuration("timers.rehandshake_interval", 0)))
		if initial {
			cm.l.Info("Path recheck configured",
				"interval", time.Duration(cm.pathRecheckInterval.Load()),
			)
		}
		if !initial {
			cm.l.Info("Path recheck interval has changed",
				"oldDuration", old,
				"newDuration", time.Duration(cm.pathRecheckInterval.Load()),
			)
		}
	}

	if initial || c.HasChanged("timers.path_probe_interval") || c.HasChanged("timers.path_probe_margin") ||
		c.HasChanged("timers.path_probe_spread") {
		old := time.Duration(cm.pathProbeInterval.Load())
		cm.pathProbeInterval.Store((int64)(c.GetDuration("timers.path_probe_interval", 0)))
		cm.pathProbeMargin.Store((int64)(c.GetDuration("timers.path_probe_margin", 10*time.Millisecond)))
		cm.pathProbeSpread.Store((int64)(c.GetInt("timers.path_probe_spread", 0)))
		if initial {
			cm.l.Info("Path probe configured",
				"interval", time.Duration(cm.pathProbeInterval.Load()),
				"margin", time.Duration(cm.pathProbeMargin.Load()),
				"spread", cm.pathProbeSpread.Load(),
			)
		} else {
			cm.l.Info("Path probe interval has changed",
				"oldDuration", old,
				"newDuration", time.Duration(cm.pathProbeInterval.Load()),
				"margin", time.Duration(cm.pathProbeMargin.Load()),
				"spread", cm.pathProbeSpread.Load(),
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

func (cm *connectionManager) Start(ctx context.Context) {
	clockSource := time.NewTicker(cm.trafficTimer.t.tickDuration)
	defer clockSource.Stop()

	p := []byte("")
	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)

	for {
		select {
		case <-ctx.Done():
			return

		case now := <-clockSource.C:
			cm.trafficTimer.Advance(now)
			for {
				localIndex, has := cm.trafficTimer.Purge()
				if !has {
					break
				}

				cm.doTrafficCheck(localIndex, p, nb, out, now)
			}
		}
	}
}

func (cm *connectionManager) doTrafficCheck(localIndex uint32, p, nb, out []byte, now time.Time) {
	decision, hostinfo, primary := cm.makeTrafficDecision(localIndex, now)

	switch decision {
	case deleteTunnel:
		if cm.hostMap.DeleteHostInfo(hostinfo) {
			// Only clearing the lighthouse cache if this is the last hostinfo for this vpn ip in the hostmap
			cm.intf.lightHouse.DeleteVpnAddrs(hostinfo.vpnAddrs)
		}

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
	}

	// Probing is unilateral: it only decides which way we send. Both ends may
	// run it, and on an asymmetric network they should — the fast direction is
	// not always the same one.
	switch decision {
	case doNothing, sendTestPacket, tryRehandshake:
		if hostinfo != nil {
			cm.maybePathProbe(hostinfo, nb, out, now, decision == sendTestPacket)
		}
	}

	cm.resetRelayTrafficCheck(hostinfo)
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

// migrateRelay moves one relay record of the old tunnel to the new one: a
// plain lm8 relay, the far half of a chain (a plain request to B), or the
// terminal record of an endpoint that ordered a chain.
func (cm *connectionManager) migrateRelay(r *Relay, newhostinfo *HostInfo) {
	chainNext, ok := cm.migratedChainNext(r, newhostinfo)
	if !ok {
		return
	}
	existing, found := newhostinfo.relayState.QueryRelayForByIp(r.PeerAddr)
	var index uint32
	if found {
		if existing.Chain != r.Chain {
			// The slot on the new tunnel belongs to another chain, or to a
			// plain relay where a chain half stood: leave it alone.
			return
		}
		index = existing.LocalIndex
		cm.repairForwardingPair(r, newhostinfo, index)
		if existing.State != Requested {
			// This relay already exists in newhostinfo; only its pair may need repair.
			return
		}
		// The relay exists in a Requested state; re-send the request
	} else {
		var ok bool
		if index, ok = cm.addMigratedRelay(r, newhostinfo, chainNext); !ok {
			return
		}
	}
	relayFrom, relayTo := cm.migratedEnds(r, newhostinfo)
	cm.sendMigrationRequest(newhostinfo, index, relayFrom, relayTo, chainNext, 0)
}

// addMigratedRelay creates the record on the new tunnel for a relay that was
// in use, and reports whether the request has to go out.
func (cm *connectionManager) addMigratedRelay(r *Relay, newhostinfo *HostInfo, chainNext netip.Addr) (uint32, bool) {
	if !cm.relayWasUsed(r) {
		// The relay hasn't been used; don't migrate it.
		return 0, false
	}
	// The relay doesn't exist at all; create some relay state and send the request.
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

// relayWasUsed says whether traffic crossed the relay since the last check.
// A chain half also counts when the other half of its pair was used: the
// traffic of one direction may enter on one half and leave on the other.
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

// migratedChainNext is what the re-sent request of a terminal record carries.
// An order for a chain is renewed only while our own detours still list that
// chain; otherwise nothing is sent and the next probe round decides again.
func (cm *connectionManager) migratedChainNext(r *Relay, newhostinfo *HostInfo) (netip.Addr, bool) {
	if r.Type != TerminalType || !r.ChainNext.IsValid() {
		return netip.Addr{}, true
	}
	if cm.intf.lightHouse == nil || !cm.intf.lightHouse.chainListed(r.PeerAddr, newhostinfo.vpnAddrs[0], r.ChainNext, time.Now()) {
		return netip.Addr{}, false
	}
	return r.ChainNext, true
}

// migratedEnds names the ends of the request that re-creates r on the new
// tunnel: a terminal record asks from me to the peer, a forwarding one asks
// for the peer to reach the host on the new tunnel.
func (cm *connectionManager) migratedEnds(r *Relay, newhostinfo *HostInfo) (from, to netip.Addr) {
	switch r.Type {
	case TerminalType:
		return cm.intf.myVpnAddrs[0], r.PeerAddr
	case ForwardingType:
		return r.PeerAddr, newhostinfo.vpnAddrs[0]
	default:
		// should never happen
		panic(fmt.Sprintf("Migrating unknown relay type: %v", r.Type))
	}
}

// sendMigrationRequest re-sends a CreateRelayRequest on the new tunnel.
// transits is 1 for the hop of a chain that crossed a relay already.
func (cm *connectionManager) sendMigrationRequest(newhostinfo *HostInfo, index uint32, relayFrom, relayTo, chainNext netip.Addr, transits uint32) {
	req, err := buildRelayRequest(newhostinfo.GetCert().Certificate.Version(), index, relayFrom, relayTo, chainNext)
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

		cm.trafficTimer.Add(hostinfo.localIndexId, cm.checkInterval)

		if !outTraffic {
			// Send a punch packet to keep the NAT state alive
			cm.punchy.SendPunch(hostinfo)
		}

		return decision, hostinfo, primary
	}

	if hostinfo.isPendingDeletion() {
		// We have already sent a test packet and nothing was returned, this hostinfo is dead
		hostinfo.logger(cm.l).Info("Tunnel status",
			"tunnelCheck", m{"state": "dead", "method": "active"},
		)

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
			// Just maintain NAT state if configured to do so.
			cm.punchy.SendPunch(hostinfo)
			cm.trafficTimer.Add(hostinfo.localIndexId, cm.checkInterval)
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
	cm.trafficTimer.Add(hostinfo.localIndexId, cm.pendingDeletionInterval)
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
		// The measured path preference belongs to the peer, so it follows the
		// primary the same way relays do. The tunnel being promoted got the pin
		// when it was built, but the old primary may have moved since; without
		// this the promotion silently reverts that decision until the next
		// round measures it again.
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

// maybePathProbe judges a finished probe round, or opens a new one when the
// interval has come round again. silent says the tunnel heard nothing since
// the last check, see takeSilentPathProbe.
func (cm *connectionManager) maybePathProbe(hostinfo *HostInfo, nb, out []byte, now time.Time, silent bool) {
	interval := time.Duration(cm.pathProbeInterval.Load())
	if interval <= 0 || hostinfo.ConnectionState == nil {
		return
	}

	if cm.judgeInFlightProbe(hostinfo, now, silent) {
		return
	}

	cm.mapEarlyWarning(hostinfo, now)
	if !hostinfo.probeDue(now, interval) {
		return
	}

	round := cm.probeRound.Add(1)
	relays := cm.probeCandidates(hostinfo, now)
	legs := hostinfo.startPathProbeChains(round, now, relays, cm.chainLegs(hostinfo, relays), len(cm.intf.uplinks))
	if len(legs) == 0 {
		// No path at all is the case chains exist for.
		hostinfo.wantChain.Store(true)
		// Say why nothing was measured. Silence here is indistinguishable from
		// a broken feature, which cost real time to work out once already.
		cm.l.Debug("Path probe skipped",
			"vpnAddrs", hostinfo.vpnAddrs,
			"reason", "no path",
			"haveDirectRemote", hostinfo.GetRemote().IsValid(),
			"relays", relays,
		)
		return
	}
	cm.l.Debug("Path probe sent",
		"vpnAddrs", hostinfo.vpnAddrs,
		"round", round,
		"legs", len(legs),
	)
	cm.sendPathProbeLegs(hostinfo, round, legs, nb, out)
}

// judgeInFlightProbe judges a round still in flight and reports whether it
// did. A round is judged before another is opened, so the two never overlap
// and a reply can always be attributed.
func (cm *connectionManager) judgeInFlightProbe(hostinfo *HostInfo, now time.Time, silent bool) bool {
	p := hostinfo.takePathProbe(now)
	if p == nil && silent {
		p = hostinfo.takeSilentPathProbe()
	}
	if p == nil {
		return false
	}
	cm.judgePathProbe(hostinfo, p)
	return true
}

// sendPathProbeLegs sends one TestRequest per leg of a round.
func (cm *connectionManager) sendPathProbeLegs(hostinfo *HostInfo, round uint64, legs []probeLeg, nb, out []byte) {
	for i, l := range legs {
		payload := pathProbePayload(round, i)
		remote, via := remoteVia{}, l.relay
		if !l.relay.IsValid() {
			// Naming the remote explicitly keeps this leg direct even when a pin
			// from an earlier round is in force, and sends it from the leg's
			// own uplink whichever one the tunnel is on.
			remote = remoteVia{addr: hostinfo.GetRemote(), uplink: l.uplink}
		}
		cm.intf.sendNoMetricsVia(header.Test, header.TestRequest, hostinfo.ConnectionState,
			hostinfo, remote, via, payload, nb, out, 0)
	}
}

// probeCandidates lists the relays that could carry this peer's traffic right
// now: the ones this tunnel already uses, plus every relay we are configured to
// use that holds an established relay for this peer.
//
// The configured ones matter because relayState only remembers how the tunnel
// came up. A tunnel that handshook directly carries an empty relay list even
// when relays answered during that same handshake, so without this the
// comparison would never have a second path to make.
//
// A relay that qualifies is recorded on the peer as well. That is true — the
// peer is reachable through it — and it is what lets a pin take effect and a
// failover find the relay later.
func (cm *connectionManager) probeCandidates(hostinfo *HostInfo, now time.Time) []netip.Addr {
	var out []netip.Addr
	seen := make(map[netip.Addr]struct{})

	// add records a qualifying relay on the peer's relayState, so a pin and a
	// switch (block 2) find it later exactly as they find a relay of our own.
	// Map relays go through here too, never around it: that is what checks
	// that an established relay for this peer exists.
	add := func(r netip.Addr) {
		if !r.IsValid() || r == hostinfo.vpnAddrs[0] {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		if _, _, err := cm.intf.hostMap.QueryVpnAddrsRelayFor(hostinfo.vpnAddrs, r); err != nil {
			// No established relay for this peer through that host, so there is
			// nothing to measure this round. Ask for one, so the path can be
			// measured next time: without this a relay that drops out never
			// comes back into the comparison and the best path is lost for good.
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
	for _, r := range cm.mapCandidates(hostinfo, now) {
		add(r)
	}
	for _, r := range cm.chainCandidates(hostinfo, now) {
		add(r)
	}
	return out
}

// chainCandidates orders chains to this peer when the last round found no
// path that answers, and returns the first relays of the chains that are
// already established. The order is repeated every round until it is
// answered, as askForRelay does for a one-hop relay.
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

// chainLegs names, for each relay of the round, the second relay when the
// relay record kept for this peer is a chain.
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

// maxMapRelays bounds the map relays added to one probe round. The
// detour computation keeps at most three per target (047); a round with
// more legs costs more and decides no better.
const maxMapRelays = 3

// mapCandidates lists the relays our link map offers for this peer, when
// relay.use_map is on. The map only proposes; the probe measures and decides.
// A relay we have no tunnel to yet gets one opened here.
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

// mapEarlyWarning compares our detours with the relay this peer is pinned to
// and, when the map says that relay got worse, asks for the probe now instead
// of at its scheduled time. The map only wakes the probe; the probe decides.
func (cm *connectionManager) mapEarlyWarning(hostinfo *HostInfo, now time.Time) {
	rm, lh := cm.intf.relayManager, cm.intf.lightHouse
	if rm == nil || !rm.GetUseMap() || lh == nil {
		return
	}
	pinned := hostinfo.PinnedRelay()
	if !pinned.IsValid() {
		return
	}
	cost, listed, any := lh.detourCost(hostinfo.vpnAddrs[0], pinned, now)
	o := mapObs{pinned: pinned, cost: cost, listed: listed, any: any}
	if hostinfo.noteMap(o, now) {
		cm.l.Info("Map detours changed for the pinned relay, probing early",
			"vpnAddrs", hostinfo.vpnAddrs, "relay", pinned, "listed", listed, "costUs", cost)
	}
}

// reachMapRelay opens a tunnel to a map relay we have never talked to.
// askForRelay needs that tunnel and gives up without it, so without this
// a detour through a stranger would never be measured. The handshake is
// asynchronous: the relay joins the probe on a later round.
func (cm *connectionManager) reachMapRelay(relay netip.Addr) {
	if cm.intf.hostMap.QueryVpnAddr(relay) != nil {
		return
	}
	cm.intf.Handshake(relay)
}

// askForRelay rebuilds a relay this peer used to be reachable through, so it can
// be measured again. requestRelay decides what that means: a first request when
// there is no relay state, or the same request sent again when an earlier one
// went unanswered. Re-sending matters here - a lost request would otherwise
// leave the relay Requested for good, and with probing alone nothing else would
// ever ask again.
func (cm *connectionManager) askForRelay(hostinfo *HostInfo, relay netip.Addr) {
	if cm.intf.relayManager == nil || !cm.intf.relayManager.GetUseRelays() {
		return
	}
	relayHostInfo := cm.intf.hostMap.QueryVpnAddr(relay)
	if relayHostInfo == nil || !relayHostInfo.GetRemote().IsValid() {
		// No tunnel to the relay itself; nothing to ask over.
		return
	}
	cm.l.Debug("Path probe is rebuilding a relay so the path can be measured again",
		"vpnAddrs", hostinfo.vpnAddrs,
		"relay", relay,
	)
	cm.intf.relayManager.requestRelay(cm.intf, hostinfo.logger(cm.l), slog.LevelDebug,
		relayHostInfo, hostinfo.vpnAddrs[0])
}

// pairSeed is a stable number for this pair of nodes, used to spread equally
// good paths. It must depend on BOTH ends: seeding from the peer alone would
// make every node pick the same relay for that peer, which is the concentration
// this is meant to undo.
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

// probeInterval is the path probe interval, 0 when probing is off.
func (cm *connectionManager) probeInterval() time.Duration {
	return time.Duration(cm.pathProbeInterval.Load())
}

// judgePathProbe acts on a finished round and says in the log what it saw, so a
// tunnel sitting on a slow path is visible there and not only in round trip
// time.
func (cm *connectionManager) judgePathProbe(hostinfo *HostInfo, p *pathProbeState) {
	margin := time.Duration(cm.pathProbeMargin.Load())
	pinned := hostinfo.PinnedRelay()

	// File this round under each path and decide on what the paths USUALLY cost,
	// not on this one sample. A single sample decides badly on an unstable link:
	// overnight, four peers reached over a degraded uplink moved back and forth
	// all night while peers over a healthy link never moved at all.
	// Before the measureOnly return: a lone path is a link on the map too.
	if hostinfo.notePathRound(p) {
		cm.linkReporter.Nudge()
	}

	if p.measureOnly {
		// A lone path that stayed silent is a reason to look for a chain.
		hostinfo.wantChain.Store(!p.legs[0].got)
		// One path offers no choice: the round exists to feed the link map.
		// Judging it would only ever confirm the path or log silence as news.
		if cm.l.Enabled(context.Background(), slog.LevelDebug) {
			cm.l.Debug("Path probe measured the only path",
				"vpnAddrs", hostinfo.vpnAddrs,
				"paths", p.describe(),
			)
		}
		return
	}

	live := liveLegs(hostinfo, p)

	// Among paths that measure the same, spread the load instead of piling every
	// pair onto the single fastest relay. See chooseLeg for why.
	best, haveBest := chooseLeg(live, int(cm.pathProbeSpread.Load()), cm.pairSeed(hostinfo))

	// Chains are the last resort: ask for them while nothing live remains
	// that is not a chain, and stop asking once a round chose a path.
	hostinfo.wantChain.Store(!haveBest)

	if !haveBest {
		// Silence is not evidence that the path in use is bad, so nothing moves.
		cm.l.Info("Path probe got no replies",
			"vpnAddrs", hostinfo.vpnAddrs,
			"paths", p.describe(),
		)
		return
	}

	// Compare against the path actually in use, not against the direct one. A
	// margin that only guards direct-against-relay leaves relay-against-relay
	// unguarded, and two relays within noise of each other then swap every
	// round. Measured: one peer went .1 -> .2 -> .1 in forty minutes because the
	// two relays sat 10ms apart, exactly the margin. Two uplinks are guarded the
	// same way (plan-mesh Р23).
	// The path in use is judged on this round for silence — a path that just
	// went quiet must hand over now, not in three rounds — but on its typical
	// cost when it is answering.
	cur := judgedPathKey(hostinfo)
	current, haveCurrent := p.leg(cur)
	if haveCurrent {
		if typ, ok := hostinfo.pathTypical(current.key()); ok {
			current.rtt = typ
		}
	}
	chainToSingle := haveCurrent && current.isChain() && !best.isChain()
	if (haveCurrent && !chainToSingle && best.rtt+margin >= current.rtt) || best.matches(cur) {
		cm.l.Debug("Path probe kept the same path",
			"vpnAddrs", hostinfo.vpnAddrs,
			"paths", p.describe(),
			"pinnedRelay", pinned,
			"margin", margin,
		)
		return
	}

	reason := pathChoiceReason(p, cur, haveCurrent, chainToSingle)
	cm.applyPathChoice(hostinfo, best, reason, p.describe(), margin)
}

// liveLegs is what the judge may choose from: the legs that answered this
// round, each at its typical cost over recent rounds.
func liveLegs(hostinfo *HostInfo, p *pathProbeState) []probeLeg {
	var live []probeLeg
	for _, l := range p.legs {
		// A path has to be alive NOW to be chosen. Looking back over rounds is
		// what stops a single swing from moving traffic, but the remembered
		// numbers must never resurrect a path that just went silent: seen in the
		// field, a peer was moved onto a direct path that had not answered at
		// all, because its median from earlier rounds still looked good.
		if !l.got {
			continue
		}
		typ, ok := hostinfo.pathTypical(l.key())
		if !ok {
			continue
		}
		live = append(live, probeLeg{relay: l.relay, chainNext: l.chainNext, uplink: l.uplink, rtt: typ, got: true})
	}
	return dropChainsWhenSingleHop(live)
}

// judgedPathKey names the path in use as the judge compares it: the pinned
// relay, otherwise the direct path on the tunnel's uplink. It is
// currentPathKey without the fallback to the first relay of a relay-only
// peer: for the judge such a peer has no path in use yet, so the chosen relay
// gets pinned, as it was before uplinks.
func judgedPathKey(hostinfo *HostInfo) pathKey {
	if pin := hostinfo.PinnedRelay(); pin.IsValid() {
		return pathKey{relay: pin}
	}
	_, up := hostinfo.GetRemoteVia()
	return pathKey{uplink: up}
}

// pathChoiceReason says why the tunnel moves. Three different things can move
// a tunnel, and flattening them into one line makes the log useless for
// telling a healthy network from a sick one.
func pathChoiceReason(p *pathProbeState, cur pathKey, haveCurrent, chainToSingle bool) string {
	switch {
	case chainToSingle:
		return "a chain gives way to a direct or one-hop path"
	case haveCurrent:
		return "faster by more than the margin"
	case !cur.relay.IsValid() && p.directLegs() <= 1:
		// First decision for this peer. Not a failover. With one direct leg
		// this is what it always said, even when that leg was silent; with
		// several uplinks the direct path in use is a real path that can stop.
		return "no path was in use"
	case p.carries(cur):
		// The path was measured this round and did not answer.
		return "path in use stopped answering"
	default:
		// The path was not even a candidate any more: the relay tunnel it
		// rode on is gone. Seen in the field the moment a relay was cut, and
		// calling it "no path was in use" was plainly wrong - there was one.
		return "path in use is gone"
	}
}

// applyPathChoice moves the peer onto the chosen path and says so in the log.
// A relay or chain is a pin; a direct path drops the pin and, when the probe
// chose another uplink, moves the tunnel's send socket to it.
func (cm *connectionManager) applyPathChoice(hostinfo *HostInfo, best probeLeg, reason, paths string, margin time.Duration) {
	pinned := hostinfo.PinnedRelay()
	hostinfo.pinPath(best.relay, best.chainNext)
	if best.relay.IsValid() {
		cm.l.Info("Path probe pinned a faster relay",
			"vpnAddrs", hostinfo.vpnAddrs,
			"relay", best.relay,
			"wasPinned", pinned,
			"reason", reason,
			"paths", paths,
			"margin", margin,
		)
		return
	}
	if pinned.IsValid() {
		cm.l.Info("Path probe released the pinned relay",
			"vpnAddrs", hostinfo.vpnAddrs,
			"wasPinned", pinned,
			"reason", reason,
			"paths", paths,
			"margin", margin,
		)
	}
	if from, moved := hostinfo.moveToUplink(best.uplink); moved {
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

	// Periodic path recheck. Only one end of a pair drives it, chosen the same
	// way shouldSwapPrimary breaks its tie: the node with the lower vpn addr.
	// Otherwise both ends re-handshake into each other.
	// The handshake fans out to every known remote and
	// the first reply wins, so simply re-running it lets a better path take
	// over. Without this the remote picked at handshake time is kept forever:
	// a tunnel that fell back to a relay stays there long after the direct
	// path came back, and from the outside it still looks "up".
	if interval := time.Duration(cm.pathRecheckInterval.Load()); interval > 0 {
		since := hostinfo.pathCheckedAt
		// One clock reading decides the whole thing and is also what gets
		// logged. Reading the clock again per branch lets a tunnel fall between
		// two of them on the same pass, and reports an elapsed time that is not
		// the one the decision was made on.
		elapsed := time.Since(since)
		switch {
		case since.IsZero():
			hostinfo.logger(cm.l).Debug("Path recheck skipped", "reason", "tunnel carries no establish stamp")
		case elapsed < interval:
			// not due yet, nothing to say
		case cm.intf.myVpnAddrs[0].Compare(hostinfo.vpnAddrs[0]) >= 0:
			hostinfo.logger(cm.l).Debug("Path recheck skipped", "reason", "peer drives this pair",
				"elapsed", elapsed, "mine", cm.intf.myVpnAddrs[0], "peer", hostinfo.vpnAddrs[0])
		default:
			// Describe the path traffic takes now, so the outcome can be
			// compared against it. A valid remote means the data plane is going
			// direct even if the last handshake arrived through a relay.
			var from string
			if pin := hostinfo.PinnedRelay(); pin.IsValid() && hostinfo.relayState.hasRelay(pin) {
				// Path probing put traffic on this relay, so that is the path in
				// use whatever hostinfo.remote says.
				from = "relay via " + pin.String()
			} else if r := hostinfo.GetRemote(); r.IsValid() {
				from = "direct " + r.String()
			} else if relays := hostinfo.relayState.CopyRelayIps(); len(relays) > 0 {
				// A relayed tunnel carries no remote of its own; name the relay
				// we are reaching this peer through. Same wording as the outcome
				// uses, otherwise an unchanged path reads as a switch.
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
