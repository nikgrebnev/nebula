package nebula

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
)

// errChainNoPair means a chain link has lost its pair. Such a link cannot be
// resolved by address: the address of a link is the endpoint of the chain, and
// the same address may belong to a plain relay of an unrelated tunnel.
var errChainNoPair = errors.New("chain relay has no live pair")

// forwardTarget finds where a packet that arrived on relay must be sent next.
// The pair is authoritative. The address lookup stays only as a fallback for
// relays created before the pair existed (a config reload swaps code, not
// state), and is never used for a chain link.
func (f *Interface) forwardTarget(hostinfo *HostInfo, relay *Relay) (*HostInfo, *Relay, error) {
	if hi, r, ok := f.hostMap.livePairOf(relay); ok && (r.State == Established || relay.InChain()) {
		// A pair that is not Established yet (a rehandshake is mid-flight)
		// would drop the packet, while the address lookup still finds the
		// Established half on the previous tunnel: e2e
		// TestRehandshakingRelays hangs without this fallback.
		return hi, r, nil
	}
	if relay.InChain() {
		return nil, nil, errChainNoPair
	}
	return f.hostMap.QueryVpnAddrsRelayFor(hostinfo.vpnAddrs, relay.PeerAddr)
}

// livePairOf is pairOf for a packet in flight: the pair must also sit on the
// tunnel that is primary for its peer. A rehandshake swaps the primary
// HostInfo, and a half left on the old tunnel would send into a dead one,
// where the address lookup of lm8 found the new one.
func (hm *HostMap) livePairOf(r *Relay) (*HostInfo, *Relay, bool) {
	hm.RLock()
	defer hm.RUnlock()
	hi, pr, ok := hm.unlockedPairOf(r)
	if !ok {
		return nil, nil, false
	}
	if cur, found := hm.Hosts[hi.vpnAddrs[0]]; !found || cur != hi {
		return nil, nil, false
	}
	return hi, pr, true
}

// logChainNoPair reports a dropped chain packet. It runs per packet, so it is
// Debug only.
func (f *Interface) logChainNoPair(hostinfo *HostInfo, relay *Relay) {
	if f.l.Enabled(context.Background(), slog.LevelDebug) {
		hostinfo.logger(f.l).Debug("Dropping a chain packet: relay has no live pair",
			"relayTo", relay.PeerAddr,
			"relayIndex", relay.LocalIndex,
		)
	}
}

// pairForwardingHalves ties the half I keep on the tunnel to the target with
// the half I keep on the tunnel to the sender, so that data, the response and
// teardown follow the pair and not an address lookup.
func (rm *relayManager) pairForwardingHalves(peer *HostInfo, idxTarget uint32, h *HostInfo, idxFrom uint32) {
	if !rm.hostmap.PairRelays(peer, idxTarget, h, idxFrom) {
		rm.l.Warn("Failed to pair the halves of a forwarding relay",
			"targetIndex", idxTarget,
			"senderIndex", idxFrom,
		)
	}
}

// pairedHalf finds the half of a forwarding relay on the other tunnel for the
// response path: the pair first, then the address lookup of lm8. peerAddr is
// the relay.PeerAddr of the half just established, relayTo the address the
// other half is filed under.
func (rm *relayManager) pairedHalf(relay *Relay, relayTo netip.Addr) (*HostInfo, *Relay, bool) {
	if hi, r, ok := rm.hostmap.livePairOf(relay); ok {
		return hi, r, true
	}
	if relay.InChain() {
		rm.l.Error("Chain relay has no live pair", "relayIndex", relay.LocalIndex)
		return nil, nil, false
	}
	hi := rm.hostmap.QueryVpnAddr(relay.PeerAddr)
	if hi == nil {
		rm.l.Error("Can't find a HostInfo for peer", "relayTo", relay.PeerAddr)
		return nil, nil, false
	}
	r, ok := hi.relayState.QueryRelayForByIp(relayTo)
	if !ok {
		rm.l.Error("peerRelay does not have Relay state for relayTo", "relayTo", hi.vpnAddrs[0])
		return nil, nil, false
	}
	return hi, r, true
}

// clearPairedHalf makes the other half of a removed relay forget it. The
// check on PairIdx keeps a half that was re-paired with someone else alone.
func (hm *HostMap) clearPairedHalf(r *Relay) {
	if r == nil || !r.HasPair {
		return
	}
	hm.RLock()
	hi, ok := hm.Relays[r.PairIdx]
	hm.RUnlock()
	if !ok {
		return
	}
	hi.relayState.clearPairIf(r.PairIdx, r.LocalIndex)
}

// clearPairIf drops the pair of localIdx only while it still points at
// wasPeer.
func (rs *RelayState) clearPairIf(localIdx, wasPeer uint32) {
	rs.Lock()
	defer rs.Unlock()
	r, ok := rs.relayForByIdx[localIdx]
	if !ok || !r.HasPair || r.PairIdx != wasPeer {
		return
	}
	c := *r
	c.PairIdx, c.HasPair = 0, false
	rs.store(&c)
}

// unlockedDisestablishPairHalf marks the half paired with r as Disestablished.
// The caller holds hm.Lock, so QueryRelayIndex (an RLock) would deadlock: read
// hm.Relays directly. It reports whether a pair was found; a link of a chain
// never falls back to the address.
func (hm *HostMap) unlockedDisestablishPairHalf(r *Relay) (handled bool) {
	if hi, pr, ok := hm.unlockedPairOf(r); ok {
		hi.relayState.UpdateRelayForByIdxState(pr.LocalIndex, Disestablished)
		return true
	}
	return r.InChain()
}

// repairForwardingPair is repairMigratedPair for forwarding halves only: a
// terminal half has no pair.
func (cm *connectionManager) repairForwardingPair(old *Relay, newhostinfo *HostInfo, newIdx uint32) {
	if old.Type == ForwardingType {
		cm.repairMigratedPair(old, newhostinfo, newIdx)
	}
}

// repairMigratedPair points the other half of old at the copy of old that now
// lives on a new tunnel. Without it the other half would keep sending to an
// index of the tunnel that is going away. An old half whose pair is already
// dead has nothing to repair.
func (cm *connectionManager) repairMigratedPair(old *Relay, newhostinfo *HostInfo, newIdx uint32) {
	other, otherRelay, ok := cm.hostMap.pairOf(old)
	if !ok || otherRelay.PairIdx == newIdx {
		return
	}
	cm.hostMap.PairRelays(newhostinfo, newIdx, other, otherRelay.LocalIndex)
}
