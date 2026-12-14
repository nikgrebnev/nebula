package nebula

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
)

// errChainNoPair indicates a 2-hop chain link has lost its paired half. Chain
// links cannot fall back to address lookup because the link's PeerAddr names
// an endpoint rather than an adjacent tunnel, and an unrelated single-hop relay
// may share that address.
var errChainNoPair = errors.New("chain relay has no live pair")

// forwardTarget finds the outgoing tunnel and relay record for a packet
// arriving on forwarding relay. The pair link is authoritative; address lookup
// remains only as a fallback for unpaired single-hop relays (never for chains).
func (f *Interface) forwardTarget(hostinfo *HostInfo, relay *Relay) (*HostInfo, *Relay, error) {
	if hi, r, ok := f.hostMap.livePairOf(relay); ok && (r.State == Established || relay.InChain()) {
		// If a single-hop pair is temporarily non-Established mid-rehandshake,
		// fall back to the Established half on the previous tunnel so traffic
		// continues seamlessly during TestRehandshakingRelays.
		return hi, r, nil
	}
	if relay.InChain() {
		return nil, nil, errChainNoPair
	}
	return f.hostMap.QueryVpnAddrsForwardingFor(hostinfo.vpnAddrs, relay.PeerAddr)
}

// livePairOf resolves the partner half of r for a packet in flight. It follows
// a rehandshake onto the replacement primary tunnel once its relay half is
// Established, and continues using the previous tunnel while it remains alive
// in Indexes and not pending deletion so active chain traffic is not dropped
// before migrateRelayUsed runs.
func (hm *HostMap) livePairOf(r *Relay) (*HostInfo, *Relay, bool) {
	hm.RLock()
	defer hm.RUnlock()
	hi, pr, ok := hm.unlockedPairOf(r)
	if !ok {
		return nil, nil, false
	}
	cur, found := hm.Hosts[hi.vpnAddrs[0]]
	if !found {
		return nil, nil, false
	}
	if cur == hi {
		return hi, pr, true
	}
	if nr, ok := migratedHalfOn(cur, pr); ok {
		return cur, nr, true
	}
	if hi.localIndexId != 0 && hm.Indexes[hi.localIndexId] == hi && !hi.isPendingDeletion() {
		return hi, pr, true
	}
	return nil, nil, false
}

// migratedHalfOn looks for an Established replacement of pr on cur after a
// rehandshake promoted cur as the primary tunnel for the same peer.
func migratedHalfOn(cur *HostInfo, pr *Relay) (*Relay, bool) {
	if pr.ChainLink {
		nr, ok := cur.relayState.QueryChainRelay(pr.Chain)
		return nr, ok && nr.State == Established
	}
	nr, ok := cur.relayState.QueryForwardingByIp(pr.PeerAddr)
	if !ok || nr.State != Established {
		return nil, false
	}
	if pr.InChain() && nr.Chain != pr.Chain {
		return nil, false
	}
	return nr, true
}

func (f *Interface) logChainNoPair(hostinfo *HostInfo, relay *Relay) {
	if f.l.Enabled(context.Background(), slog.LevelDebug) {
		hostinfo.logger(f.l).Debug("Dropping a chain packet: relay has no live pair",
			"relayTo", relay.PeerAddr,
			"relayIndex", relay.LocalIndex,
		)
	}
}

// pairForwardingHalves links the forwarding half on the target tunnel with the
// forwarding half on the sender tunnel so forwarding, responses, and teardown
// follow the explicit pair rather than address lookups.
func (rm *relayManager) pairForwardingHalves(peer *HostInfo, idxTarget uint32, h *HostInfo, idxFrom uint32) {
	if !rm.hostmap.PairRelays(peer, idxTarget, h, idxFrom) {
		rm.l.Warn("Failed to pair the halves of a forwarding relay",
			"targetIndex", idxTarget,
			"senderIndex", idxFrom,
		)
	}
}

// pairedHalf resolves the partner forwarding half on the opposite tunnel when
// propagating a CreateRelayResponse.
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
	r, ok := hi.relayState.QueryForwardingByIp(relayTo)
	if !ok {
		rm.l.Error("peerRelay does not have Relay state for relayTo", "relayTo", hi.vpnAddrs[0])
		return nil, nil, false
	}
	return hi, r, true
}

// clearPairedHalf clears the reverse pair pointer on r's partner when r is removed.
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

// unlockedDisestablishPairHalf marks r's partner half Disestablished while the
// caller holds hm.Lock. Returns true if handled via pair or if r is in a chain
// (chain links never fall back to address lookup).
func (hm *HostMap) unlockedDisestablishPairHalf(r *Relay) (handled bool) {
	if hi, pr, ok := hm.unlockedPairOf(r); ok {
		hi.relayState.UpdateRelayForByIdxState(pr.LocalIndex, Disestablished)
		return true
	}
	return r.InChain()
}

func (cm *connectionManager) repairForwardingPair(old *Relay, newhostinfo *HostInfo, newIdx uint32) {
	if old.Type == ForwardingType {
		cm.repairMigratedPair(old, newhostinfo, newIdx)
	}
}

// repairMigratedPair updates the partner half of old to point at the migrated
// copy installed at newIdx on newhostinfo.
func (cm *connectionManager) repairMigratedPair(old *Relay, newhostinfo *HostInfo, newIdx uint32) {
	other, otherRelay, ok := cm.hostMap.pairOf(old)
	if !ok || otherRelay.PairIdx == newIdx {
		return
	}
	cm.hostMap.PairRelays(newhostinfo, newIdx, other, otherRelay.LocalIndex)
}
