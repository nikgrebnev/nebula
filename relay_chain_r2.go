package nebula

import (
	"log/slog"
	"net/netip"
	"time"

	"github.com/slackhq/nebula/cert"
)

// handleChainHop is the second relay of a chain A -> R1 -> R2 -> B: R1 passed
// me the request with one transit counted. I keep a link on the tunnel to R1
// and a plain forwarding half on the tunnel to B (under A), pair them, and ask
// B for a plain single-hop relay from A. B sees no chain fields, so B may run
// lm8 (README Р16). A refused request gets no answer: A retries or gives up.
func (rm *relayManager) handleChainHop(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, from, target netip.Addr) {
	now := time.Now()
	key := chainKey{from: from, to: target}
	logMsg := rm.l.With("relayFrom", from, "relayTo", target, "vpnAddrs", h.vpnAddrs)

	if reason := rm.chainHopRefusal(v, h, f, m, key); reason != "" {
		rm.refuseChain(key, now, reason)
		return
	}
	peer := rm.hostmap.QueryVpnAddr(target)
	if peer == nil {
		// A's next retry finds the tunnel up.
		rm.handshakeWith(f, target)
		return
	}
	if !peer.GetRemote().IsValid() {
		// A chain through a transit to B would be a third transit.
		rm.refuseChain(key, now, "no direct tunnel to the target")
		return
	}
	idxLink, linkNew, ok := rm.chainHopLink(h, m, key, target)
	if !ok {
		rm.refuseChain(key, now, "no index for the link to the previous relay")
		return
	}
	idxHalf, ok := rm.chainHopHalf(peer, key, now, logMsg)
	if !ok {
		if linkNew {
			rm.removeHalf(h, idxLink)
		}
		return
	}
	if !rm.hostmap.PairRelays(h, idxLink, peer, idxHalf) {
		rm.refuseChain(key, now, "could not pair the halves")
		return
	}
	rm.sendHopRequest(v, f, peer, idxHalf, key, logMsg)
}

// chainHopRefusal names the first rule of Р16 the request breaks, or returns "".
func (rm *relayManager) chainHopRefusal(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, key chainKey) string {
	switch {
	case m.Transits >= 2:
		return "chain longer than two relays"
	case m.ChainNext != nil:
		return "third transit"
	case f.myVpnAddrsTable.Contains(key.to):
		// R1 should have sent a single-hop request.
		return "degenerate chain: the target is me"
	case key.from == key.to || h.vpnAddrs[0] == key.to || h.vpnAddrs[0] == key.from:
		return "bad endpoints"
	case !rm.GetAmRelay():
		return "not a relay"
	case !rm.isChainPeer(h.vpnAddrs[0]):
		return "sender is not in chain_peers"
	case v == cert.Version1 && !(key.from.Is4() && key.to.Is4()):
		return "v1 chain with an ipv6 address"
	}
	return ""
}

// chainHopLink finds or makes my link on the tunnel to R1, filed under the
// chain key. PeerAddr is B: the link carries A's traffic toward B.
func (rm *relayManager) chainHopLink(h *HostInfo, m *NebulaControl, key chainKey, target netip.Addr) (idx uint32, created, ok bool) {
	if link, found := h.relayState.QueryChainRelay(key); found {
		// A repeat: R1 keeps its index, but a new one must not be lost.
		h.relayState.SetRemoteIndex(link.LocalIndex, m.InitiatorRelayIndex)
		return link.LocalIndex, false, true
	}
	idx, err := rm.hostmap.AddChainRelay(rm.l, h, key, target, &m.InitiatorRelayIndex, PeerRequested)
	return idx, err == nil, err == nil
}

// chainHopHalf finds or makes my forwarding half on the tunnel to B under A,
// marked with the chain, and returns its index. A false result means the slot
// was refused and logged.
func (rm *relayManager) chainHopHalf(peer *HostInfo, key chainKey, now time.Time, logMsg *slog.Logger) (uint32, bool) {
	cur, found := peer.relayState.QueryRelayForByIp(key.from)
	if found {
		var proceed bool
		if cur, proceed = rm.settleHopSlot(peer, cur, key, now, logMsg); !proceed {
			return 0, false
		}
		found = cur != nil
	}
	if found {
		// A repeat of this chain: B gets the request again.
		peer.relayState.UpdateRelayForByIdxState(cur.LocalIndex, Requested)
		return cur.LocalIndex, true
	}
	idx, err := AddRelay(rm.l, peer, rm.hostmap, key.from, nil, ForwardingType, Requested)
	if err != nil {
		rm.refuseChain(key, now, "no index for the half to the target", "error", err)
		return 0, false
	}
	peer.relayState.SetChain(idx, key)
	return idx, true
}

// settleHopSlot decides what to do with a relay already filed on the tunnel
// to B under A. It returns the relay to reuse (a repeat of this chain), nil
// when the slot is free again, or proceed=false when the request is refused.
func (rm *relayManager) settleHopSlot(peer *HostInfo, cur *Relay, key chainKey, now time.Time, logMsg *slog.Logger) (*Relay, bool) {
	switch {
	case cur.Type == TerminalType:
		// I reach A through B myself: the slot is taken.
		rm.refuseChain(key, now, "slot taken by a terminal relay")
		return nil, false
	case cur.Chain == key:
		return cur, true
	case cur.InChain():
		if !chainSlotWinner(cur, key) {
			rm.refuseChain(key, now, "slot taken by the opposite chain")
			return nil, false
		}
	case cur.State == Established:
		// A and B already pass through me in one transit.
		rm.refuseChain(key, now, "a single-hop relay is up")
		return nil, false
	}
	rm.dropForwardingPair(peer, cur, logMsg)
	return nil, true
}

// chainSlotWinner reports whether the new chain key takes the slot from the
// relay existing in it. Two chains of the same endpoints in opposite
// directions both want the slot (B -> A is filed under the same address as
// A -> B): a live one wins, and when neither is live the smaller From wins,
// so both relays on the path pick the same chain without talking.
func chainSlotWinner(existing *Relay, key chainKey) bool {
	if existing.State == Established {
		return false
	}
	return key.from.Less(existing.Chain.from)
}

// sendHopRequest asks B for a plain relay from A. It carries no chain fields.
func (rm *relayManager) sendHopRequest(v cert.Version, f *Interface, peer *HostInfo, idxHalf uint32, key chainKey, logMsg *slog.Logger) {
	req, err := buildRelayRequest(v, idxHalf, key.from, key.to)
	if err != nil {
		logMsg.Error("Failed to build the request to the target", "error", err)
		return
	}
	msg, err := req.Marshal()
	if err != nil {
		logMsg.Error("relayManager Failed to marshal Control message to create relay", "error", err)
		return
	}
	rm.sendToHost(f, peer, msg)
	logMsg.Info("send CreateRelayRequest",
		"relayFrom", key.from,
		"relayTo", key.to,
		"initiatorRelayIndex", idxHalf,
		"vpnAddr", key.to,
	)
}

// settleSingleHopSlots decides the two slots a plain request {from, target}
// from tunnel h would use on a transit: the half on the tunnel to the target
// under from, and the half on h under the target. Either may hold the half of
// a chain. It reports whether the request may go on.
func (rm *relayManager) settleSingleHopSlots(h, peer *HostInfo, from, target netip.Addr, now time.Time, logMsg *slog.Logger) bool {
	if cur, ok := peer.relayState.QueryRelayForByIp(from); ok && !rm.settleSingleHopSlot(peer, cur, now, logMsg) {
		return false
	}
	if cur, ok := h.relayState.QueryRelayForByIp(target); ok && !rm.settleSingleHopSlot(h, cur, now, logMsg) {
		return false
	}
	return true
}

// settleSingleHopSlot is the answer to a plain request that lands on a slot
// where cur lies. A half that is not part of a chain is none of its business
// (lm8 decides). A live chain is not given up for a plain request: the refusal
// is logged at a limited rate and the sender retries or goes on without. A
// chain that is not up yet is taken down whole, link included, and the plain
// request is served as in lm8.
func (rm *relayManager) settleSingleHopSlot(hi *HostInfo, cur *Relay, now time.Time, logMsg *slog.Logger) bool {
	if !cur.InChain() {
		return true
	}
	if cur.State == Established {
		rm.refuseChain(cur.Chain, now, "a plain request met a live chain")
		return false
	}
	rm.dropChainHalf(hi, cur, logMsg)
	return true
}

// dropChainHalf removes a half of a chain from the tunnel it sits on and the
// half it is paired with (the link on the other tunnel, or the other half).
// The pair goes by index, never by address: the address of a link is the end
// of the chain, and a plain relay of an unrelated tunnel may own it.
func (rm *relayManager) dropChainHalf(hi *HostInfo, cur *Relay, logMsg *slog.Logger) {
	if ohi, pr, ok := rm.hostmap.pairOf(cur); ok {
		rm.removeHalf(ohi, pr.LocalIndex)
	}
	rm.removeHalf(hi, cur.LocalIndex)
	logMsg.Info("Replacing a chain that is not up with a plain relay",
		"chainFrom", cur.Chain.from,
		"chainTo", cur.Chain.to,
		"relayIndex", cur.LocalIndex,
	)
}
