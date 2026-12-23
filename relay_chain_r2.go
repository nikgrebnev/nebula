package nebula

import (
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
)

// handleChainHop handles the second transit relay (R2) of a 2-hop chain
// A -> R1 -> R2 -> B. R1 has already incremented Transits to 1. R2 verifies
// that R1 is in relay.chain_peers and holds direct tunnels to both R1 and B,
// pairs an inter-relay chain link on R1 with a forwarding half on B, and sends
// B a standard single-hop CreateRelayRequest (so B needs no chain support).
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
		rm.handshakeWith(f, target)
		return
	}
	if f != nil {
		fromHost := rm.hostmap.QueryVpnAddr(from)
		if fromHost != nil && f.isAnyIsolatedExitAddr(fromHost.vpnAddrs) && !f.isAllowedIsolatedTarget(target) {
			rm.refuseChain(key, now, "isolated exit peer target is not allowed")
			return
		}
		if f.isAnyIsolatedExitAddr(peer.vpnAddrs) &&
			(!f.isAllowedIsolatedSender(from, nil) || (fromHost != nil && f.isAnyIsolatedExitAddr(fromHost.vpnAddrs))) {
			rm.refuseChain(key, now, "isolated exit peer source is not allowed")
			return
		}
	}
	if !peer.GetRemote().IsValid() {
		rm.refuseChain(key, now, "no direct tunnel to the target")
		return
	}
	idxLink, linkNew, ok := rm.chainHopLink(h, m, key, target)
	if !ok {
		rm.refuseChain(key, now, "no index for the link to the previous relay")
		return
	}
	idxHalf, halfNew, ok := rm.chainHopHalf(h, peer, key, now, logMsg)
	if !ok {
		if linkNew {
			rm.removeHalf(h, idxLink)
		}
		return
	}
	if !rm.hostmap.PairRelays(h, idxLink, peer, idxHalf) {
		rm.rollbackChainHalves(h, idxLink, linkNew, peer, idxHalf, halfNew)
		rm.refuseChain(key, now, "could not pair the halves")
		return
	}
	if !rm.sendHopRequest(v, f, peer, idxHalf, key, logMsg) {
		rm.rollbackChainHalves(h, idxLink, linkNew, peer, idxHalf, halfNew)
	}
}

// chainHopRefusal enforces the 2-hop boundary and mutual chain_peers allowlist.
// Unlike standard single-hop requests (which require slices.Contains(h.vpnAddrs, from)),
// a Transits==1 hop legitimately carries an originator address different from R1,
// authorized strictly by direct-tunnel membership in relay.chain_peers.
func (rm *relayManager) chainHopRefusal(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, key chainKey) string {
	switch {
	case m.Transits >= 2:
		return "chain longer than two relays"
	case m.ChainNext != nil:
		return "third transit"
	case !h.GetRemote().IsValid():
		return "previous relay has no direct tunnel"
	case f.myVpnAddrsTable.Contains(key.to):
		return "degenerate chain: the target is me"
	case !key.from.IsValid() || key.from.IsUnspecified() || !key.to.IsValid() || key.to.IsUnspecified() ||
		key.from == key.to || slices.Contains(h.vpnAddrs, key.to) || slices.Contains(h.vpnAddrs, key.from):
		return "bad endpoints"
	case !rm.GetAmRelay():
		return "not a relay"
	case !slices.ContainsFunc(h.vpnAddrs, rm.isChainPeer):
		return "sender is not in chain_peers"
	case f != nil && f.isAnyIsolatedExitAddr(h.vpnAddrs):
		return "previous relay is isolated"
	case f != nil && f.isIsolatedExitAddr(key.from) && !f.isAllowedIsolatedTarget(key.to):
		return "isolated exit peer target is not allowed"
	case f != nil && f.isIsolatedExitAddr(key.to) && !f.isAllowedIsolatedSender(key.from, nil):
		return "isolated exit peer source is not allowed"
	case v == cert.Version1 && !(key.from.Is4() && key.to.Is4()):
		return "v1 chain with an ipv6 address"
	}
	return ""
}

func (rm *relayManager) chainHopLink(h *HostInfo, m *NebulaControl, key chainKey, target netip.Addr) (idx uint32, created, ok bool) {
	if link, found := h.relayState.QueryChainRelay(key); found {
		h.relayState.SetRemoteIndex(link.LocalIndex, m.InitiatorRelayIndex)
		return link.LocalIndex, false, true
	}
	idx, err := rm.hostmap.AddChainRelay(rm.l, h, key, target, &m.InitiatorRelayIndex, PeerRequested)
	return idx, err == nil, err == nil
}

func (rm *relayManager) chainHopHalf(h, peer *HostInfo, key chainKey, now time.Time, logMsg *slog.Logger) (idx uint32, created, ok bool) {
	cur, found := peer.relayState.QueryForwardingByIp(key.from)
	if found {
		var proceed bool
		if cur, proceed = rm.settleHopSlot(h, peer, cur, key, now, logMsg); !proceed {
			return 0, false, false
		}
		found = cur != nil
	}
	if found {
		peer.relayState.UpdateRelayForByIdxState(cur.LocalIndex, Requested)
		return cur.LocalIndex, false, true
	}
	idx, err := AddRelay(rm.l, peer, rm.hostmap, key.from, nil, ForwardingType, Requested)
	if err != nil {
		rm.refuseChain(key, now, "no index for the half to the target", "error", err)
		return 0, false, false
	}
	peer.relayState.SetChain(idx, key)
	return idx, true, true
}

func (rm *relayManager) settleHopSlot(h, peer *HostInfo, cur *Relay, key chainKey, now time.Time, logMsg *slog.Logger) (*Relay, bool) {
	switch {
	case cur.Chain == key:
		if peerHi, peerR, ok := rm.hostmap.pairOf(cur); ok && peerHi.vpnAddrs[0] != h.vpnAddrs[0] {
			if cur.State == Established {
				// Prevent a competing chain sharing R2 from hijacking an established (R1, R2) chain.
				rm.refuseChain(key, now, "chain already established via another relay")
				return nil, false
			}
			rm.removeHalf(peerHi, peerR.LocalIndex)
		}
		return cur, true
	case cur.InChain():
		if !chainSlotWinner(cur, key) {
			rm.refuseChain(key, now, "slot taken by the opposite chain")
			return nil, false
		}
	case cur.State == Established:
		rm.refuseChain(key, now, "a single-hop relay is up")
		return nil, false
	}
	rm.dropForwardingPair(peer, cur, logMsg)
	return nil, true
}

// chainSlotWinner deterministically breaks simultaneous opposite-direction chain
// races (A -> B vs B -> A) so R1 and R2 independently keep the same winner.
func chainSlotWinner(existing *Relay, key chainKey) bool {
	if existing.State == Established {
		return false
	}
	return key.from.Less(existing.Chain.from)
}

func (rm *relayManager) sendHopRequest(v cert.Version, f *Interface, peer *HostInfo, idxHalf uint32, key chainKey, logMsg *slog.Logger) bool {
	req, err := buildRelayRequest(v, idxHalf, key.from, key.to)
	if err != nil {
		logMsg.Error("Failed to build the request to the target", "error", err)
		return false
	}
	msg, err := req.Marshal()
	if err != nil {
		logMsg.Error("relayManager Failed to marshal Control message to create relay", "error", err)
		return false
	}
	rm.sendToHost(f, peer, msg)
	logMsg.Info("send CreateRelayRequest",
		"relayFrom", key.from,
		"relayTo", key.to,
		"initiatorRelayIndex", idxHalf,
		"vpnAddr", key.to,
	)
	return true
}

func (rm *relayManager) settleSingleHopSlots(h, peer *HostInfo, from, target netip.Addr, now time.Time, logMsg *slog.Logger) bool {
	if cur, ok := peer.relayState.QueryForwardingByIp(from); ok && !rm.settleSingleHopSlot(peer, cur, now, logMsg) {
		return false
	}
	if cur, ok := h.relayState.QueryForwardingByIp(target); ok && !rm.settleSingleHopSlot(h, cur, now, logMsg) {
		return false
	}
	return true
}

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
