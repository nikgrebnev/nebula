package nebula

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"
)

// chainLogEvery rate-limits refusal logs per (from, to) chain pair because
// initiators retry on every probe/handshake round while a path is down.
const chainLogEvery = time.Minute

// chainLogMax bounds memory used by chainLogLimiter under arbitrary requests.
const chainLogMax = 1024

type chainLogEntry struct {
	last    time.Time
	skipped int
}

type chainLogLimiter struct {
	mu sync.Mutex
	m  map[chainKey]*chainLogEntry
}

func (c *chainLogLimiter) allow(k chainKey, now time.Time) (ok bool, skipped int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[chainKey]*chainLogEntry{}
	}
	e, found := c.m[k]
	if !found {
		c.prune(now)
		c.m[k] = &chainLogEntry{last: now}
		return true, 0
	}
	if now.Sub(e.last) < chainLogEvery {
		e.skipped++
		return false, 0
	}
	skipped = e.skipped
	e.last, e.skipped = now, 0
	return true, skipped
}

func (c *chainLogLimiter) prune(now time.Time) {
	if len(c.m) < chainLogMax {
		return
	}
	for k, e := range c.m {
		if e.skipped == 0 && now.Sub(e.last) >= chainLogEvery {
			delete(c.m, k)
		}
	}
	if len(c.m) >= chainLogMax {
		clear(c.m)
	}
}

func (rm *relayManager) refuseChain(key chainKey, now time.Time, reason string, kv ...any) {
	ok, skipped := rm.chainLog.allow(key, now)
	if !ok {
		return
	}
	args := append([]any{"relayFrom", key.from, "relayTo", key.to, "reason", reason, "skipped", skipped}, kv...)
	rm.l.Info("Refusing a chain request", args...)
}

func (rs *RelayState) SetChain(localIdx uint32, key chainKey) bool {
	rs.Lock()
	defer rs.Unlock()
	r, ok := rs.relayForByIdx[localIdx]
	if !ok {
		return false
	}
	c := *r
	c.Chain = key
	rs.store(&c)
	return true
}

func (rs *RelayState) SetRemoteIndex(localIdx, remoteIdx uint32) bool {
	rs.Lock()
	defer rs.Unlock()
	r, ok := rs.relayForByIdx[localIdx]
	if !ok {
		return false
	}
	c := *r
	c.RemoteIndex = remoteIdx
	rs.store(&c)
	return true
}

// handleChainRequest handles the first transit relay (R1) of a 2-hop chain
// A -> R1 -> R2 -> B. R1 installs a forwarding half on the tunnel to A and an
// inter-relay chain link on the direct tunnel to R2, pairs them, and forwards a
// Transits=1 CreateRelayRequest to R2.
func (rm *relayManager) handleChainRequest(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, from, target netip.Addr) {
	now := time.Now()
	key := chainKey{from: from, to: target}
	logMsg := rm.l.With("relayFrom", from, "relayTo", target, "vpnAddrs", h.vpnAddrs)

	hiNext, ok := rm.chainNextHost(v, h, f, m, key, now)
	if !ok {
		return
	}
	idxFrom, fromNew, ok := rm.chainSenderHalf(h, hiNext, m, key, now, logMsg)
	if !ok {
		return
	}
	idxLink, linkNew, ok := rm.chainLink(hiNext, key, from)
	if !ok {
		if fromNew {
			rm.removeHalf(h, idxFrom)
		}
		rm.refuseChain(key, now, "no index for the link to the next relay", "next", hiNext.vpnAddrs[0])
		return
	}
	if !rm.hostmap.PairRelays(hiNext, idxLink, h, idxFrom) {
		rm.rollbackChainHalves(hiNext, idxLink, linkNew, h, idxFrom, fromNew)
		rm.refuseChain(key, now, "could not pair the halves")
		return
	}
	if !rm.sendChainRequest(v, f, hiNext, idxLink, key, logMsg) {
		rm.rollbackChainHalves(hiNext, idxLink, linkNew, h, idxFrom, fromNew)
	}
}

func (rm *relayManager) rollbackChainHalves(hiA *HostInfo, idxA uint32, newA bool, hiB *HostInfo, idxB uint32, newB bool) {
	if newA {
		rm.removeHalf(hiA, idxA)
	}
	if newB {
		rm.removeHalf(hiB, idxB)
	}
}

func (rm *relayManager) chainNextHost(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, key chainKey, now time.Time) (*HostInfo, bool) {
	next := protoAddrToNetAddr(m.ChainNext)
	if reason := rm.chainRefusal(v, h, f, m, key, next); reason != "" {
		rm.refuseChain(key, now, reason, "next", next)
		return nil, false
	}
	hiNext := rm.hostmap.QueryVpnAddr(next)
	if hiNext == nil || !hiNext.GetRemote().IsValid() {
		// Reached only through another relay would form a 3-hop chain; initiate a direct tunnel instead.
		rm.handshakeWith(f, next)
		return nil, false
	}
	return hiNext, true
}

func (rm *relayManager) chainRefusal(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, key chainKey, next netip.Addr) string {
	switch {
	case !rm.GetAmRelay():
		return "not a relay"
	case m.Transits > 0:
		return "request already crossed a transit"
	case !h.GetRemote().IsValid():
		return "sender is reached only through relays"
	case !slices.Contains(h.vpnAddrs, key.from):
		return "sender is not the source of the chain"
	case !key.to.IsValid() || key.to.IsUnspecified() || key.from == key.to:
		return "bad target"
	case !next.IsValid() || next == key.to || next == key.from || f.myVpnAddrsTable.Contains(next):
		return "bad next relay"
	case !rm.isChainPeer(next):
		return "next relay is not in chain_peers"
	case f != nil && (f.isIsolatedExitAddr(key.from) || f.isAnyIsolatedExitAddr(h.vpnAddrs)) && !f.isAllowedIsolatedTarget(key.to):
		return "isolated exit peer target is not allowed"
	case f != nil && f.isIsolatedExitAddr(key.to) && !f.isAllowedIsolatedSender(key.from, h.vpnAddrs):
		return "isolated exit peer source is not allowed"
	case v == cert.Version1 && !(key.from.Is4() && key.to.Is4() && next.Is4()):
		return "v1 chain with an ipv6 address"
	}
	if f != nil && rm.hostmap != nil {
		if peer := rm.hostmap.QueryVpnAddr(key.to); peer != nil && f.isAnyIsolatedExitAddr(peer.vpnAddrs) && !f.isAllowedIsolatedSender(key.from, h.vpnAddrs) {
			return "isolated exit peer source is not allowed"
		}
	}
	return ""
}

func (rm *relayManager) chainSenderHalf(h, hiNext *HostInfo, m *NebulaControl, key chainKey, now time.Time, logMsg *slog.Logger) (idx uint32, created, ok bool) {
	cur, found := h.relayState.QueryForwardingByIp(key.to)
	if found {
		var proceed bool
		if cur, proceed = rm.settleChainSlot(h, hiNext, cur, m, key, now, logMsg); !proceed {
			return 0, false, false
		}
		found = cur != nil
	}
	if found {
		h.relayState.SetRemoteIndex(cur.LocalIndex, m.InitiatorRelayIndex)
		return cur.LocalIndex, false, true
	}
	idx, err := AddRelay(rm.l, h, rm.hostmap, key.to, &m.InitiatorRelayIndex, ForwardingType, PeerRequested)
	if err != nil {
		rm.refuseChain(key, now, "no index for the half to the source", "error", err)
		return 0, false, false
	}
	h.relayState.SetChain(idx, key)
	return idx, true, true
}

func (rm *relayManager) settleChainSlot(h, hiNext *HostInfo, cur *Relay, m *NebulaControl, key chainKey, now time.Time, logMsg *slog.Logger) (*Relay, bool) {
	switch {
	case cur.Chain == key:
		if peerHi, peerR, ok := rm.hostmap.pairOf(cur); ok && peerHi.vpnAddrs[0] != hiNext.vpnAddrs[0] {
			if cur.State == Established {
				// Prevent a competing chain sharing R1 from hijacking an established (R1, R2) chain.
				rm.refuseChain(key, now, "chain already established via another next relay", "next", hiNext.vpnAddrs[0])
				return nil, false
			}
			rm.removeHalf(peerHi, peerR.LocalIndex)
		}
		return cur, true
	case cur.InChain():
		if !chainSlotWinner(cur, key) {
			rm.refuseChain(key, now, "slot taken by another chain")
			return nil, false
		}
	case cur.State == Established:
		// A live single-hop relay takes precedence over a 2-hop chain.
		rm.refuseChain(key, now, "a single-hop relay is up")
		return nil, false
	}
	rm.dropForwardingPair(h, cur, logMsg)
	return nil, true
}

func (rm *relayManager) dropForwardingPair(h *HostInfo, cur *Relay, logMsg *slog.Logger) {
	if hi, pr, ok := rm.hostmap.pairOf(cur); ok {
		rm.removeHalf(hi, pr.LocalIndex)
		rm.removeHalf(h, cur.LocalIndex)
	} else {
		rm.removeHalf(h, cur.LocalIndex)
		if other := rm.hostmap.QueryVpnAddr(cur.PeerAddr); other != nil {
			if otherHalf, ok := other.relayState.QueryForwardingByIp(h.vpnAddrs[0]); ok {
				rm.removeHalf(other, otherHalf.LocalIndex)
			}
		}
	}
	logMsg.Info("Replacing a stale single-hop relay with a chain", "relayIndex", cur.LocalIndex)
}

func (rm *relayManager) removeHalf(hi *HostInfo, idx uint32) {
	if r, ok := hi.relayState.RemoveRelayByIdx(idx); ok {
		rm.hostmap.RemoveRelayIndex(idx)
		rm.hostmap.clearPairedHalf(r)
	}
}

func (rm *relayManager) chainLink(hiNext *HostInfo, key chainKey, from netip.Addr) (idx uint32, created, ok bool) {
	if link, found := hiNext.relayState.QueryChainRelay(key); found {
		hiNext.relayState.UpdateRelayForByIdxState(link.LocalIndex, Requested)
		return link.LocalIndex, false, true
	}
	idx, err := rm.hostmap.AddChainRelay(rm.l, hiNext, key, from, nil, Requested)
	return idx, err == nil, err == nil
}

func (rm *relayManager) sendChainRequest(v cert.Version, f *Interface, hiNext *HostInfo, idxLink uint32, key chainKey, logMsg *slog.Logger) bool {
	req, err := buildRelayRequest(v, idxLink, key.from, key.to)
	if err != nil {
		logMsg.Error("Failed to build the chain request", "error", err)
		return false
	}
	req.Transits = 1
	msg, err := req.Marshal()
	if err != nil {
		logMsg.Error("relayManager Failed to marshal Control message to create relay", "error", err)
		return false
	}
	rm.sendToHost(f, hiNext, msg)
	logMsg.Info("send CreateRelayRequest",
		"initiatorRelayIndex", idxLink,
		"transits", req.Transits,
		"next", hiNext.vpnAddrs[0],
	)
	return true
}
