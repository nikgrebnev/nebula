package nebula

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/slackhq/nebula/cert"
)

// chainLogEvery is how often one chain pair may log a refusal. An endpoint
// retries a refused request every probe round, so without a limit one dead
// pair writes a line per round for as long as it stays dead.
const chainLogEvery = time.Minute

// chainLogMax bounds the limiter: a flood of requests naming random pairs must
// not grow it without end.
const chainLogMax = 1024

type chainLogEntry struct {
	last    time.Time
	skipped int
}

// chainLogLimiter lets one line per chain pair through per chainLogEvery and
// counts what it held back.
type chainLogLimiter struct {
	mu sync.Mutex
	m  map[chainKey]*chainLogEntry
}

// allow reports whether k may log at now, and how many lines were held back
// since the last one that did.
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

// prune drops the entries that have no held-back count and are old enough to
// log again anyway. It runs only when the map is full.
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

// refuseChain logs why a chain request got no answer. The endpoint repeats the
// request or gives up, so a refusal needs no message back.
func (rm *relayManager) refuseChain(key chainKey, now time.Time, reason string, kv ...any) {
	ok, skipped := rm.chainLog.allow(key, now)
	if !ok {
		return
	}
	args := append([]any{"relayFrom", key.from, "relayTo", key.to, "reason", reason, "skipped", skipped}, kv...)
	rm.l.Info("Refusing a chain request", args...)
}

// SetChain marks the relay at localIdx as part of the chain key.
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

// SetRemoteIndex replaces the index the peer gave for the relay at localIdx.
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

// handleChainRequest is the first relay of a chain A -> R1 -> R2 -> B: A asked
// me (R1) to carry A to B through R2. I keep a half on the tunnel to A, a link
// on the tunnel to R2, pair them, and hand the request on to R2 marked as one
// transit crossed. R2's answer comes back through handleCreateRelayResponse.
func (rm *relayManager) handleChainRequest(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, from, target netip.Addr) {
	now := time.Now()
	key := chainKey{from: from, to: target}
	logMsg := rm.l.With("relayFrom", from, "relayTo", target, "vpnAddrs", h.vpnAddrs)

	hiNext, ok := rm.chainNextHost(v, h, f, m, key, now)
	if !ok {
		return
	}
	idxFrom, created, ok := rm.chainSenderHalf(h, m, key, now, logMsg)
	if !ok {
		return
	}
	idxLink, ok := rm.chainLink(hiNext, key, from)
	if !ok {
		if created {
			rm.removeHalf(h, idxFrom)
		}
		rm.refuseChain(key, now, "no index for the link to the next relay", "next", hiNext.vpnAddrs[0])
		return
	}
	if !rm.hostmap.PairRelays(hiNext, idxLink, h, idxFrom) {
		rm.refuseChain(key, now, "could not pair the halves")
		return
	}
	rm.sendChainRequest(v, f, hiNext, idxLink, key, logMsg)
}

// chainNextHost runs the checks that need no state of the chain itself and
// returns my direct tunnel to R2. It answers with a handshake, not a refusal,
// when the tunnel is missing: A's next retry finds it up.
func (rm *relayManager) chainNextHost(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, key chainKey, now time.Time) (*HostInfo, bool) {
	next := protoAddrToNetAddr(m.ChainNext)
	if reason := rm.chainRefusal(v, h, f, m, key, next); reason != "" {
		rm.refuseChain(key, now, reason, "next", next)
		return nil, false
	}
	hiNext := rm.hostmap.QueryVpnAddr(next)
	if hiNext == nil || !hiNext.GetRemote().IsValid() {
		// A chain through a transit to R2 would be a third transit.
		rm.handshakeWith(f, next)
		return nil, false
	}
	return hiNext, true
}

// chainRefusal names the first rule the request breaks, or returns "".
func (rm *relayManager) chainRefusal(v cert.Version, h *HostInfo, f *Interface, m *NebulaControl, key chainKey, next netip.Addr) string {
	switch {
	case !rm.GetAmRelay():
		return "not a relay"
	case m.Transits > 0:
		return "request already crossed a transit"
	case !slices.Contains(h.vpnAddrs, key.from):
		// The tunnel's owner is the only one who may be the source of the chain.
		return "sender is not the source of the chain"
	case !next.IsValid() || next == key.to || next == key.from || f.myVpnAddrsTable.Contains(next):
		return "bad next relay"
	case !rm.isChainPeer(next):
		return "next relay is not in chain_peers"
	case v == cert.Version1 && !(key.from.Is4() && key.to.Is4() && next.Is4()):
		return "v1 chain with an ipv6 address"
	}
	return ""
}

// chainSenderHalf makes sure the half on the tunnel to A exists and is marked
// with the chain, and returns its index. created tells the caller whether it
// has to take the half back if the rest fails.
func (rm *relayManager) chainSenderHalf(h *HostInfo, m *NebulaControl, key chainKey, now time.Time, logMsg *slog.Logger) (idx uint32, created, ok bool) {
	cur, found := h.relayState.QueryRelayForByIp(key.to)
	if found {
		var proceed bool
		if cur, proceed = rm.settleChainSlot(h, cur, m, key, now, logMsg); !proceed {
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

// settleChainSlot decides what to do with a relay already filed on the tunnel
// to A under B. It returns the relay to reuse (a repeat of this chain), nil
// when the slot is free again, or proceed=false when the request is refused.
func (rm *relayManager) settleChainSlot(h *HostInfo, cur *Relay, m *NebulaControl, key chainKey, now time.Time, logMsg *slog.Logger) (*Relay, bool) {
	switch {
	case cur.Type == TerminalType:
		return nil, rm.dropTerminalForChain(h, key, now, logMsg)
	case cur.Chain == key:
		return cur, true
	case cur.InChain():
		// The slot belongs to a chain of the same endpoints through other relays.
		rm.refuseChain(key, now, "slot taken by another chain")
		return nil, false
	case cur.State == Established:
		// A live single hop beats a chain (README Р18).
		rm.refuseChain(key, now, "a single-hop relay is up")
		return nil, false
	}
	rm.dropForwardingPair(h, cur, logMsg)
	return nil, true
}

// dropTerminalForChain is what lm8 does when a terminal relay stands where a
// forwarding one is asked for, and only when the sender is reached directly.
func (rm *relayManager) dropTerminalForChain(h *HostInfo, key chainKey, now time.Time, logMsg *slog.Logger) bool {
	if !h.GetRemote().IsValid() {
		rm.refuseChain(key, now, "sender is reached only through relays")
		return false
	}
	if hiTo := rm.hostmap.QueryVpnAddr(key.to); hiTo != nil {
		rm.dropTerminalRelay(h, key.to, hiTo, logMsg)
	} else {
		rm.removeRelayFor(h, key.to)
	}
	return true
}

// dropForwardingPair ends a single-hop forwarding relay: the half on h and
// the half it is paired with, or, for halves made before pairs existed, the
// one the address leads to.
func (rm *relayManager) dropForwardingPair(h *HostInfo, cur *Relay, logMsg *slog.Logger) {
	if hi, pr, ok := rm.hostmap.pairOf(cur); ok {
		rm.removeHalf(hi, pr.LocalIndex)
		rm.removeHalf(h, cur.LocalIndex)
	} else {
		rm.dropForwardingRelay(h, cur.PeerAddr, logMsg)
	}
	logMsg.Info("Replacing a stale single-hop relay with a chain", "relayIndex", cur.LocalIndex)
}

// removeHalf removes one relay half from the tunnel and from the hostmap index.
func (rm *relayManager) removeHalf(hi *HostInfo, idx uint32) {
	if r, ok := hi.relayState.RemoveRelayByIdx(idx); ok {
		rm.hostmap.RemoveRelayIndex(idx)
		rm.hostmap.clearPairedHalf(r)
	}
}

// chainLink finds or makes my link on the tunnel to R2 and marks it Requested.
// PeerAddr is A: R2's answer goes back toward A.
func (rm *relayManager) chainLink(hiNext *HostInfo, key chainKey, from netip.Addr) (uint32, bool) {
	if link, ok := hiNext.relayState.QueryChainRelay(key); ok {
		hiNext.relayState.UpdateRelayForByIdxState(link.LocalIndex, Requested)
		return link.LocalIndex, true
	}
	idx, err := rm.hostmap.AddChainRelay(rm.l, hiNext, key, from, nil, Requested)
	return idx, err == nil
}

// sendChainRequest hands the request to R2 with one transit counted.
func (rm *relayManager) sendChainRequest(v cert.Version, f *Interface, hiNext *HostInfo, idxLink uint32, key chainKey, logMsg *slog.Logger) {
	req, err := buildRelayRequest(v, idxLink, key.from, key.to)
	if err != nil {
		logMsg.Error("Failed to build the chain request", "error", err)
		return
	}
	req.Transits = 1
	msg, err := req.Marshal()
	if err != nil {
		logMsg.Error("relayManager Failed to marshal Control message to create relay", "error", err)
		return
	}
	rm.sendToHost(f, hiNext, msg)
	logMsg.Info("send CreateRelayRequest",
		"initiatorRelayIndex", idxLink,
		"transits", req.Transits,
		"next", hiNext.vpnAddrs[0],
	)
}
