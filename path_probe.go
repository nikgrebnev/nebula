package nebula

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"
)

// Path probing measures every path this peer's traffic could take — the direct
// remote and each relay we hold for it — and pins the fastest one.
//
// It exists because picking a path at handshake time is not a fair contest. A
// direct handshake goes out immediately, while a relayed one must set the relay
// up first (CreateRelayRequest, CreateRelayResponse) and so starts a full round
// trip behind. The first reply wins, so the direct path wins even when it is
// far slower. Measured on one pair: the direct path swung between 14ms and
// 386ms while a relay one hop away answered in 5.5ms and was never considered.
//
// A reply comes back the way the peer chooses, not the way we sent it, so a
// leg measures (our path out) + (their path back). That return leg is the same
// for every leg of a round, so the differences between legs are meaningful even
// though each number carries the constant.
const (
	// pathProbeWait is how long a round stays open. A leg that has not answered
	// by then is counted as no answer rather than as slow.
	pathProbeWait = 3 * time.Second

	// pathProbePayloadLen is [8 bytes round][8 bytes leg index].
	pathProbePayloadLen = 16

	// pathProbeRounds is how many rounds a decision looks back over. One round
	// is a single sample, and a single sample decides badly on an unstable link:
	// measured overnight on a degraded uplink, four peers out of fourteen ended
	// up moving back and forth all night, each move justified by tens of
	// milliseconds at that instant. The peers reached over a healthy link never
	// moved at all. Comparing medians over a few rounds keeps the honest moves
	// and drops the ones a single swing would cause.
	pathProbeRounds = 3
)

// probeLeg is one candidate path under measurement.
type probeLeg struct {
	// relay is the relay this leg is sent through. An invalid address means the
	// leg goes straight to the direct remote.
	relay netip.Addr
	// chainNext is the second relay when this leg is a chain through relay.
	chainNext netip.Addr
	// uplink is the listen.uplinks socket a direct leg leaves from; a relay
	// leg ignores it (see pathKey.uplink).
	uplink uint8
	rtt    time.Duration
	got    bool
}

// pathProbeState is the round in flight for one peer.
type pathProbeState struct {
	round   uint64
	started time.Time
	legs    []probeLeg
	// measureOnly marks a round over a single path. Its job is to feed the
	// link map with numbers, not to choose a path: there is nothing to choose.
	measureOnly bool
}

// isChain reports whether the leg goes through two relays.
func (l probeLeg) isChain() bool { return l.chainNext.IsValid() }

// hasRelay reports whether this peer is still reachable through the given
// relay. Unlike CopyRelayIps it allocates nothing, so the send path can ask.
func (rs *RelayState) hasRelay(addr netip.Addr) bool {
	rs.RLock()
	defer rs.RUnlock()
	for _, r := range rs.relays {
		if r == addr {
			return true
		}
	}
	return false
}

// PinnedRelay returns the relay traffic for this peer is currently pinned to,
// or the zero value when traffic follows the usual rules.
func (i *HostInfo) PinnedRelay() netip.Addr {
	if p := i.pinnedRelay.Load(); p != nil {
		return *p
	}
	return netip.Addr{}
}

// pinRelay makes traffic for this peer go through addr even though a direct
// remote exists. Clearing is pinRelay(netip.Addr{}).
func (i *HostInfo) pinRelay(addr netip.Addr) {
	i.pinPath(addr, netip.Addr{})
}

// moveToUplink points the direct remote at another uplink and keeps the
// address: the probe chose the socket, not the peer's address. It swaps only
// if the remote is still the one it read, so a roam that landed in between is
// not undone with a stale address. It reports the uplink it moved from.
func (i *HostInfo) moveToUplink(up uint8) (uint8, bool) {
	cur := i.remote.Load()
	if cur == nil || !cur.addr.IsValid() || cur.uplink == up {
		return 0, false
	}
	return cur.uplink, i.remote.CompareAndSwap(cur, &remoteVia{addr: cur.addr, uplink: up})
}

// PinnedChainNext returns the second relay of the chain traffic for this peer
// is pinned to, or the zero value when the pin is not a chain.
func (i *HostInfo) PinnedChainNext() netip.Addr {
	if p := i.pinnedChainNext.Load(); p != nil {
		return *p
	}
	return netip.Addr{}
}

// pinPath pins traffic to relay, and to the chain through next after it when
// next is valid. The two values are stored one after the other, not under a
// lock: only status reads the second one, and a mismatch of one write lasts
// until the next call.
func (i *HostInfo) pinPath(relay, next netip.Addr) {
	if !relay.IsValid() {
		i.pinnedChainNext.Store(nil)
		i.pinnedRelay.Store(nil)
		return
	}
	if next.IsValid() {
		i.pinnedChainNext.Store(&next)
	} else {
		i.pinnedChainNext.Store(nil)
	}
	i.pinnedRelay.Store(&relay)
}

// probeDue reports whether a new round is due, and stamps it when it is. The
// stamp is taken here rather than after the round finishes so a peer that never
// answers cannot be probed every tick.
func (i *HostInfo) probeDue(now time.Time, interval time.Duration) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.probe != nil {
		return false
	}
	if !i.lastProbeAt.IsZero() && now.Sub(i.lastProbeAt) < interval {
		return false
	}
	i.lastProbeAt = now
	return true
}

// startPathProbe opens a round over the direct remote and the given relays, and
// returns the legs to send. It returns nil only when no path exists at all.
//
// A single path is measured too, as a measure-only round: most pairs in the
// network talk directly and have exactly one path, and without numbers for
// them the lighthouse's link map would miss the most common links. Such a
// round never decides anything, since there is nothing to compare against.
//
// The relays are supplied by the caller rather than read from relayState
// because relayState only remembers relays this tunnel actually came up
// through. A tunnel that handshook directly holds an empty list even when
// relays are configured, reachable, and faster — which is the very case worth
// finding.
//
// uplinks is how many listen.uplinks sockets there are, at least 1. The direct
// remote is measured from each of them, so a peer reached over two channels
// gets two direct legs and a choice between them even with no relay at all.
func (i *HostInfo) startPathProbe(round uint64, now time.Time, relays []netip.Addr, uplinks int) []probeLeg {
	return i.startPathProbeChains(round, now, relays, nil, uplinks)
}

// startPathProbeChains is startPathProbe where some of the relays are first
// relays of chains: chains maps such a relay to the second one.
func (i *HostInfo) startPathProbeChains(round uint64, now time.Time, relays []netip.Addr, chains map[netip.Addr]netip.Addr, uplinks int) []probeLeg {
	uplinks = max(uplinks, 1)
	legs := make([]probeLeg, 0, len(relays)+uplinks)
	if i.GetRemote().IsValid() {
		// The direct remote is always leg 0 when there is one, and the direct
		// legs come first in uplink order.
		for k := range uplinks {
			legs = append(legs, probeLeg{uplink: uint8(k)})
		}
	}
	for _, r := range relays {
		legs = append(legs, probeLeg{relay: r, chainNext: chains[r]})
	}
	if len(legs) == 0 {
		return nil
	}

	i.probeMu.Lock()
	i.probe = &pathProbeState{round: round, started: now, legs: legs, measureOnly: len(legs) == 1}
	i.probeMu.Unlock()

	out := make([]probeLeg, len(legs))
	copy(out, legs)
	return out
}

// pathProbePayload builds the payload for one leg. The peer echoes it back
// unchanged, which is what lets a reply be matched to the path it took.
func pathProbePayload(round uint64, leg int) []byte {
	p := make([]byte, pathProbePayloadLen)
	binary.BigEndian.PutUint64(p[:8], round)
	binary.BigEndian.PutUint64(p[8:], uint64(leg))
	return p
}

// notePathProbeReply records the arrival of an echoed probe payload. Anything
// that is not a payload of ours is ignored: test packets are also sent by
// punchy and by the connection manager, and they carry no payload at all.
func (i *HostInfo) notePathProbeReply(payload []byte, now time.Time) {
	if len(payload) != pathProbePayloadLen {
		return
	}
	round := binary.BigEndian.Uint64(payload[:8])
	leg := binary.BigEndian.Uint64(payload[8:])

	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.probe == nil || i.probe.round != round || leg >= uint64(len(i.probe.legs)) {
		return
	}
	if i.probe.legs[leg].got {
		// A duplicate reply says nothing new, and the first one is the honest
		// measurement.
		return
	}
	i.probe.legs[leg].got = true
	i.probe.legs[leg].rtt = now.Sub(i.probe.started)
}

// takePathProbe returns a finished round and clears it, or nil when the round
// is still open. A round is finished once every leg answered or the wait ran
// out — an unanswered leg is not worth waiting on past that.
func (i *HostInfo) takePathProbe(now time.Time) *pathProbeState {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.probe == nil {
		return nil
	}

	done := true
	for _, l := range i.probe.legs {
		if !l.got {
			done = false
			break
		}
	}
	if !done && now.Sub(i.probe.started) < pathProbeWait {
		return nil
	}

	p := i.probe
	i.probe = nil
	return p
}

// takeSilentPathProbe is takePathProbe for a tunnel that heard nothing since
// its last check. That check sent a test packet and the next one comes
// pending_deletion_interval later and deletes the tunnel unless something
// arrives, so a round where some leg already answered is judged now instead
// of after pathProbeWait: waiting hands the move to a new handshake. Seen in
// e2e (plan-mesh 090) with connection_alive_interval 1s: the round was 2.994s
// old at the silent check, uplink 1 had answered, and 12s later the tunnel
// was deleted. A round where nothing answered stays open as before.
func (i *HostInfo) takeSilentPathProbe() *pathProbeState {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.probe == nil || !slices.ContainsFunc(i.probe.legs, func(l probeLeg) bool { return l.got }) {
		return nil
	}
	p := i.probe
	i.probe = nil
	return p
}

// best returns the fastest leg that answered.
func (p *pathProbeState) best() (probeLeg, bool) {
	var best probeLeg
	found := false
	for _, l := range p.legs {
		if !l.got {
			continue
		}
		if !found || l.rtt < best.rtt {
			best = l
			found = true
		}
	}
	return best, found
}

// carryPathPreference moves a measured path preference onto the HostInfo that
// replaces this one.
//
// A rehandshake builds a fresh HostInfo and the pin lives on the old one, so
// without this every rehandshake drops traffic back onto the path the probe
// already rejected until the next round measures it again. Which path is faster
// is a fact about the peer, not about the tunnel instance.
//
// A pin that no longer fits the new tunnel is harmless: the send path drops a
// pin whose relay is gone, and the next round judges it afresh.
//
// The path statistics move for the same reason: how fast a path is and how
// much it loses is a property of the peer. Without them every rehandshake
// leaves the peer "not measured" for a few rounds, and the first round alone
// (one sample, its own median) decides where to pin traffic. The round in
// flight (probe) and lastProbeAt stay behind: the answers to that round come
// back on the old tunnel's indexes, and the new tunnel should run a fresh round.
//
// The uplink does not move. The new handshake settled on the uplink whose
// reply came back first, which is a fresh measurement. Carrying the old one
// over could put the tunnel back on a channel that just went down: a send does
// not notice a dead uplink the way it notices a relay that went away.
//
// Only one probeMu is held at a time, so two opposite carries cannot deadlock.
func carryPathPreference(prev, next *HostInfo) {
	if prev == nil || next == nil || prev == next {
		return
	}
	if pin := prev.PinnedRelay(); pin.IsValid() {
		next.pinPath(pin, prev.PinnedChainNext())
	}
	next.adoptPathStats(prev.copyPathStats())
}

// carries reports whether the named path was part of this round at all,
// answered or not. It is what separates "the path in use went quiet" from
// "there was no path in use", which read the same in the measurement but are
// different events.
func (p *pathProbeState) carries(k pathKey) bool {
	for _, l := range p.legs {
		if l.matches(k) {
			return true
		}
	}
	return false
}

// matches reports whether the leg is the named path. A relay is matched on
// the relay alone, as before uplinks: a pin names its first relay, and a chain
// and a one-hop leg through it both answer to it. A direct path is matched on
// its uplink.
func (l probeLeg) matches(k pathKey) bool {
	if l.relay != k.relay {
		return false
	}
	return k.relay.IsValid() || l.uplink == k.uplink
}

// leg returns what the named path measured this round: the relay's leg, or the
// direct leg of the key's uplink when the relay is the zero value. It reports
// false when that path is not in this round or did not answer.
func (p *pathProbeState) leg(k pathKey) (probeLeg, bool) {
	for _, l := range p.legs {
		if l.matches(k) {
			if !l.got {
				return probeLeg{}, false
			}
			return l, true
		}
	}
	return probeLeg{}, false
}

// describe renders the round for the log: what each path cost, in leg order.
// A round with more than one direct leg names each by its uplink
// (direct@1=...); a round with one keeps the plain "direct" it always had.
func (p *pathProbeState) describe() string {
	perUplink := p.directLegs() > 1
	s := ""
	for _, l := range p.legs {
		if s != "" {
			s += " "
		}
		name := "direct"
		if perUplink {
			name = fmt.Sprintf("direct@%d", l.uplink)
		}
		if l.relay.IsValid() {
			name = "relay " + l.relay.String()
		}
		if !l.got {
			s += name + "=no reply"
			continue
		}
		s += name + "=" + l.rtt.Round(time.Millisecond/10).String()
	}
	return s
}

// directLegs counts the direct legs of the round: one per uplink.
func (p *pathProbeState) directLegs() int {
	n := 0
	for _, l := range p.legs {
		if !l.relay.IsValid() {
			n++
		}
	}
	return n
}

// chooseLeg picks which measured path to pin.
//
// With spread at zero this is simply the fastest path, which is what the probe
// did originally and what "best path" plainly means. That worked too well: on a
// live network of seventeen nodes it converged 83-89% of all relayed pairs onto
// one relay, and losing that relay costs twenty seconds for every pair riding
// it. Round trip time is measurable, a single point of failure is not, so it has
// to be designed against rather than measured away.
//
// With spread set, any path within that percentage of the fastest counts as
// equally good, and one of the equals is chosen by a stable per-pair number.
// Different pairs then land on different relays, while any one pair stays put
// across rounds and across restarts - a choice that moved every round would be
// worse than concentration.
//
// A direct path always wins a tie, whatever the seed says: it puts no load on
// any third node, so there is never a reason to pass it over.
func chooseLeg(legs []probeLeg, spreadPct int, seed uint64) (probeLeg, bool) {
	var best probeLeg
	found := false
	for _, l := range legs {
		if !l.got {
			continue
		}
		if !found || l.rtt < best.rtt {
			best = l
			found = true
		}
	}
	if !found || spreadPct <= 0 {
		return best, found
	}

	// Cutoff is inclusive so that spread of zero percent would still admit exact
	// ties, and so a path equal to the fastest is never excluded by rounding.
	cutoff := best.rtt + best.rtt*time.Duration(spreadPct)/100

	var equals []probeLeg
	for _, l := range legs {
		if !l.got || l.rtt > cutoff {
			continue
		}
		if !l.relay.IsValid() {
			// The direct path. Nothing beats costing no one anything.
			return l, true
		}
		equals = append(equals, l)
	}
	if len(equals) <= 1 {
		return best, true
	}

	// Sort by address so the order does not depend on the order the probe
	// happened to fill its legs in; otherwise the same seed would pick a
	// different relay from round to round.
	sort.Slice(equals, func(i, j int) bool {
		return equals[i].relay.Compare(equals[j].relay) < 0
	})
	return equals[seed%uint64(len(equals))], true
}

// mapWarnEvery limits early probes per peer. A flapping map must not
// turn into a probe storm; the scheduled probe still runs regardless.
const mapWarnEvery = 30 * time.Second

// mapObs is what our detours say right now about the relay a peer is pinned to.
type mapObs struct {
	pinned      netip.Addr
	cost        uint32
	listed, any bool
}

// mapWarrants decides on a transition only: the pinned relay was among
// our detours and now is not, or its cost doubled since we last saw it.
//
// No detours to the target at all (empty map, stale rows, target linked to
// nobody) is not a signal about the relay and does not warrant anything; the
// scheduled probe covers that case. This is a known limitation.
func mapWarrants(seenRelay netip.Addr, seenCost uint32, o mapObs) bool {
	if !o.pinned.IsValid() || !o.any || seenRelay != o.pinned {
		return false
	}
	if !o.listed {
		return true
	}
	return seenCost > 0 && uint64(o.cost) >= 2*uint64(seenCost)
}

// noteMap updates the baseline and, when mapWarrants says so and the
// limit allows, makes the next probeDue true. It reports whether it did.
func (i *HostInfo) noteMap(o mapObs, now time.Time) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()

	warn := mapWarrants(i.mapSeenRelay, i.mapSeenCost, o)
	if o.listed {
		i.mapSeenRelay, i.mapSeenCost = o.pinned, o.cost
	} else if warn {
		// One change gives one warning, not one per 30s until the relay is back.
		i.mapSeenRelay = netip.Addr{}
	}
	if !warn || now.Sub(i.mapWarnAt) < mapWarnEvery {
		return false
	}
	i.mapWarnAt = now
	i.lastProbeAt = time.Time{}
	return true
}

// dropChainsWhenSingleHop removes the chain legs when any live leg is direct or
// one-hop: a chain is the last resort (Р18) and never beats a working path,
// however small its round trip looks.
func dropChainsWhenSingleHop(live []probeLeg) []probeLeg {
	if !slices.ContainsFunc(live, func(l probeLeg) bool { return !l.isChain() }) {
		return live
	}
	return slices.DeleteFunc(live, probeLeg.isChain)
}
