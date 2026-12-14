package nebula

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Path probing measures every candidate path to a peer (the direct remote and
// each established relay) and pins traffic onto the fastest path.
//
// Handshake-time path selection is inherently biased toward direct routes: a
// direct handshake packet goes out immediately, whereas a relayed handshake
// first completes CreateRelayRequest/CreateRelayResponse and starts a full RTT
// behind. Active probing puts every candidate path on equal footing by echoing
// tagged TestRequest payloads and comparing rolling medians across rounds.
//
// Because replies return along whichever path the peer chooses, each leg
// measures (our outbound path) + (peer's return path). That return leg is shared
// across every leg of a round, so differences between legs directly reflect
// outbound path quality.
const (
	// pathProbeWait is how long a probe round stays open before unanswered legs
	// are treated as lost.
	pathProbeWait = 3 * time.Second

	// emergencyProbeCooldown rate-limits immediate failover probes triggered when
	// an active primary tunnel stops receiving replies.
	emergencyProbeCooldown = 5 * time.Second

	// pathProbePayloadLen is [8 bytes round][8 bytes leg index].
	pathProbePayloadLen = 16

	// pathProbeRounds is the rolling median window used when comparing paths so
	// single-sample jitter on an unstable link does not flap traffic back and forth.
	pathProbeRounds = 3
)

// probeLeg is one candidate path measured during a probe round.
type probeLeg struct {
	// relay is the relay this leg traverses. An invalid address means the direct remote.
	relay netip.Addr
	// uplink is the listen.uplinks socket a direct leg leaves from; relay legs ignore it.
	uplink uint8
	rtt    time.Duration
	got    bool
}

// pathProbeState tracks an in-flight probe round for one peer.
type pathProbeState struct {
	round   uint64
	started time.Time
	legs    []probeLeg
	// measureOnly marks a single-path round that records RTT/loss statistics
	// without making a path selection decision.
	measureOnly bool
}

// hasRelay reports whether this peer still lists addr in its relays slice.
// Unlike CopyRelayIps it allocates nothing, making it safe on the hot send path.
func (rs *RelayState) hasRelay(addr netip.Addr) bool {
	rs.RLock()
	defer rs.RUnlock()
	return slices.Contains(rs.relays, addr)
}

// PinnedRelay returns the relay traffic for this peer is currently pinned to,
// or the zero Addr when traffic follows the normal direct-first rules.
func (i *HostInfo) PinnedRelay() netip.Addr {
	if p := i.pinnedRelay.Load(); p != nil {
		return *p
	}
	return netip.Addr{}
}

// pinRelay pins traffic for this peer through addr even when a direct remote
// exists. Passing the zero Addr clears the pin.
func (i *HostInfo) pinRelay(addr netip.Addr) {
	if !addr.IsValid() {
		i.pinnedRelay.Store(nil)
		return
	}
	i.pinnedRelay.Store(&addr)
}

// moveToUplink points the direct remote at another uplink while preserving its
// address. CompareAndSwap ensures a concurrent roam is never overwritten with
// a stale address. Returns the previous uplink and true if moved.
func (i *HostInfo) moveToUplink(up uint8) (uint8, bool) {
	cur := i.remote.Load()
	if cur == nil || !cur.addr.IsValid() || cur.uplink == up {
		return 0, false
	}
	return cur.uplink, i.remote.CompareAndSwap(cur, &remoteVia{addr: cur.addr, uplink: up})
}

// emergencyProbeCanStart reports whether a silent tunnel may trigger an immediate
// failover probe without stamping lastEmergencyProbeAt yet.
func (i *HostInfo) emergencyProbeCanStart(now time.Time, cooldown time.Duration) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.probe != nil {
		return false
	}
	return i.lastEmergencyProbeAt.IsZero() || now.Sub(i.lastEmergencyProbeAt) >= cooldown
}

// emergencyProbeDue stamps an emergency failover probe if cooldown has elapsed.
func (i *HostInfo) emergencyProbeDue(now time.Time, cooldown time.Duration) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.probe != nil {
		return false
	}
	if !i.lastEmergencyProbeAt.IsZero() && now.Sub(i.lastEmergencyProbeAt) < cooldown {
		return false
	}
	i.lastEmergencyProbeAt = now
	i.lastProbeAt = now
	return true
}

// hasAlternatePath reports whether a peer has at least two candidate paths
// (multiple direct uplinks, direct plus relay, or multiple relays) worth
// running an emergency failover probe over.
func hasAlternatePath(hostinfo *HostInfo, uplinks int, relays []netip.Addr) bool {
	paths := len(relays)
	if hostinfo.GetRemote().IsValid() {
		paths += max(uplinks, 1)
	}
	return paths >= 2
}

// probeDue reports whether a new round is due and stamps lastProbeAt when true.
// Stamping before replies arrive ensures an unresponsive peer is not probed on every tick.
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

// startPathProbe opens a round over every direct uplink (at least 1) and the
// supplied relays, returning a copy of the legs to transmit. Returns nil only
// when no path exists.
//
// Single-path peers are still probed in measureOnly mode so RTT and loss metrics
// are collected consistently for every active tunnel without altering routing.
func (i *HostInfo) startPathProbe(round uint64, now time.Time, relays []netip.Addr, uplinks int) []probeLeg {
	uplinks = max(uplinks, 1)
	legs := make([]probeLeg, 0, len(relays)+uplinks)
	if i.GetRemote().IsValid() {
		// Direct legs come first in uplink order.
		for k := range uplinks {
			legs = append(legs, probeLeg{uplink: uint8(k)})
		}
	}
	for _, r := range relays {
		legs = append(legs, probeLeg{relay: r})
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

// pathProbePayload encodes the round and leg index echoed back by the peer.
func pathProbePayload(round uint64, leg int) []byte {
	p := make([]byte, pathProbePayloadLen)
	binary.BigEndian.PutUint64(p[:8], round)
	binary.BigEndian.PutUint64(p[8:], uint64(leg))
	return p
}

// notePathProbeReply matches an echoed TestReply payload against the active probe round.
// Unrelated TestReply packets (such as empty keepalive replies) are ignored.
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
		// Preserve the first arrival as the true RTT measurement.
		return
	}
	i.probe.legs[leg].got = true
	i.probe.legs[leg].rtt = now.Sub(i.probe.started)
}

// takePathProbe returns and clears a finished round, or returns nil if the round
// is still open (legs still pending and pathProbeWait has not elapsed).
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

// takeSilentPathProbe returns an in-flight round early when a tunnel is silent
// (about to enter pendingDeletion) and at least one alternate leg has already
// answered, allowing failover before pending_deletion_interval expires.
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

// best returns the fastest leg that answered in this round.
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

// carryPathPreference copies a measured relay pin and rolling path statistics
// onto a replacement HostInfo during re-handshake or primary swap.
// Only one probeMu is acquired at a time so concurrent carries cannot deadlock.
func carryPathPreference(prev, next *HostInfo) {
	if prev == nil || next == nil || prev == next {
		return
	}
	if pin := prev.PinnedRelay(); pin.IsValid() {
		next.pinRelay(pin)
	}
	next.adoptPathStats(prev.copyPathStats())
}

// carries reports whether path k was included in this round.
func (p *pathProbeState) carries(k pathKey) bool {
	for _, l := range p.legs {
		if l.matches(k) {
			return true
		}
	}
	return false
}

// matches reports whether this leg represents path k.
func (l probeLeg) matches(k pathKey) bool {
	if l.relay != k.relay {
		return false
	}
	return k.relay.IsValid() || l.uplink == k.uplink
}

// leg returns the answered measurement for path k.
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

// describe formats all legs in the round for diagnostic logging.
// When multiple direct uplinks are measured, each is labeled direct@<uplink>.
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

// directLegs counts the direct legs in the round (one per uplink).
func (p *pathProbeState) directLegs() int {
	n := 0
	for _, l := range p.legs {
		if !l.relay.IsValid() {
			n++
		}
	}
	return n
}

// chooseLeg selects the winning path from answered legs in a probe round.
//
// With spreadPct <= 0 this returns the single fastest leg. When spreadPct > 0,
// any leg within spreadPct percent of the fastest counts as equally good, and
// relay ties are broken by a stable per-pair seed so different pairs spread
// across equivalent relays instead of concentrating onto one single point of
// failure while any given pair stays put across rounds and restarts.
//
// A direct path within the cutoff always wins over relays so third-node relay
// capacity is never consumed unnecessarily.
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

	// Cutoff is inclusive so exact ties are admitted and the fastest path is
	// never excluded by integer division rounding.
	cutoff := best.rtt + best.rtt*time.Duration(spreadPct)/100

	var (
		equals     []probeLeg
		bestDirect probeLeg
		haveDirect bool
	)
	for _, l := range legs {
		if !l.got || l.rtt > cutoff {
			continue
		}
		if !l.relay.IsValid() {
			if !haveDirect || l.rtt < bestDirect.rtt {
				bestDirect = l
				haveDirect = true
			}
			continue
		}
		equals = append(equals, l)
	}
	if haveDirect {
		return bestDirect, true
	}
	if len(equals) <= 1 {
		return best, true
	}

	// Sort by relay address so selection is independent of the order legs were
	// appended and stays stable for a given pair across rounds and restarts.
	slices.SortFunc(equals, func(a, b probeLeg) int {
		return a.relay.Compare(b.relay)
	})
	return equals[seed%uint64(len(equals))], true
}
