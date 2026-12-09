package nebula

import (
	"cmp"
	"math/bits"
	"net/netip"
	"slices"
	"time"

	"github.com/rcrowley/go-metrics"
)

// pathKey names one path to a peer. The zero value is the direct path.
// Block 4 adds the second hop of a relay chain, block 5 the uplink number;
// the struct stays comparable so it keeps working as a map key.
type pathKey struct {
	relay netip.Addr
	// chainNext is the second relay when the path is a chain through relay.
	// A chain and a one-hop path through the same first relay are two paths,
	// so their numbers are kept apart.
	chainNext netip.Addr
	// uplink is the listen.uplinks socket a direct path leaves from, and is
	// set for the direct path only. A path through a relay rides the tunnel to
	// that relay, whose own probe picks its uplink; keying the relay path by
	// that uplink would wipe its numbers every time the tunnel to the relay
	// changed channel, so relay keys always carry uplink 0.
	uplink uint8
}

// pathOutcomeRounds is how many rounds the loss ratio looks back over.
const pathOutcomeRounds = 10

// pathStat is what one path has recently done. It holds no slices or
// pointers, so copying it is a deep copy: readers on other goroutines take a
// copy under probeMu and look at it after letting go of the lock.
type pathStat struct {
	answered  [pathProbeRounds]time.Duration // oldest first
	nAnswered uint8
	outcomes  uint16 // bit 0 is the newest round; a set bit is a lost round
	rounds    uint8  // rounds seen, capped at pathOutcomeRounds
	lastAt    time.Time
}

// record files one round. A lost round leaves the remembered RTTs alone, so a
// single silence never changes what the path usually costs; it only shows up
// in the loss ratio. lastAt is the time of the last ROUND, not of the last
// answer, so a reader can tell a path that was measured from one that was not.
func (s *pathStat) record(rtt time.Duration, got bool, at time.Time) {
	s.outcomes <<= 1
	if !got {
		s.outcomes |= 1
	}
	s.outcomes &= 1<<pathOutcomeRounds - 1
	if s.rounds < pathOutcomeRounds {
		s.rounds++
	}
	s.lastAt = at
	if !got {
		return
	}
	if int(s.nAnswered) < len(s.answered) {
		s.answered[s.nAnswered] = rtt
		s.nAnswered++
		return
	}
	copy(s.answered[:], s.answered[1:])
	s.answered[len(s.answered)-1] = rtt
}

// typical returns what the path usually costs: the median of the answered
// rounds remembered for it. A median rather than a mean because one bad round
// should not drag the answer, which is the whole point of looking back at all.
func (s pathStat) typical() (time.Duration, bool) {
	if s.nAnswered == 0 {
		return 0, false
	}
	v := make([]time.Duration, s.nAnswered)
	copy(v, s.answered[:s.nAnswered])
	slices.Sort(v)
	return v[len(v)/2], true
}

// lossRatio is the share of the last pathOutcomeRounds rounds that got no
// answer.
func (s pathStat) lossRatio() float64 {
	if s.rounds == 0 {
		return 0
	}
	return float64(bits.OnesCount16(s.outcomes)) / float64(s.rounds)
}

// key returns the path this leg measured. The uplink is part of the key only
// for a direct leg; see pathKey.uplink.
func (l probeLeg) key() pathKey {
	if l.relay.IsValid() {
		return pathKey{relay: l.relay, chainNext: l.chainNext}
	}
	return pathKey{uplink: l.uplink}
}

// notePathRound files a finished round under each path it measured and forgets
// the paths it did not offer, so a relay that went away cannot be chosen later
// on stale numbers. It reports whether any leg changed notably (see
// pathChangedNotably), so the caller can send an unscheduled link report.
func (i *HostInfo) notePathRound(p *pathProbeState) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.pathStats == nil {
		i.pathStats = map[pathKey]pathStat{}
	}
	offered := make(map[pathKey]struct{}, len(p.legs))
	notable := false
	for _, l := range p.legs {
		k := l.key()
		offered[k] = struct{}{}
		s := i.pathStats[k]
		before := s
		s.record(l.rtt, l.got, p.started)
		i.pathStats[k] = s
		if pathChangedNotably(before, s) {
			notable = true
		}
	}
	for k := range i.pathStats {
		if _, ok := offered[k]; !ok {
			delete(i.pathStats, k)
		}
	}
	return notable
}

// pathChangedNotably reports a change the lighthouses should hear about
// before the next scheduled report: the path stopped answering, or its
// typical RTT at least doubled. A path seen for the first time is not a
// change, and neither is a recovery: the next report carries it anyway.
func pathChangedNotably(before, after pathStat) bool {
	if before.rounds == 0 {
		return false
	}
	// Bit 0 of outcomes is the newest round and a set bit is a lost round.
	if before.outcomes&1 == 0 && after.outcomes&1 == 1 {
		return true
	}
	b, okB := before.typical()
	a, okA := after.typical()
	return okB && okA && a >= 2*b
}

// copyPathStats returns a copy of the statistics. pathStat holds no
// slices, so copying the map values is a deep copy.
func (i *HostInfo) copyPathStats() map[pathKey]pathStat {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if len(i.pathStats) == 0 {
		return nil
	}
	out := make(map[pathKey]pathStat, len(i.pathStats))
	for k, s := range i.pathStats {
		out[k] = s
	}
	return out
}

// adoptPathStats installs stats carried from a previous tunnel, unless
// this tunnel has already measured something of its own: its own numbers
// are newer than anything the old tunnel knew.
func (i *HostInfo) adoptPathStats(stats map[pathKey]pathStat) {
	if len(stats) == 0 {
		return
	}
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if len(i.pathStats) > 0 {
		return
	}
	i.pathStats = stats
}

// pathTypical returns what the path usually costs. It takes probeMu, so it
// must not be called with the lock already held.
func (i *HostInfo) pathTypical(k pathKey) (time.Duration, bool) {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	return i.pathStats[k].typical()
}

// pathSnapshot is a copy of one path's numbers, taken under probeMu so
// that the status server, metrics and the link report never hold the
// lock while they format or send.
type pathSnapshot struct {
	key         pathKey
	typical     time.Duration
	haveTypical bool
	loss        float64
	age         time.Duration
}

// pathSnapshots copies every remembered path. Direct paths come first by
// uplink and relays follow by address, so that status.json does not reorder
// itself between two requests.
func (i *HostInfo) pathSnapshots(now time.Time) []pathSnapshot {
	i.probeMu.Lock()
	out := make([]pathSnapshot, 0, len(i.pathStats))
	for k, s := range i.pathStats {
		snap := pathSnapshot{key: k, loss: s.lossRatio(), age: max(now.Sub(s.lastAt), 0)}
		snap.typical, snap.haveTypical = s.typical()
		out = append(out, snap)
	}
	i.probeMu.Unlock()
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b pathSnapshot) int {
		// The zero Addr sorts before any valid one, which puts direct first.
		if c := a.key.relay.Compare(b.key.relay); c != 0 {
			return c
		}
		if c := a.key.chainNext.Compare(b.key.chainNext); c != 0 {
			return c
		}
		return cmp.Compare(a.key.uplink, b.key.uplink)
	})
	return out
}

// currentPathKey names the path traffic takes right now, in the same order
// describePeerPath and the send path use. It needs no probeMu: everything it
// reads is atomic or under the relay state's own lock.
func (i *HostInfo) currentPathKey() (pathKey, bool) {
	if pin := i.PinnedRelay(); pin.IsValid() {
		return pathKey{relay: pin, chainNext: i.PinnedChainNext()}, true
	}
	if remote, uplink := i.GetRemoteVia(); remote.IsValid() {
		return pathKey{uplink: uplink}, true
	}
	if ips := i.relayState.CopyRelayIps(); len(ips) > 0 {
		return pathKey{relay: ips[0]}, true
	}
	return pathKey{}, false
}

// statFor finds the numbers of path k. currentPathKey knows only the relay a
// pin names, not whether the path through it is a chain, so a miss falls back
// to the one path with that relay. The caller holds probeMu.
func (i *HostInfo) statFor(k pathKey) (pathStat, bool) {
	if s, ok := i.pathStats[k]; ok || !k.relay.IsValid() {
		return s, ok
	}
	for pk, s := range i.pathStats {
		if pk.relay == k.relay {
			return s, true
		}
	}
	return pathStat{}, false
}

// lossyPathRatio is where a path starts to count as lossy for
// path.peers_lossy (README Р6: 5 %).
const lossyPathRatio = 0.05

// countPathPeers counts the peers whose current path has been measured, and
// of those the ones whose current path is lossy. A peer with no current path
// is counted nowhere, and numbers for a path traffic does not use say nothing
// about the peer.
func countPathPeers(hosts []*HostInfo) (measured, lossy int) {
	for _, h := range hosts {
		k, ok := h.currentPathKey()
		if !ok {
			continue
		}
		h.probeMu.Lock()
		s, have := h.statFor(k)
		h.probeMu.Unlock()
		if !have {
			continue
		}
		measured++
		if s.lossRatio() >= lossyPathRatio {
			lossy++
		}
	}
	return measured, lossy
}

// emitPathStats publishes the two summary gauges. The hosts are collected
// under the hostmap lock and counted after it is released, so counting never
// holds the whole swarm still.
func (hm *HostMap) emitPathStats() {
	hosts := hm.uniqueHosts()
	measured, lossy := countPathPeers(hosts)
	metrics.GetOrRegisterGauge("path.peers_measured", nil).Update(int64(measured))
	metrics.GetOrRegisterGauge("path.peers_lossy", nil).Update(int64(lossy))
}

// uniqueHosts returns each HostInfo once. Hosts is keyed by every vpn address
// of a peer, so a multi-address peer would otherwise be counted twice.
func (hm *HostMap) uniqueHosts() []*HostInfo {
	hm.RLock()
	defer hm.RUnlock()
	seen := make(map[*HostInfo]struct{}, len(hm.Hosts))
	hosts := make([]*HostInfo, 0, len(hm.Hosts))
	for _, h := range hm.Hosts {
		if _, dup := seen[h]; !dup {
			seen[h] = struct{}{}
			hosts = append(hosts, h)
		}
	}
	return hosts
}
