package nebula

import (
	"cmp"
	"math/bits"
	"net/netip"
	"slices"
	"time"

	"github.com/rcrowley/go-metrics"
)

// pathKey identifies one candidate path to a peer. An invalid relay represents
// a direct path over the named local uplink.
type pathKey struct {
	relay     netip.Addr
	chainNext netip.Addr // second relay when the path is a 2-hop chain through relay
	// uplink is the listen.uplinks socket for direct paths only. Relayed paths
	// ride the tunnel to the relay (whose own probe picks its uplink), so
	// relay keys always carry uplink 0.
	uplink uint8
}

// pathOutcomeRounds is the sliding window length used for loss ratio calculations.
const pathOutcomeRounds = 10

// pathStat holds rolling RTT and loss history for one candidate path.
// It contains no pointers or slices so struct assignment is a deep copy.
type pathStat struct {
	answered  [pathProbeRounds]time.Duration // oldest first
	nAnswered uint8
	outcomes  uint16 // bit 0 is the newest round; a set bit indicates a lost round
	rounds    uint8  // total rounds recorded, capped at pathOutcomeRounds
	lastAt    time.Time
}

// record updates the path statistics with the outcome of a single probe round.
// Lost rounds affect the loss ratio and lastAt without erasing remembered RTTs.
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

// typical returns the median RTT across the last answered rounds.
func (s pathStat) typical() (time.Duration, bool) {
	if s.nAnswered == 0 {
		return 0, false
	}
	v := make([]time.Duration, s.nAnswered)
	copy(v, s.answered[:s.nAnswered])
	slices.Sort(v)
	return v[len(v)/2], true
}

// lossRatio returns the fraction of the last pathOutcomeRounds rounds that timed out.
func (s pathStat) lossRatio() float64 {
	if s.rounds == 0 {
		return 0
	}
	return float64(bits.OnesCount16(s.outcomes)) / float64(s.rounds)
}

// key returns the pathKey represented by this probe leg.
// Uplink is part of the key only for direct legs.
func (l probeLeg) key() pathKey {
	if l.relay.IsValid() {
		return pathKey{relay: l.relay, chainNext: l.chainNext}
	}
	return pathKey{uplink: l.uplink}
}

// notePathRound records a finished round under each path measured and prunes
// paths that were no longer offered so removed relays do not retain stale stats.
// Returns true when any path changed notably (see pathChangedNotably) so the
// caller can nudge an unscheduled LinkReport.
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

// pathChangedNotably reports a degradation worth reporting ahead of the next
// periodic LinkReport: a path stopped answering or its median RTT doubled.
func pathChangedNotably(before, after pathStat) bool {
	if before.rounds == 0 {
		return false
	}
	if before.outcomes&1 == 0 && after.outcomes&1 == 1 {
		return true
	}
	b, okB := before.typical()
	a, okA := after.typical()
	return okB && okA && a >= 2*b
}

// copyPathStats returns a snapshot copy of this HostInfo's path statistics.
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

// adoptPathStats installs stats carried from a replaced HostInfo unless this
// HostInfo has already collected newer measurements of its own.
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

// pathTypical returns the rolling median RTT for path k.
func (i *HostInfo) pathTypical(k pathKey) (time.Duration, bool) {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	return i.pathStats[k].typical()
}

// pathCleanForReturn reports whether path k answered all of the last
// pathProbeRounds consecutive rounds with zero loss, preventing premature
// return from a pinned relay to a still-flapping direct path.
func (i *HostInfo) pathCleanForReturn(k pathKey) bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	s, ok := i.pathStats[k]
	if !ok || s.rounds < pathProbeRounds || s.nAnswered < pathProbeRounds {
		return false
	}
	mask := uint16((1 << pathProbeRounds) - 1)
	return s.outcomes&mask == 0
}

// allDirectLegsDead reports whether at least one direct leg has been measured
// for this peer and every measured direct leg missed its latest probe round.
func (i *HostInfo) allDirectLegsDead() bool {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	seen := false
	for k, s := range i.pathStats {
		if k.relay.IsValid() || s.rounds == 0 {
			continue
		}
		seen = true
		if s.outcomes&1 == 0 {
			return false
		}
	}
	return seen
}

// pathSnapshot is a lock-free copy of one path's measurements for export.
type pathSnapshot struct {
	key         pathKey
	typical     time.Duration
	haveTypical bool
	loss        float64
	age         time.Duration
}

// pathSnapshots returns all recorded paths sorted with direct first, followed by
// relay VPN addresses in ascending order.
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

// currentPathKey returns the path traffic currently uses for this peer.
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

// statFor looks up path statistics for k, falling back to any recorded path
// through k.relay when k.chainNext is unset (e.g., an unpinned relay-only peer).
// Caller holds probeMu.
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

// lossyPathRatio is the threshold (5%) at which a peer's active path counts as lossy.
const lossyPathRatio = 0.05

// countPathPeers counts peers whose active path has been measured, and how many
// of those active paths are experiencing loss at or above lossyPathRatio.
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

// uniqueHosts returns each distinct primary HostInfo once (multi-IP peers appear
// under multiple keys in HostMap.Hosts).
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

// emitPathStats publishes summary gauges for measured and lossy active peer paths.
func (hm *HostMap) emitPathStats() {
	measured, lossy := countPathPeers(hm.uniqueHosts())
	metrics.GetOrRegisterGauge("path.peers_measured", nil).Update(int64(measured))
	metrics.GetOrRegisterGauge("path.peers_lossy", nil).Update(int64(lossy))
}
