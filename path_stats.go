package nebula

import (
	"math/bits"
	"net/netip"
	"slices"
	"time"
)

// pathKey names one path to a peer. The zero value is the direct path.
// Block 4 adds the second hop of a relay chain, block 5 the uplink number;
// the struct stays comparable so it keeps working as a map key.
type pathKey struct {
	relay netip.Addr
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

// key returns the path this leg measured.
func (l probeLeg) key() pathKey {
	return pathKey{relay: l.relay}
}

// notePathRound files a finished round under each path it measured and forgets
// the paths it did not offer, so a relay that went away cannot be chosen later
// on stale numbers.
func (i *HostInfo) notePathRound(p *pathProbeState) {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	if i.pathStats == nil {
		i.pathStats = map[pathKey]pathStat{}
	}
	offered := make(map[pathKey]struct{}, len(p.legs))
	for _, l := range p.legs {
		k := l.key()
		offered[k] = struct{}{}
		s := i.pathStats[k]
		s.record(l.rtt, l.got, p.started)
		i.pathStats[k] = s
	}
	for k := range i.pathStats {
		if _, ok := offered[k]; !ok {
			delete(i.pathStats, k)
		}
	}
}

// pathTypical returns what the path usually costs. It takes probeMu, so it
// must not be called with the lock already held.
func (i *HostInfo) pathTypical(k pathKey) (time.Duration, bool) {
	i.probeMu.Lock()
	defer i.probeMu.Unlock()
	return i.pathStats[k].typical()
}
