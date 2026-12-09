package nebula

import (
	"math"
	"slices"
	"time"
)

// buildLinkEntries turns path statistics into report entries. Paths that
// never answered have no RTT to report and are left out; so are numbers
// older than maxAge, which describe a path that is no longer probed.
func buildLinkEntries(hosts []*HostInfo, now time.Time, maxAge time.Duration) []*LinkEntry {
	if maxAge <= 0 {
		return nil
	}
	sorted := slices.Clone(hosts)
	slices.SortFunc(sorted, func(a, b *HostInfo) int {
		return a.vpnAddrs[0].Compare(b.vpnAddrs[0])
	})
	var out []*LinkEntry
	for _, h := range sorted {
		for _, s := range h.pathSnapshots(now) {
			if !s.haveTypical || s.age > maxAge {
				continue
			}
			out = append(out, linkEntryFor(h, s))
		}
	}
	return out
}

// linkEntryFor builds one report entry; the caller has already checked that
// the snapshot has a measured RTT.
func linkEntryFor(h *HostInfo, s pathSnapshot) *LinkEntry {
	return &LinkEntry{
		Peer:         protoAddrOrNil(h.vpnAddrs[0]),
		Via:          protoAddrOrNil(s.key.relay),
		RttUs:        uint32(min(s.typical.Microseconds(), math.MaxUint32)),
		LossPermille: uint32(math.Round(s.loss * 1000)),
		AgeS:         uint32(min(int64(s.age/time.Second), math.MaxUint32)),
	}
}

// linkReportMinGap keeps a flapping path from turning the report into a
// flood: at most one unscheduled report per 5 seconds (README Р9).
const linkReportMinGap = 5 * time.Second

// linkReportGate decides whether an unscheduled report may go now. It has no
// lock: only the report loop goroutine touches it.
type linkReportGate struct {
	last time.Time
}

// allow says whether a report may go now, and if not, how long to wait.
func (g *linkReportGate) allow(now time.Time) (ok bool, wait time.Duration) {
	if g.last.IsZero() || now.Sub(g.last) >= linkReportMinGap {
		return true, 0
	}
	return false, linkReportMinGap - now.Sub(g.last)
}

// sent records that a report went out, scheduled or not.
func (g *linkReportGate) sent(now time.Time) {
	g.last = now
}
