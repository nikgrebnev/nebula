package nebula

import (
	"math"
	"net/netip"
	"sort"
	"time"
)

// detour describes one path from this node to Target via Relay (and Chain as
// the second relay when Target has no single-relay detour).
type detour struct {
	Target, Relay, Chain netip.Addr
	CostUs               uint32
}

// maxDetoursPerTarget caps how many relays a node computes from the map per
// target. Keeping up to three survives a relay failing between map updates
// while keeping handshake and probe fan-out bounded.
const maxDetoursPerTarget = 3

// detourLinkMaxAge rejects measurements older than 6 minutes (3x a typical 2m
// path_probe_interval) so a node with a very long probe interval cannot feed
// stale links into peer detour calculations.
const detourLinkMaxAge = 6 * time.Minute

// linkCostUs prices a single direct hop. Loss is weighted 3x because packet
// loss triggers retransmissions and stalls interactive/bulk flows far more than
// modestly higher latency.
func linkCostUs(rttUs, lossPermille uint32) uint32 {
	if lossPermille > 1000 {
		lossPermille = 1000
	}
	c := uint64(rttUs) * (1000 + 3*uint64(lossPermille)) / 1000
	if c > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(c)
}

func addCostUs(a, b uint32) uint32 {
	s := uint64(a) + uint64(b)
	if s > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(s)
}

// detourIndex holds pre-filtered direct link costs from a link-map snapshot.
type detourIndex struct {
	links map[netip.Addr]map[netip.Addr]uint32 // origin -> peer -> cost
	// dead records fresh 100%-loss direct measurements so symmetric fallback
	// in link(a, b) does not resurrect a link that a proved dead.
	dead   map[netip.Addr]map[netip.Addr]bool
	relays map[netip.Addr]bool // origins advertising am_relay && !lowMTU
	nodes  []netip.Addr        // every address seen, sorted
	// relayNodes and chainNodes are pre-filtered and sorted so detour searches
	// never scan non-relay peers.
	relayNodes []netip.Addr
	chainNodes []netip.Addr
	// chainReady reflects Flags bit 1 (am_relay && !lowMTU && non-empty chain_peers).
	chainReady map[netip.Addr]bool
}

// freshDirectEntry reports whether e is a fresh direct measurement (alive or
// 100%-loss), accounting for both the reporting node's AgeS and time held in the map.
func freshDirectEntry(origin netip.Addr, e linkEntryView, now time.Time) bool {
	if e.Via.IsValid() || e.ChainNext.IsValid() {
		return false
	}
	if !e.Peer.IsValid() || e.Peer == origin {
		return false
	}
	held := max(now.Sub(e.At), 0)
	if held > linkMapTTL {
		return false
	}
	return time.Duration(e.AgeS)*time.Second+held <= detourLinkMaxAge
}

// usableDetourEntry reports whether e can serve as one hop of a detour:
// direct, answered, not 100%-lossy, and fresh.
func usableDetourEntry(origin netip.Addr, e linkEntryView, now time.Time) bool {
	if !freshDirectEntry(origin, e, now) {
		return false
	}
	return e.RttUs != 0 && e.LossPermille < 1000
}

func newDetourIndex(rows []linkRowView, now time.Time) *detourIndex {
	ix := &detourIndex{
		links:      make(map[netip.Addr]map[netip.Addr]uint32),
		dead:       make(map[netip.Addr]map[netip.Addr]bool),
		relays:     make(map[netip.Addr]bool),
		chainReady: make(map[netip.Addr]bool),
	}
	seen := make(map[netip.Addr]struct{})
	for _, r := range rows {
		if !r.Origin.IsValid() {
			continue
		}
		seen[r.Origin] = struct{}{}
		lowMTU := r.Flags&linkFlagLowMTU != 0
		isRelay := r.Flags&linkFlagAmRelay != 0 && !lowMTU
		ix.relays[r.Origin] = isRelay
		ix.chainReady[r.Origin] = isRelay && r.Flags&linkFlagChainReady != 0
		for _, e := range r.Entries {
			if usableDetourEntry(r.Origin, e, now) {
				ix.addLink(r.Origin, e)
				seen[e.Peer] = struct{}{}
			} else if freshDirectEntry(r.Origin, e, now) && e.LossPermille >= 1000 {
				ix.markDead(r.Origin, e.Peer)
			}
		}
	}
	ix.nodes = make([]netip.Addr, 0, len(seen))
	for a := range seen {
		ix.nodes = append(ix.nodes, a)
	}
	sort.Slice(ix.nodes, func(i, j int) bool { return ix.nodes[i].Compare(ix.nodes[j]) < 0 })
	for _, a := range ix.nodes {
		if ix.relays[a] {
			ix.relayNodes = append(ix.relayNodes, a)
		}
		if ix.chainReady[a] {
			ix.chainNodes = append(ix.chainNodes, a)
		}
	}
	return ix
}

func (ix *detourIndex) markDead(origin, peer netip.Addr) {
	row := ix.dead[origin]
	if row == nil {
		row = make(map[netip.Addr]bool)
		ix.dead[origin] = row
	}
	row[peer] = true
}

// addLink keeps the cheapest direct cost between origin and e.Peer.
func (ix *detourIndex) addLink(origin netip.Addr, e linkEntryView) {
	row := ix.links[origin]
	if row == nil {
		row = make(map[netip.Addr]uint32)
		ix.links[origin] = row
	}
	cost := linkCostUs(e.RttUs, e.LossPermille)
	if old, ok := row[e.Peer]; !ok || cost < old {
		row[e.Peer] = cost
	}
}

// link returns the direct link cost for a-b: a's own measurement wins, and b's
// measurement is used as symmetric fallback unless a recorded a fresh 100%-loss
// tombstone for b.
func (ix *detourIndex) link(a, b netip.Addr) (uint32, bool) {
	if c, ok := ix.links[a][b]; ok {
		return c, true
	}
	if ix.dead[a][b] {
		return 0, false
	}
	c, ok := ix.links[b][a]
	return c, ok
}

// detoursFor returns up to maxDetoursPerTarget cheapest single-relay detours
// from self to b.
func (ix *detourIndex) detoursFor(self, b netip.Addr) []detour {
	var out []detour
	for _, x := range ix.relayNodes {
		if x == self || x == b {
			continue
		}
		ax, ok1 := ix.link(self, x)
		if !ok1 {
			continue
		}
		xb, ok2 := ix.link(x, b)
		if !ok2 {
			continue
		}
		out = append(out, detour{Target: b, Relay: x, CostUs: addCostUs(ax, xb)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CostUs != out[j].CostUs {
			return out[i].CostUs < out[j].CostUs
		}
		return out[i].Relay.Compare(out[j].Relay) < 0
	})
	if len(out) > maxDetoursPerTarget {
		out = out[:maxDetoursPerTarget]
	}
	return out
}

// chainDetoursFor computes two-relay detours self -> X -> Y -> b. Only invoked
// when b has no single-relay detour so chains remain a strict last resort and
// the candidate search stays restricted to chain-ready relays.
func (ix *detourIndex) chainDetoursFor(self, b netip.Addr) []detour {
	firsts, seconds := ix.chainCandidates(self, b)
	var out []detour
	for _, x := range firsts {
		ax, _ := ix.link(self, x)
		for _, y := range seconds {
			if y == x {
				continue
			}
			xy, ok := ix.link(x, y)
			if !ok {
				continue
			}
			yb, _ := ix.link(y, b)
			out = append(out, detour{Target: b, Relay: x, Chain: y, CostUs: addCostUs(addCostUs(ax, xy), yb)})
		}
	}
	sortChainDetours(out)
	if len(out) > maxDetoursPerTarget {
		out = out[:maxDetoursPerTarget]
	}
	return out
}

func (ix *detourIndex) chainCandidates(self, b netip.Addr) (firsts, seconds []netip.Addr) {
	for _, n := range ix.chainNodes {
		if n == self || n == b {
			continue
		}
		if _, ok := ix.link(self, n); ok {
			firsts = append(firsts, n)
		}
		if _, ok := ix.link(n, b); ok {
			seconds = append(seconds, n)
		}
	}
	return firsts, seconds
}

func sortChainDetours(ds []detour) {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].CostUs != ds[j].CostUs {
			return ds[i].CostUs < ds[j].CostUs
		}
		if c := ds[i].Relay.Compare(ds[j].Relay); c != 0 {
			return c < 0
		}
		return ds[i].Chain.Compare(ds[j].Chain) < 0
	})
}

// computeDetours computes this node's detours per target from an immutable
// link-map snapshot: single-relay detours when available, or two-relay chains
// only when no single-relay detour exists.
func computeDetours(rows []linkRowView, self netip.Addr, now time.Time) map[netip.Addr][]detour {
	res := make(map[netip.Addr][]detour)
	if !self.IsValid() || len(rows) == 0 {
		return res
	}
	ix := newDetourIndex(rows, now)
	// Consider every known node, not just peers in self's own row, because a
	// target whose direct path is broken will not appear in self's direct row.
	for _, b := range ix.nodes {
		if b == self {
			continue
		}
		if d := ix.detoursTo(self, b); len(d) > 0 {
			res[b] = d
		}
	}
	return res
}

func (ix *detourIndex) detoursTo(self, b netip.Addr) []detour {
	if d := ix.detoursFor(self, b); len(d) > 0 {
		return d
	}
	return ix.chainDetoursFor(self, b)
}
