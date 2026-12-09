package nebula

import (
	"math"
	"net/netip"
	"sort"
	"time"
)

// detour is one way this node may reach Target: through Relay. Chain is
// the second relay of a chain, set only when Target has no single-relay
// detour (README Р18).
type detour struct {
	Target, Relay, Chain netip.Addr
	CostUs               uint32
}

// maxDetoursPerTarget is how many relays a node takes from the map per
// target. Three survive one relay dying between map updates, and the
// handshake never tries more than that at once (051, the 24.08.2026
// c2d1–f5 incident: four relays at once kill the session).
const maxDetoursPerTarget = 3

// detourLinkMaxAge drops numbers a node measured too long ago. Nodes
// already report only paths younger than 3× path_probe_interval; this is
// the same bound for the fleet's 2m probe, so a node with a longer
// interval cannot feed stale links into everyone's detours.
const detourLinkMaxAge = 6 * time.Minute

// linkCostUs prices one link. Loss is weighted three times: a lost packet
// costs at least a retransmit, and a lossy path that looks fast is the
// one that breaks sessions.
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

// detourIndex is the direct links of a map snapshot, ready for lookups.
type detourIndex struct {
	links  map[netip.Addr]map[netip.Addr]uint32 // origin -> peer -> cost
	relays map[netip.Addr]bool                  // origins with am_relay
	nodes  []netip.Addr                         // every address seen, sorted
	// chainReady is Flags bit 1 of each origin: the only sign in the map
	// that a node may be a link of a chain (README Р18).
	chainReady map[netip.Addr]bool
}

// usableDetourEntry says whether e may serve as one hop of a detour:
// direct, answered, not fully lossy, and fresh both by arrival and by the
// age its owner measured it at.
func usableDetourEntry(origin netip.Addr, e linkEntryView, now time.Time) bool {
	if e.Via.IsValid() || e.ChainNext.IsValid() {
		return false
	}
	if !e.Peer.IsValid() || e.Peer == origin {
		return false
	}
	if e.RttUs == 0 || e.LossPermille >= 1000 {
		return false
	}
	return now.Sub(e.At) <= linkMapTTL && time.Duration(e.AgeS)*time.Second <= detourLinkMaxAge
}

func newDetourIndex(rows []linkRowView, now time.Time) *detourIndex {
	ix := &detourIndex{
		links:      make(map[netip.Addr]map[netip.Addr]uint32),
		relays:     make(map[netip.Addr]bool),
		chainReady: make(map[netip.Addr]bool),
	}
	seen := make(map[netip.Addr]struct{})
	for _, r := range rows {
		if !r.Origin.IsValid() {
			continue
		}
		seen[r.Origin] = struct{}{}
		ix.relays[r.Origin] = r.Flags&linkFlagAmRelay != 0
		ix.chainReady[r.Origin] = r.Flags&linkFlagChainReady != 0
		for _, e := range r.Entries {
			if usableDetourEntry(r.Origin, e, now) {
				ix.addLink(r.Origin, e)
				seen[e.Peer] = struct{}{}
			}
		}
	}
	ix.nodes = make([]netip.Addr, 0, len(seen))
	for a := range seen {
		ix.nodes = append(ix.nodes, a)
	}
	sort.Slice(ix.nodes, func(i, j int) bool { return ix.nodes[i].Compare(ix.nodes[j]) < 0 })
	return ix
}

// addLink keeps the cheaper of several uplinks to the same peer.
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

// link prices the direct link a–b: a's own row wins, b's row is the
// fallback (README Р14).
func (ix *detourIndex) link(a, b netip.Addr) (uint32, bool) {
	if c, ok := ix.links[a][b]; ok {
		return c, true
	}
	c, ok := ix.links[b][a]
	return c, ok
}

// detoursFor lists up to maxDetoursPerTarget cheapest relays from self to b.
func (ix *detourIndex) detoursFor(self, b netip.Addr) []detour {
	var out []detour
	for _, x := range ix.nodes {
		if x == self || x == b || !ix.relays[x] {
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

// chainDetoursFor finds two-relay detours self -> X -> Y -> b. It runs
// only when b has no single-relay detour (README Р18): chains are the last
// resort, and the X×Y search is the costliest part of the computation.
// Only nodes announcing chain readiness (Flags bit 1) take part, two to
// four of them in the fleet, so the search stays small.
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

// chainCandidates splits the chain-ready nodes into those self reaches
// directly (first links) and those reaching b directly (second links),
// both in address order, so the pair search never walks the whole fleet.
func (ix *detourIndex) chainCandidates(self, b netip.Addr) (firsts, seconds []netip.Addr) {
	for _, n := range ix.nodes {
		if n == self || n == b || !ix.chainReady[n] {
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

// sortChainDetours orders by cost, then Relay, then Chain, so equal maps
// always give the same chains.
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

// computeDetours turns a map snapshot into this node's own detours, per
// target. It is pure: the node calls it on a copy, off any lock (049b),
// and tests feed it tables.
func computeDetours(rows []linkRowView, self netip.Addr, now time.Time) map[netip.Addr][]detour {
	res := make(map[netip.Addr][]detour)
	if !self.IsValid() || len(rows) == 0 {
		return res
	}
	ix := newDetourIndex(rows, now)
	// Targets are every known node, not only the peers in self's own row:
	// a target with a closed direct path never shows up there (053).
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

// detoursTo gives single-relay detours to b, and chains only when there is
// none: a chain must never crowd out a single relay (README Р18).
func (ix *detourIndex) detoursTo(self, b netip.Addr) []detour {
	if d := ix.detoursFor(self, b); len(d) > 0 {
		return d
	}
	return ix.chainDetoursFor(self, b)
}
