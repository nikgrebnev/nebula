package nebula

import (
	"encoding/json"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nodeHosts makes a node whose only lighthouse is 10.128.0.2; the top-level
// static_host_map key closes the lighthouse block it is appended to.
const nodeHosts = "  hosts:\n    - \"10.128.0.2\"\nstatic_host_map:\n  \"10.128.0.2\": [\"1.2.3.4:4242\"]\n"

var (
	nmX = "10.128.0.20"
	nmB = "10.128.0.21"
	nmC = "10.128.0.22"
)

func nodeMapPush(t *testing.T, origin string, seq uint64, links ...*LinkEntry) []byte {
	d := &NebulaMetaDetails{Seq: seq, Links: links}
	if origin != "" {
		d.Origin = netAddrToProtoAddr(netip.MustParseAddr(origin))
	}
	p, err := (&NebulaMeta{Type: NebulaMeta_MapPush, Details: d}).Marshal()
	require.NoError(t, err)
	return p
}

func peersOf(m *linkMap, origin string, now time.Time) []netip.Addr {
	var out []netip.Addr
	for _, e := range rowEntries(m, origin, now) {
		out = append(out, e.Peer)
	}
	return out
}

func Test_NodeMap_MergeLighthouses(t *testing.T) {
	m := newNodeLinkMap()
	stale := metrics.GetOrRegisterCounter("node.map.stale", nil)
	base := stale.Count()
	x := netip.MustParseAddr(nmX)
	b, c := netip.MustParseAddr(nmB), netip.MustParseAddr(nmC)

	steps := []struct {
		name  string
		seq   uint64
		entry *LinkEntry
		want  []netip.Addr
		stale int64
	}{
		{"L1 sends B", 10, linkEntry(nmB, "", 1000, 0), []netip.Addr{b}, 0},
		{"L2 sends C with the same seq", 10, linkEntry(nmC, "", 1000, 0), []netip.Addr{b, c}, 0},
		{"L2 sends an older seq", 9, linkEntry(nmC, "", 1000, 0), []netip.Addr{b, c}, 1},
		{"L1 sends a newer seq with B only", 11, linkEntry(nmB, "", 1000, 0), []netip.Addr{b}, 1},
	}
	for _, s := range steps {
		m.apply(x, s.seq, 0, []*LinkEntry{s.entry}, lmT0)
		assert.Equal(t, s.want, peersOf(m, nmX, lmT0), s.name)
		assert.Equal(t, base+s.stale, stale.Count(), s.name)
	}
}

func Test_LightHouseHandler_MapPush(t *testing.T) {
	const hosts = nodeHosts
	tests := []struct {
		name   string
		amLh   bool
		from   netip.Addr
		origin string
		want   bool
	}{
		{"from our lighthouse", false, syncB, nmX, true},
		{"from a stranger", false, syncC, nmX, false},
		{"origin is us", false, syncB, "10.128.0.1", false},
		{"origin empty", false, syncB, "", false},
		{"on a lighthouse", true, syncB, nmX, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			extra := hosts
			if tc.amLh {
				extra = ""
			}
			lh, _, _ := syncLighthouse(t, tc.amLh, extra)
			p := nodeMapPush(t, tc.origin, 5, linkEntry(nmB, "", 1000, 0))
			lh.NewRequestHandler().HandleRequest(syncRAddr, 0, []netip.Addr{tc.from}, p, &testEncWriter{})

			if tc.amLh {
				assert.Nil(t, lh.nodeMap)
				assert.Empty(t, lh.linkMap.snapshot(time.Now()))
				return
			}
			assert.Equal(t, tc.want, len(lh.nodeMap.snapshot(time.Now())) == 1)
		})
	}

	t.Run("meta is reused between messages", func(t *testing.T) {
		lh, _, _ := syncLighthouse(t, false, hosts)
		lhh := lh.NewRequestHandler()
		lhh.HandleRequest(syncRAddr, 0, []netip.Addr{syncB}, nodeMapPush(t, nmX, 5, linkEntry(nmB, "", 1000, 0)), &testEncWriter{})
		lhh.HandleRequest(syncRAddr, 0, []netip.Addr{syncB}, nodeMapPush(t, nmC, 5), &testEncWriter{})

		now := time.Now()
		assert.Len(t, rowEntries(lh.nodeMap, nmX, now), 1)
		assert.Empty(t, rowEntries(lh.nodeMap, nmC, now))
	})
}

func Test_LinkReporter_DeliverAppliesOwnRow(t *testing.T) {
	meta := func() *NebulaMeta {
		return &NebulaMeta{Type: NebulaMeta_LinkReport, Details: &NebulaMetaDetails{
			Seq: 3, Links: []*LinkEntry{linkEntry(nmB, "", 1000, 0)},
		}}
	}
	t.Run("node", func(t *testing.T) {
		lh, c, _ := syncLighthouse(t, false, nodeHosts)
		r := newLinkReporterFromConfig(lh.l, c, newHostMap(lh.l), lh, &linkTestWriter{}, syncN,
			func() bool { return true }, func() time.Duration { return time.Minute })
		r.deliver(meta(), lmT0)
		assert.Len(t, rowEntries(lh.nodeMap, syncN.String(), lmT0), 1)
		assert.Same(t, lh.nodeMap, lh.routeMap())
	})
	t.Run("lighthouse", func(t *testing.T) {
		lh, c, _ := syncLighthouse(t, true, "")
		r := newLinkReporterFromConfig(lh.l, c, newHostMap(lh.l), lh, &linkTestWriter{}, syncA,
			func() bool { return true }, func() time.Duration { return time.Minute })
		r.deliver(meta(), lmT0)
		assert.Len(t, rowEntries(lh.linkMap, syncA.String(), lmT0), 1)
		assert.Same(t, lh.linkMap, lh.routeMap())
		assert.Nil(t, lh.nodeMap)
	})
	t.Run("nil lighthouse", func(t *testing.T) {
		var lh *LightHouse
		assert.Nil(t, lh.routeMap())
	})
}

// triangleMap fills a node's copy with self–X–B where X is a relay.
func triangleMap(lh *LightHouse, self netip.Addr, now time.Time) {
	lh.nodeMap.apply(self, 1, 0, []*LinkEntry{linkEntry(nmX, "", 1000, 0)}, now)
	lh.nodeMap.apply(netip.MustParseAddr(nmX), 1, linkFlagAmRelay,
		[]*LinkEntry{linkEntry(self.String(), "", 1000, 0), linkEntry(nmB, "", 1000, 0)}, now)
	lh.nodeMap.apply(netip.MustParseAddr(nmB), 1, 0, []*LinkEntry{linkEntry(nmX, "", 1000, 0)}, now)
}

func Test_LightHouse_DetourRelays(t *testing.T) {
	b, x := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX)
	c := netip.MustParseAddr(nmC)
	tests := []struct {
		name  string
		max   int
		setup func(lh *LightHouse)
		want  []netip.Addr
	}{
		{"triangle", 3, nil, []netip.Addr{x}},
		{"max zero", 0, nil, nil},
		{"unknown target", 3, nil, nil},
		{"chain skipped", 3, func(lh *LightHouse) {
			lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{
				b: {{Target: b, Relay: x, Chain: c}, {Target: b, Relay: c}},
			}})
		}, []netip.Addr{c}},
		{"max caps", 1, func(lh *LightHouse) {
			lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{
				b: {{Target: b, Relay: x}, {Target: b, Relay: c}},
			}})
		}, []netip.Addr{x}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh, _, _ := syncLighthouse(t, false, nodeHosts)
			triangleMap(lh, lh.selfAddr(), lmT0)
			if tc.setup != nil {
				tc.setup(lh)
			}
			target := b
			if tc.name == "unknown target" {
				target = c
			}
			assert.Equal(t, tc.want, lh.detourRelays(target, lmT0, tc.max))
		})
	}
	t.Run("nil lighthouse", func(t *testing.T) {
		var lh *LightHouse
		assert.Nil(t, lh.detourRelays(b, lmT0, 3))
	})
	t.Run("empty copy", func(t *testing.T) {
		lh, _, _ := syncLighthouse(t, false, nodeHosts)
		assert.Empty(t, lh.detourRelays(b, lmT0, 3))
	})
}

func Test_LightHouse_DetourCache(t *testing.T) {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	b := netip.MustParseAddr(nmB)
	first := lh.detourSnapshot(lmT0)
	assert.Empty(t, first.by)

	triangleMap(lh, lh.selfAddr(), lmT0)
	assert.Same(t, first, lh.detourSnapshot(lmT0.Add(detourRecompute-time.Second)))
	assert.Empty(t, lh.detourRelays(b, lmT0.Add(time.Second), 3))

	next := lh.detourSnapshot(lmT0.Add(detourRecompute))
	assert.NotSame(t, first, next)
	assert.Len(t, next.by[b], 1)
}

func Test_NodeMap_Concurrent(t *testing.T) {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	b := netip.MustParseAddr(nmB)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			triangleMap(lh, lh.selfAddr(), lmT0.Add(time.Duration(i)*time.Millisecond))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			lh.detourRelays(b, lmT0.Add(time.Duration(i)*detourRecompute), 3)
		}
	}()
	wg.Wait()
}

func Test_Control_MapViewOnNode(t *testing.T) {
	b, x := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX)
	tests := []struct {
		name    string
		triangl bool
		wantOK  bool
		detours int
	}{
		{"node with a copy and a triangle", true, true, 1},
		{"node with an empty copy", false, true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh, _, _ := syncLighthouse(t, false, nodeHosts)
			if tc.triangl {
				triangleMap(lh, lh.selfAddr(), time.Now())
			}
			ctrl := &Control{f: &Interface{lightHouse: lh}}
			rows, ok := ctrl.linkMapView(time.Now())
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.triangl, len(rows) > 0)

			ds := ctrl.Detours()
			require.Len(t, ds, tc.detours)
			rep := buildMapReport(rows, mapDetours(ds), time.Now())
			assert.Len(t, rep.Detours, tc.detours)
			if tc.detours > 0 {
				assert.Equal(t, ControlDetour{Target: b, Relay: x, CostUs: ds[0].CostUs}, ds[0])
				js, err := json.Marshal(ds)
				require.NoError(t, err)
				assert.NotContains(t, string(js), "chain")
			}
		})
	}
	t.Run("nil lighthouse", func(t *testing.T) {
		assert.Nil(t, (&Control{f: &Interface{}}).Detours())
	})
}

func Test_LightHouse_DetourCost(t *testing.T) {
	b, x := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX)
	y, z := netip.MustParseAddr(nmC), netip.MustParseAddr("10.128.9.9")
	store := func(lh *LightHouse, ds ...detour) {
		lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{b: ds}})
	}
	tests := []struct {
		name         string
		target, via  netip.Addr
		ds           []detour
		cost         uint32
		listed, any_ bool
	}{
		{"listed", b, x, []detour{{Target: b, Relay: x, CostUs: 20000}, {Target: b, Relay: y, CostUs: 30000}}, 20000, true, true},
		{"second", b, y, []detour{{Target: b, Relay: x, CostUs: 20000}, {Target: b, Relay: y, CostUs: 30000}}, 30000, true, true},
		{"not listed", b, z, []detour{{Target: b, Relay: x, CostUs: 20000}}, 0, false, true},
		{"no detours to target", y, x, []detour{{Target: b, Relay: x, CostUs: 20000}}, 0, false, false},
		{"chain only", b, x, []detour{{Target: b, Relay: x, Chain: y, CostUs: 20000}}, 0, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh, _, _ := syncLighthouse(t, false, nodeHosts)
			store(lh, tc.ds...)
			cost, listed, any := lh.detourCost(tc.target, tc.via, lmT0)
			assert.Equal(t, tc.cost, cost)
			assert.Equal(t, tc.listed, listed)
			assert.Equal(t, tc.any_, any)
		})
	}
	t.Run("nil lighthouse", func(t *testing.T) {
		var lh *LightHouse
		cost, listed, any := lh.detourCost(b, x, lmT0)
		assert.Zero(t, cost)
		assert.False(t, listed)
		assert.False(t, any)
	})
}
