package nebula

import (
	"net/netip"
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
			lh.NewRequestHandler().HandleRequest(syncRAddr, []netip.Addr{tc.from}, p, &testEncWriter{})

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
		lhh.HandleRequest(syncRAddr, []netip.Addr{syncB}, nodeMapPush(t, nmX, 5, linkEntry(nmB, "", 1000, 0)), &testEncWriter{})
		lhh.HandleRequest(syncRAddr, []netip.Addr{syncB}, nodeMapPush(t, nmC, 5), &testEncWriter{})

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
