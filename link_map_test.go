package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func linkEntry(peer, via string, rttUs, loss uint32) *LinkEntry {
	e := &LinkEntry{RttUs: rttUs, LossPermille: loss}
	if peer != "" {
		e.Peer = netAddrToProtoAddr(netip.MustParseAddr(peer))
	}
	if via != "" {
		e.Via = netAddrToProtoAddr(netip.MustParseAddr(via))
	}
	return e
}

func rowEntries(m *linkMap, origin string, now time.Time) []linkEntryView {
	for _, r := range m.snapshot(now) {
		if r.Origin == netip.MustParseAddr(origin) {
			return r.Entries
		}
	}
	return nil
}

var (
	lmT0   = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	lmFrom = netip.MustParseAddr("10.128.0.3")
)

func Test_LinkMap_Apply(t *testing.T) {
	m := newLinkMap()
	staleBefore := m.stale.Count()
	steps := []struct {
		name    string
		seq     uint64
		flags   uint32
		entries []*LinkEntry
		ok      bool
		count   int
	}{
		{"first", 10, 0, []*LinkEntry{linkEntry("10.128.0.10", "", 1000, 0), linkEntry("10.128.0.11", "10.128.0.20", 2000, 5)}, true, 2},
		{"second chunk", 10, 0, []*LinkEntry{linkEntry("10.128.0.12", "", 1, 0)}, true, 3},
		{"old", 9, 0, []*LinkEntry{linkEntry("10.128.0.13", "", 1, 0)}, false, 3},
		{"new", 11, 0, []*LinkEntry{linkEntry("10.128.0.10", "", 1, 0)}, true, 1},
		{"empty new", 12, 3, nil, true, 0},
	}
	for i, s := range steps {
		now := lmT0.Add(time.Duration(i) * time.Second)
		assert.Equal(t, s.ok, m.apply(lmFrom, s.seq, s.flags, s.entries, now), s.name)
		assert.Len(t, rowEntries(m, "10.128.0.3", now), s.count, s.name)
	}
	assert.Equal(t, staleBefore+1, m.stale.Count())
	rows := m.snapshot(lmT0.Add(10 * time.Second))
	require.Len(t, rows, 1)
	assert.Equal(t, uint32(3), rows[0].Flags)
	assert.Equal(t, uint64(12), rows[0].Seq)
}

func Test_LinkMap_ApplySkipsBadEntries(t *testing.T) {
	m := newLinkMap()
	zero := netAddrToProtoAddr(netip.IPv6Unspecified())
	in := []*LinkEntry{
		{},
		{Peer: zero},
		linkEntry("10.128.0.3", "", 1, 0),
		linkEntry("10.128.0.10", "", 1, 5000),
		{Peer: netAddrToProtoAddr(netip.MustParseAddr("10.128.0.10")), Via: zero, RttUs: 7},
	}
	require.True(t, m.apply(lmFrom, 1, 0, in, lmT0))
	got := rowEntries(m, "10.128.0.3", lmT0)
	require.Len(t, got, 1, "Via :: is the direct key")
	assert.Equal(t, uint32(7), got[0].RttUs)
	assert.False(t, got[0].Via.IsValid())

	m2 := newLinkMap()
	m2.apply(lmFrom, 1, 0, in[3:4], lmT0)
	assert.Equal(t, uint32(1000), rowEntries(m2, "10.128.0.3", lmT0)[0].LossPermille)
}

func Test_LinkMap_RejectsBadOrigin(t *testing.T) {
	m := newLinkMap()
	assert.False(t, m.apply(netip.Addr{}, 1, 0, nil, lmT0))
	assert.False(t, m.apply(netip.IPv6Unspecified(), 1, 0, nil, lmT0))
	assert.Empty(t, m.snapshot(lmT0))
}

func Test_LinkMap_RowCap(t *testing.T) {
	m := newLinkMap()
	var all []*LinkEntry
	for i := 0; i < 1100; i++ {
		ip := netip.AddrFrom4([4]byte{10, 129, byte(i >> 8), byte(i)})
		all = append(all, linkEntry(ip.String(), "", 1, 0))
	}
	for i := 0; i < len(all); i += 24 {
		end := min(i+24, len(all))
		assert.True(t, m.apply(lmFrom, 5, 0, all[i:end], lmT0))
	}
	assert.Len(t, rowEntries(m, "10.128.0.3", lmT0), linkRowMaxEntries)
}

func Test_LinkMap_Expire(t *testing.T) {
	m := newLinkMap()
	m.apply(lmFrom, 1, 0, []*LinkEntry{linkEntry("10.128.0.10", "", 1, 0)}, lmT0)
	assert.Len(t, m.snapshot(lmT0.Add(119*time.Second)), 1)
	assert.Empty(t, m.snapshot(lmT0.Add(121*time.Second)))
	m.expire(lmT0.Add(121 * time.Second))
	assert.Empty(t, m.rows)
	assert.Equal(t, int64(0), m.rowsGauge.Value())

	m.apply(lmFrom, 2, 1, nil, lmT0.Add(100*time.Second))
	assert.Len(t, m.snapshot(lmT0.Add(219*time.Second)), 1)
	assert.Empty(t, m.snapshot(lmT0.Add(221*time.Second)))
}

func Test_LinkMap_StaleRowAcceptsLowerSeq(t *testing.T) {
	m := newLinkMap()
	assert.True(t, m.apply(lmFrom, 100, 0, nil, lmT0))
	assert.False(t, m.apply(lmFrom, 5, 0, nil, lmT0.Add(30*time.Second)))
	assert.True(t, m.apply(lmFrom, 5, 0, nil, lmT0.Add(151*time.Second)))
}

func Test_LinkMap_SnapshotOrder(t *testing.T) {
	m := newLinkMap()
	m.apply(netip.MustParseAddr("10.128.0.9"), 1, 0, nil, lmT0)
	m.apply(netip.MustParseAddr("10.128.0.2"), 1, 0, []*LinkEntry{
		linkEntry("10.128.0.30", "", 1, 0),
		linkEntry("10.128.0.20", "10.128.0.50", 1, 0),
		linkEntry("10.128.0.20", "", 1, 0),
		linkEntry("10.128.0.20", "10.128.0.40", 1, 0),
	}, lmT0)
	m.apply(netip.MustParseAddr("10.128.0.5"), 1, 0, nil, lmT0)

	rows := m.snapshot(lmT0)
	require.Len(t, rows, 3)
	assert.Equal(t, "10.128.0.2", rows[0].Origin.String())
	assert.Equal(t, "10.128.0.5", rows[1].Origin.String())
	assert.Equal(t, "10.128.0.9", rows[2].Origin.String())

	var order []string
	for _, e := range rows[0].Entries {
		order = append(order, e.Peer.String()+"/"+e.Via.String())
	}
	assert.Equal(t, []string{
		"10.128.0.20/invalid IP", "10.128.0.20/10.128.0.40",
		"10.128.0.20/10.128.0.50", "10.128.0.30/invalid IP",
	}, order)

	rows[0].Entries[0].RttUs = 999
	rows[0].Entries = nil
	assert.Len(t, m.snapshot(lmT0)[0].Entries, 4)
	assert.NotEqual(t, uint32(999), m.snapshot(lmT0)[0].Entries[0].RttUs)
}

func Test_LinkMap_LazyExpire(t *testing.T) {
	m := newLinkMap()
	other := netip.MustParseAddr("10.128.0.4")
	m.lastExpire = lmT0
	m.apply(lmFrom, 1, 0, nil, lmT0)
	m.apply(other, 1, 0, nil, lmT0.Add(linkMapTTL/4-time.Second))
	assert.Len(t, m.rows, 2)
	m.apply(other, 2, 0, nil, lmT0.Add(linkMapTTL+linkMapTTL/4))
	assert.Len(t, m.rows, 1)
	assert.Contains(t, m.rows, other)
}

func lmHandler(t *testing.T, amLighthouse bool) *LightHouse {
	l := test.NewLogger()
	c := config.NewC(l)
	if amLighthouse {
		require.NoError(t, c.LoadString("lighthouse:\n  am_lighthouse: true\nlisten:\n  port: 4242\n"))
	}
	myVpnNet := netip.MustParsePrefix("10.128.0.1/16")
	nt := new(bart.Lite)
	nt.Insert(myVpnNet)
	cs := &CertState{myVpnNetworks: []netip.Prefix{myVpnNet}, myVpnNetworksTable: nt}
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	return lh
}

func Test_LightHouseHandler_LinkReport(t *testing.T) {
	report := func(origin *Addr) []byte {
		msg := NebulaMeta{Type: NebulaMeta_LinkReport, Details: &NebulaMetaDetails{
			Seq: 7, Flags: linkFlagAmRelay, Origin: origin, OriginName: "peer-3",
			Links: []*LinkEntry{linkEntry("10.128.0.10", "", 1500, 0)},
		}}
		p, err := msg.Marshal()
		require.NoError(t, err)
		return p
	}
	rAddr := netip.MustParseAddrPort("1.2.3.4:4242")

	lh := lmHandler(t, true)
	lhh := lh.NewRequestHandler()
	lhh.HandleRequest(rAddr, []netip.Addr{lmFrom}, report(nil), &mockEncWriter{})
	rows := lh.linkMap.snapshot(time.Now())
	require.Len(t, rows, 1)
	assert.Equal(t, lmFrom, rows[0].Origin)
	assert.Equal(t, "peer-3", rows[0].Name)
	assert.Equal(t, uint32(linkFlagAmRelay), rows[0].Flags)

	lh = lmHandler(t, true)
	lhh = lh.NewRequestHandler()
	spoof := netAddrToProtoAddr(netip.MustParseAddr("10.128.0.9"))
	lhh.HandleRequest(rAddr, []netip.Addr{lmFrom}, report(spoof), &mockEncWriter{})
	rows = lh.linkMap.snapshot(time.Now())
	require.Len(t, rows, 1)
	assert.Equal(t, lmFrom, rows[0].Origin)

	node := lmHandler(t, false)
	assert.Nil(t, node.linkMap)
	node.NewRequestHandler().HandleRequest(rAddr, []netip.Addr{lmFrom}, report(nil), &mockEncWriter{})
	assert.Nil(t, node.linkMap.snapshot(time.Now()))
}

func Test_LinkMap_ConcurrentApplyAndSnapshot(t *testing.T) {
	m := newLinkMap()
	var wg sync.WaitGroup
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			origin := netip.AddrFrom4([4]byte{10, 128, 1, byte(g + 1)})
			for i := 0; i < 1000; i++ {
				m.apply(origin, uint64(i/10), 0, []*LinkEntry{linkEntry("10.128.0.10", "", uint32(i), 0)}, lmT0.Add(time.Duration(i)*time.Second))
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			m.snapshot(lmT0.Add(time.Duration(i) * time.Second))
		}
	}()
	wg.Wait()
}

func Test_LinkMap_MultiChunkPreservesPriorAndDupDoesNotExtendTTL(t *testing.T) {
	m := newLinkMap()
	chunk1 := make([]*LinkEntry, linkReportMaxEntries)
	for i := range chunk1 {
		peer := netip.AddrFrom4([4]byte{10, 128, 1, byte(i + 1)})
		chunk1[i] = linkEntry(peer.String(), "", 1000, 0)
	}
	chunk2 := []*LinkEntry{linkEntry("10.128.2.1", "", 2000, 0)}

	require.True(t, m.apply(lmFrom, 1, 0, chunk1, lmT0))
	require.True(t, m.apply(lmFrom, 1, 0, chunk2, lmT0))
	require.Len(t, m.snapshot(lmT0)[0].Entries, linkReportMaxEntries+1)

	tLater := lmT0.Add(time.Minute)
	assert.False(t, m.apply(lmFrom, 1, 0, chunk2, tLater), "duplicate equal-seq chunk must return false")
	assert.Equal(t, lmT0, m.snapshot(tLater)[0].Updated, "duplicate equal-seq chunk must not extend TTL")

	require.True(t, m.apply(lmFrom, 2, 0, chunk1, tLater))
	assert.Len(t, m.snapshot(tLater)[0].Entries, linkReportMaxEntries+1,
		"full chunk 1 with newer seq must not wipe chunk 2's previous entries")
}
