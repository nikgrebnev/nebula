package nebula

import (
	"fmt"
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func statRTT(at time.Time, rtt time.Duration, rounds string) pathStat {
	var s pathStat
	for _, r := range rounds {
		s.record(rtt, r == '.', at)
	}
	return s
}

func hostWithStats(addr string, stats map[pathKey]pathStat) *HostInfo {
	return &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr(addr)}, pathStats: stats}
}

func Test_BuildLinkEntries(t *testing.T) {
	t0 := time.Unix(1000, 0)
	relay := netip.MustParseAddr("10.0.0.3")
	ms := 10 * time.Millisecond
	maxAge := 30 * time.Second

	pinnedHost := hostWithStats("10.0.0.9", map[pathKey]pathStat{
		{relay: relay}: statRTT(t0, ms, "."),
		{}:             statRTT(t0, 50*time.Millisecond, "."),
	})
	pinnedHost.pinRelay(relay)

	tests := []struct {
		name   string
		hosts  []*HostInfo
		maxAge time.Duration
		check  func(t *testing.T, got []*LinkEntry)
	}{
		{"no stats", []*HostInfo{hostWithStats("10.0.0.9", nil)}, maxAge,
			func(t *testing.T, got []*LinkEntry) { assert.Nil(t, got) }},
		{"direct and transit with active pin", []*HostInfo{pinnedHost}, maxAge, func(t *testing.T, got []*LinkEntry) {
			require.Len(t, got, 2)
			assert.Nil(t, got[0].Via)
			assert.False(t, got[0].Active)
			assert.Equal(t, protoAddrOrNil(relay), got[1].Via)
			assert.True(t, got[1].Active)
			assert.Equal(t, uint32(10000), got[1].RttUs)
		}},
		{"never answered", []*HostInfo{hostWithStats("10.0.0.9", map[pathKey]pathStat{
			{}: statRTT(t0, ms, "xxx"),
		})}, maxAge, func(t *testing.T, got []*LinkEntry) { assert.Empty(t, got) }},
		{"too old", []*HostInfo{hostWithStats("10.0.0.9", map[pathKey]pathStat{
			{}: statRTT(t0.Add(-time.Minute), ms, "."),
		})}, maxAge, func(t *testing.T, got []*LinkEntry) { assert.Empty(t, got) }},
		{"zero maxAge", []*HostInfo{hostWithStats("10.0.0.9", map[pathKey]pathStat{
			{}: statRTT(t0, ms, "."),
		})}, 0, func(t *testing.T, got []*LinkEntry) { assert.Nil(t, got) }},
		{"peers ordered by address", []*HostInfo{
			hostWithStats("10.0.0.9", map[pathKey]pathStat{{}: statRTT(t0, ms, ".")}),
			hostWithStats("10.0.0.2", map[pathKey]pathStat{{}: statRTT(t0, ms, ".")}),
		}, maxAge, func(t *testing.T, got []*LinkEntry) {
			require.Len(t, got, 2)
			assert.Equal(t, protoAddrOrNil(netip.MustParseAddr("10.0.0.2")), got[0].Peer)
			assert.Equal(t, protoAddrOrNil(netip.MustParseAddr("10.0.0.9")), got[1].Peer)
		}},
		{"loss permille", []*HostInfo{hostWithStats("10.0.0.9", map[pathKey]pathStat{
			{}: statRTT(t0, ms, "..x.x..x.."),
		})}, maxAge, func(t *testing.T, got []*LinkEntry) {
			require.Len(t, got, 1)
			assert.Equal(t, uint32(300), got[0].LossPermille)
		}},
		{"rtt ceiling", []*HostInfo{hostWithStats("10.0.0.9", map[pathKey]pathStat{
			{}: statRTT(t0, 100*time.Hour, "."),
		})}, maxAge, func(t *testing.T, got []*LinkEntry) {
			require.Len(t, got, 1)
			assert.Equal(t, uint32(math.MaxUint32), got[0].RttUs)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check(t, buildLinkEntries(tt.hosts, t0.Add(time.Second), tt.maxAge))
		})
	}
}

func Test_PathChangedNotably(t *testing.T) {
	t0 := time.Unix(1000, 0)
	tests := []struct {
		name          string
		before, after pathStat
		want          bool
	}{
		{"first time", pathStat{}, statRTT(t0, 10*time.Millisecond, "."), false},
		{"answered twice, same rtt", statRTT(t0, 10*time.Millisecond, "."), statRTT(t0, 10*time.Millisecond, ".."), false},
		{"answered then lost", statRTT(t0, 10*time.Millisecond, "."), statRTT(t0, 10*time.Millisecond, ".x"), true},
		{"lost then lost", statRTT(t0, 10*time.Millisecond, ".x"), statRTT(t0, 10*time.Millisecond, ".xx"), false},
		{"lost then answered", statRTT(t0, 10*time.Millisecond, ".x"), statRTT(t0, 10*time.Millisecond, ".x."), false},
		{"rtt 10 to 19", statRTT(t0, 10*time.Millisecond, "."), rttStep(10, 19), false},
		{"rtt 10 to 20", statRTT(t0, 10*time.Millisecond, "."), rttStep(10, 20), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, pathChangedNotably(tt.before, tt.after))
		})
	}
}

func rttStep(a, b int) pathStat {
	var s pathStat
	s.record(time.Duration(a)*time.Millisecond, true, time.Unix(1000, 0))
	s.record(time.Duration(b)*time.Millisecond, true, time.Unix(1000, 0))
	return s
}

func Test_LinkReportGate(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var g linkReportGate
	ok, wait := g.allow(t0)
	assert.True(t, ok)
	assert.Zero(t, wait)
	g.sent(t0)

	ok, wait = g.allow(t0.Add(2 * time.Second))
	assert.False(t, ok)
	assert.Equal(t, 3*time.Second, wait)

	ok, _ = g.allow(t0.Add(5 * time.Second))
	assert.True(t, ok)

	g.sent(t0.Add(6 * time.Second))
	ok, wait = g.allow(t0.Add(7 * time.Second))
	assert.False(t, ok)
	assert.Equal(t, 4*time.Second, wait)
}

type linkTestSent struct {
	to  netip.Addr
	msg *NebulaMeta
}

type linkTestWriter struct {
	mu   sync.Mutex
	sent []linkTestSent
}

func (w *linkTestWriter) SendVia(*HostInfo, *Relay, []byte, []byte, []byte, bool, int) {}
func (w *linkTestWriter) Handshake(netip.Addr)                                         {}
func (w *linkTestWriter) GetHostInfo(netip.Addr) *HostInfo                             { return nil }
func (w *linkTestWriter) GetCertState() *CertState                                     { return nil }
func (w *linkTestWriter) SendMessageToHostInfo(header.MessageType, header.MessageSubType, *HostInfo, []byte, []byte, []byte) {
}

func (w *linkTestWriter) SendMessageToVpnAddr(_ header.MessageType, _ header.MessageSubType, to netip.Addr, p, _, _ []byte) {
	msg := &NebulaMeta{}
	if err := msg.Unmarshal(p); err != nil {
		panic(err)
	}
	w.mu.Lock()
	w.sent = append(w.sent, linkTestSent{to, msg})
	w.mu.Unlock()
}

func (w *linkTestWriter) SendMessageToRemote(t header.MessageType, st header.MessageSubType, hi *HostInfo, _ netip.AddrPort, _ uint8, p, _, _ []byte) {
	w.SendMessageToVpnAddr(t, st, hi.vpnAddrs[0], p, nil, nil)
}

func (w *linkTestWriter) to(addr netip.Addr) []*NebulaMeta {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*NebulaMeta
	for _, s := range w.sent {
		if s.to == addr {
			out = append(out, s.msg)
		}
	}
	return out
}

var _ EncWriter = (*linkTestWriter)(nil)

var (
	linkTestLh1 = netip.MustParseAddr("10.0.0.101")
	linkTestLh2 = netip.MustParseAddr("10.0.0.102")
)

func newTestReporter(t *testing.T, n int, lighthouses ...netip.Addr) (*linkReporter, *linkTestWriter, time.Time) {
	t0 := time.Unix(1000, 0)
	l := test.NewLogger()
	hm := newHostMap(l)
	for i := 0; i < n; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("10.0.1.%d", i+1))
		h := hostWithStats(addr.String(), map[pathKey]pathStat{{}: statRTT(t0, 10*time.Millisecond, ".")})
		hm.Hosts[addr] = h
	}
	lh := newTestLighthouse()
	lh.lighthouses.Store(&lighthouses)
	w := &linkTestWriter{}
	c := config.NewC(l)
	r := newLinkReporterFromConfig(l, c, hm, lh, w, netip.Addr{}, func() bool { return true },
		func() time.Duration { return time.Minute })
	return r, w, t0
}

func Test_LinkReporter_Report(t *testing.T) {
	r, w, t0 := newTestReporter(t, 2, linkTestLh1, linkTestLh2)
	r.selfName = func() string { return "alpha" }
	r.lowMTU = func() bool { return true }
	r.report(t0)
	a, b := w.to(linkTestLh1), w.to(linkTestLh2)
	require.NotEmpty(t, a)
	require.Len(t, b, len(a))
	seq := a[0].Details.Seq
	for _, m := range append(a, b...) {
		assert.Equal(t, NebulaMeta_LinkReport, m.Type)
		assert.Equal(t, seq, m.Details.Seq)
		assert.Equal(t, linkFlagAmRelay|linkFlagLowMTU, m.Details.Flags)
		assert.Equal(t, "alpha", m.Details.OriginName)
	}
	r.report(t0)
	assert.Greater(t, w.to(linkTestLh1)[len(a)].Details.Seq, seq)
}

func Test_LinkReporter_EmptyReportStillSent(t *testing.T) {
	r, w, t0 := newTestReporter(t, 0, linkTestLh1, linkTestLh2)
	r.report(t0)
	for _, lh := range []netip.Addr{linkTestLh1, linkTestLh2} {
		got := w.to(lh)
		require.Len(t, got, 1)
		assert.Empty(t, got[0].Details.Links)
		assert.Equal(t, linkFlagAmRelay, got[0].Details.Flags)
	}
}

func Test_LinkReporter_ManyEntriesSplit(t *testing.T) {
	r, w, t0 := newTestReporter(t, 30, linkTestLh1, linkTestLh2)
	r.report(t0)
	for _, lh := range []netip.Addr{linkTestLh1, linkTestLh2} {
		got := w.to(lh)
		require.GreaterOrEqual(t, len(got), 2)
		total := 0
		for _, m := range got {
			assert.Equal(t, got[0].Details.Seq, m.Details.Seq)
			total += len(m.Details.Links)
		}
		assert.Equal(t, 30, total)
	}
}

func Test_LinkReporter_LighthouseSendsNothing(t *testing.T) {
	r, w, t0 := newTestReporter(t, 3)
	r.report(t0)
	assert.Empty(t, w.sent)
}

func Test_LinkReporter_NudgeNilSafe(t *testing.T) {
	var nilReporter *linkReporter
	nilReporter.Nudge()

	r, _, _ := newTestReporter(t, 0)
	done := make(chan struct{})
	go func() { r.Nudge(); r.Nudge(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Nudge blocked")
	}
}

func Test_LinkReporter_Reload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("lighthouse:\n  interval: 60\n"))
	r := newLinkReporterFromConfig(l, c, newHostMap(l), newTestLighthouse(), &linkTestWriter{},
		netip.Addr{}, func() bool { return false }, func() time.Duration { return time.Minute })
	assert.Equal(t, int64(0), r.interval.Load())

	res := c.ReloadConfigString("lighthouse:\n  link_report_interval: 30s\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(30*time.Second), r.interval.Load())

	res = c.ReloadConfigString("lighthouse:\n  link_report_interval: -1s\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(0), r.interval.Load())
}

func Test_RelayManager_LowMTUReloadNudgesReporter(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("relay:\n  am_relay: true\n  low_mtu: false\n"))
	rm := NewRelayManager(t.Context(), l, newHostMap(l), c)
	nudged := 0
	rm.onFlagChange = func() { nudged++ }
	assert.False(t, rm.GetLowMTU())

	res := c.ReloadConfigString("relay:\n  am_relay: true\n  low_mtu: true\n")
	require.NoError(t, res.Err)
	assert.True(t, rm.GetLowMTU())
	assert.Equal(t, 1, nudged)
}

func Test_LinkReporter_ChainReadyFlag(t *testing.T) {
	cases := []struct {
		name       string
		amRelay    bool
		chainReady func() bool
		want       uint32
	}{
		{"relay, not chain ready", true, func() bool { return false }, linkFlagAmRelay},
		{"relay and chain ready", true, func() bool { return true }, linkFlagAmRelay | linkFlagChainReady},
		{"hook unset", true, nil, linkFlagAmRelay},
		{"neither", false, nil, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			am := tc.amRelay
			r := &linkReporter{amRelay: func() bool { return am }, chainReady: tc.chainReady}
			assert.Equal(t, tc.want, r.flags())
		})
	}
}

func Test_RelayManager_ChainReadyReachesReport(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("relay:\n  am_relay: true\n  chain_peers: [100.64.0.2]\n"))
	rm := NewRelayManager(t.Context(), l, newHostMap(l), c)
	r := &linkReporter{amRelay: rm.GetAmRelay, chainReady: rm.chainReady}
	assert.Equal(t, linkFlagAmRelay|linkFlagChainReady, r.flags())
	res := c.ReloadConfigString("relay:\n  am_relay: true\n")
	require.NoError(t, res.Err)
	assert.Equal(t, linkFlagAmRelay, r.flags())
}

func Test_BuildLinkEntries_MatchedFallback(t *testing.T) {
	t0 := time.Unix(1000, 0)
	maxAge := 30 * time.Second
	r1 := netip.MustParseAddr("10.0.0.3")
	hop2 := netip.MustParseAddr("10.0.0.4")
	hop3 := netip.MustParseAddr("10.0.0.5")

	// Unpinned relay-only peer: currentPathKey returns {relay: r1} without chainNext.
	// Only one chain snapshot through r1 should fall back to Active=true.
	fallbackHost := hostWithStats("10.0.0.9", map[pathKey]pathStat{
		{}:                            statRTT(t0, 50*time.Millisecond, "."),
		{relay: r1, chainNext: hop2}: statRTT(t0, 10*time.Millisecond, "."),
		{relay: r1, chainNext: hop3}: statRTT(t0, 12*time.Millisecond, "."),
	})
	fallbackHost.relayState.InsertRelayTo(r1)

	got := buildLinkEntries([]*HostInfo{fallbackHost}, t0, maxAge)
	require.Len(t, got, 3)
	activeCount := 0
	for _, e := range got {
		if e.Active {
			activeCount++
			assert.Equal(t, protoAddrOrNil(r1), e.Via)
			assert.NotNil(t, e.ChainNext)
		}
	}
	assert.Equal(t, 1, activeCount, "exactly one snapshot sharing cur.relay should be marked active")

	// When an exact match {relay: r1} exists, fallback must not fire on chains.
	exactHost := hostWithStats("10.0.0.10", map[pathKey]pathStat{
		{relay: r1}:                  statRTT(t0, 15*time.Millisecond, "."),
		{relay: r1, chainNext: hop2}: statRTT(t0, 10*time.Millisecond, "."),
	})
	exactHost.relayState.InsertRelayTo(r1)

	gotExact := buildLinkEntries([]*HostInfo{exactHost}, t0, maxAge)
	require.Len(t, gotExact, 2)
	assert.True(t, gotExact[0].Active)
	assert.Nil(t, gotExact[0].ChainNext)
	assert.False(t, gotExact[1].Active)
	assert.NotNil(t, gotExact[1].ChainNext)
}
