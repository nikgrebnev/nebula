package nebula

import (
	"math"
	"net/netip"
	"testing"
	"time"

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

	tests := []struct {
		name   string
		hosts  []*HostInfo
		maxAge time.Duration
		check  func(t *testing.T, got []*LinkEntry)
	}{
		{"no stats", []*HostInfo{hostWithStats("10.0.0.9", nil)}, maxAge,
			func(t *testing.T, got []*LinkEntry) { assert.Nil(t, got) }},
		{"direct and transit", []*HostInfo{hostWithStats("10.0.0.9", map[pathKey]pathStat{
			{relay: relay}: statRTT(t0, ms, "."),
			{}:             statRTT(t0, ms, "."),
		})}, maxAge, func(t *testing.T, got []*LinkEntry) {
			require.Len(t, got, 2)
			assert.Nil(t, got[0].Via)
			assert.Equal(t, protoAddrOrNil(relay), got[1].Via)
			assert.Equal(t, uint32(10000), got[0].RttUs)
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

// rttStep returns a stat whose median moves from a to b ms: with two
// answered rounds the upper one is the median.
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

	g.sent(t0.Add(6 * time.Second)) // a scheduled report also counts
	ok, wait = g.allow(t0.Add(7 * time.Second))
	assert.False(t, ok)
	assert.Equal(t, 4*time.Second, wait)
}
