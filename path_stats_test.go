package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type statStep struct {
	rtt time.Duration
	got bool
}

func answers(ms ...int) []statStep {
	var out []statStep
	for _, m := range ms {
		out = append(out, statStep{time.Duration(m) * time.Millisecond, true})
	}
	return out
}

func Test_PathStat_Record(t *testing.T) {
	lost := statStep{}
	tests := []struct {
		name    string
		steps   []statStep
		typical time.Duration
		have    bool
		loss    float64
		rounds  uint8
	}{
		{"empty", nil, 0, false, 0, 0},
		{"median of three", answers(10, 30, 20), 20 * time.Millisecond, true, 0, 3},
		{"only the last three answers count", answers(50, 10, 20, 30), 20 * time.Millisecond, true, 0, 4},
		{"two answers take the upper", answers(10, 30), 30 * time.Millisecond, true, 0, 2},
		{"lost round counts in loss, not in rtt", []statStep{answers(10)[0], lost, answers(20)[0]}, 20 * time.Millisecond, true, 1.0 / 3, 3},
		{"old losses age out", append([]statStep{lost, lost}, answers(10, 10, 10, 10, 10, 10, 10, 10, 10, 10)...), 10 * time.Millisecond, true, 0, 10},
		{"all lost", []statStep{lost, lost, lost}, 0, false, 1.0, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s pathStat
			for _, st := range tt.steps {
				s.record(st.rtt, st.got, time.Now())
			}
			typ, ok := s.typical()
			assert.Equal(t, tt.typical, typ)
			assert.Equal(t, tt.have, ok)
			assert.InDelta(t, tt.loss, s.lossRatio(), 1e-9)
			assert.Equal(t, tt.rounds, s.rounds)
		})
	}
}

func Test_PathStat_LastAtIsTheLastRound(t *testing.T) {
	var s pathStat
	t0 := time.Unix(100, 0)
	s.record(time.Millisecond, true, t0)
	assert.Equal(t, t0, s.lastAt)
	t1 := t0.Add(time.Second)
	s.record(0, false, t1)
	assert.Equal(t, t1, s.lastAt, "a lost round still moves lastAt")
}

func Test_PathStat_CopyIsDeep(t *testing.T) {
	var s pathStat
	s.record(10*time.Millisecond, true, time.Unix(1, 0))
	cp := s
	s.record(90*time.Millisecond, true, time.Unix(2, 0))
	s.record(0, false, time.Unix(3, 0))
	assert.Equal(t, uint8(1), cp.nAnswered)
	assert.Equal(t, uint8(1), cp.rounds)
	assert.Equal(t, 10*time.Millisecond, cp.answered[0])
	assert.Equal(t, time.Unix(1, 0), cp.lastAt)
}

func Test_PathProbe_LegKey(t *testing.T) {
	x := netip.MustParseAddr("172.1.1.2")
	assert.Equal(t, pathKey{}, probeLeg{}.key())
	assert.Equal(t, pathKey{relay: x}, probeLeg{relay: x}.key())
}

func Test_PathProbe_NoteRoundForgetsUnofferedPaths(t *testing.T) {
	a := netip.MustParseAddr("172.1.1.2")
	b := netip.MustParseAddr("172.1.1.3")
	hi := probePeer(t, "172.1.1.9", "172.1.1.2", "172.1.1.3")
	hi.pathStats = map[pathKey]pathStat{{}: {}, {relay: a}: {}, {relay: b}: {}}

	hi.notePathRound(&pathProbeState{started: time.Unix(5, 0), legs: []probeLeg{
		{rtt: 5 * time.Millisecond, got: true},
		{relay: a},
	}})

	assert.Contains(t, hi.pathStats, pathKey{})
	assert.Contains(t, hi.pathStats, pathKey{relay: a})
	assert.NotContains(t, hi.pathStats, pathKey{relay: b})
	assert.Greater(t, hi.pathStats[pathKey{relay: a}].lossRatio(), 0.0)
}

func Test_PathProbe_StatsAreSafeToReadDuringARound(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	p := &pathProbeState{started: time.Unix(1, 0), legs: []probeLeg{
		{rtt: time.Millisecond, got: true},
		{relay: netip.MustParseAddr("172.1.1.2")},
	}}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 1000; n++ {
			hi.notePathRound(p)
		}
	}()
	for n := 0; n < 1000; n++ {
		hi.pathTypical(pathKey{})
	}
	wg.Wait()
}

// statWith builds a stat from a sequence of rounds ('.' answered, 'x' lost).
func statWith(at time.Time, rounds string) pathStat {
	var s pathStat
	for _, r := range rounds {
		s.record(10*time.Millisecond, r == '.', at)
	}
	return s
}

func Test_PathSnapshots_OrderAndNumbers(t *testing.T) {
	r3 := netip.MustParseAddr("10.0.0.3")
	r9 := netip.MustParseAddr("10.0.0.9")
	t0 := time.Unix(100, 0)
	hi := &HostInfo{}
	hi.pathStats = map[pathKey]pathStat{
		{relay: r9}: statWith(t0, "."),
		{}:          statWith(t0.Add(5*time.Second), ".x"),
		{relay: r3}: statWith(t0, ".."),
	}
	got := hi.pathSnapshots(t0.Add(10 * time.Second))
	require.Len(t, got, 3)
	assert.Equal(t, []pathKey{{}, {relay: r3}, {relay: r9}}, []pathKey{got[0].key, got[1].key, got[2].key})
	assert.Equal(t, 5*time.Second, got[0].age)
	assert.Equal(t, 10*time.Second, got[1].age)
	assert.InDelta(t, 0.5, got[0].loss, 1e-9)
	assert.True(t, got[1].haveTypical)
	assert.Nil(t, (&HostInfo{}).pathSnapshots(t0))
}

func Test_PathSnapshots_FutureLastAtIsZeroAge(t *testing.T) {
	hi := &HostInfo{}
	hi.pathStats = map[pathKey]pathStat{{}: statWith(time.Unix(200, 0), ".")}
	got := hi.pathSnapshots(time.Unix(100, 0))
	require.Len(t, got, 1)
	assert.Equal(t, time.Duration(0), got[0].age)
}

func Test_CurrentPathKey(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	pin := netip.MustParseAddr("172.1.1.3")
	tests := []struct {
		name   string
		build  func() *HostInfo
		want   pathKey
		wantOk bool
	}{
		{"pinned relay", func() *HostInfo {
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			hi.pinRelay(pin)
			return hi
		}, pathKey{relay: pin}, true},
		{"direct", func() *HostInfo { return probePeer(t, "172.1.1.9", "172.1.1.2") }, pathKey{}, true},
		{"relay only", func() *HostInfo {
			hi := &HostInfo{}
			hi.relayState.InsertRelayTo(relay)
			return hi
		}, pathKey{relay: relay}, true},
		{"nothing", func() *HostInfo { return &HostInfo{} }, pathKey{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, ok := tt.build().currentPathKey()
			assert.Equal(t, tt.want, k)
			assert.Equal(t, tt.wantOk, ok)
		})
	}
}

func Test_CountPathPeers(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	tests := []struct {
		name             string
		stats            map[pathKey]pathStat
		wantMeasured, wl int
	}{
		{"no stats", nil, 0, 0},
		{"clean current path", map[pathKey]pathStat{{}: statWith(time.Unix(1, 0), "..........")}, 1, 0},
		{"one loss in ten rounds", map[pathKey]pathStat{{}: statWith(time.Unix(1, 0), "x.........")}, 1, 1},
		{"loss aged out", map[pathKey]pathStat{{}: statWith(time.Unix(1, 0), "x..........")}, 1, 0},
		{"only a non-current path", map[pathKey]pathStat{{relay: relay}: statWith(time.Unix(1, 0), ".")}, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			hi.pathStats = tt.stats
			m, l := countPathPeers([]*HostInfo{hi, {}})
			assert.Equal(t, tt.wantMeasured, m)
			assert.Equal(t, tt.wl, l)
		})
	}
}

func Test_PathStats_SafeToCopyDuringARound(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	p := &pathProbeState{started: time.Unix(1, 0), legs: []probeLeg{
		{rtt: time.Millisecond, got: true},
		{relay: netip.MustParseAddr("172.1.1.2")},
	}}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for n := 0; n < 1000; n++ {
			hi.notePathRound(p)
		}
	}()
	for n := 0; n < 1000; n++ {
		copyHostInfo(hi, nil)
		countPathPeers([]*HostInfo{hi})
	}
	wg.Wait()
}

func TestProbeLegKeyUplink(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	tests := []struct {
		name string
		leg  probeLeg
		want pathKey
	}{
		{"direct on uplink 1", probeLeg{uplink: 1}, pathKey{uplink: 1}},
		{"direct without uplinks", probeLeg{}, pathKey{}},
		{"relay ignores the uplink", probeLeg{relay: relay, uplink: 1}, pathKey{relay: relay}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.leg.key())
		})
	}
}

func TestCurrentPathKeyUplink(t *testing.T) {
	pin := netip.MustParseAddr("172.1.1.3")
	direct := probePeer(t, "172.1.1.9", "172.1.1.2")
	direct.SetRemoteVia(direct.GetRemote(), 1)
	k, ok := direct.currentPathKey()
	assert.True(t, ok)
	assert.Equal(t, pathKey{uplink: 1}, k, "a direct tunnel on uplink 1 is the direct path of uplink 1")

	pinned := probePeer(t, "172.1.1.9", "172.1.1.2")
	pinned.SetRemoteVia(pinned.GetRemote(), 1)
	pinned.pinRelay(pin)
	k, ok = pinned.currentPathKey()
	assert.True(t, ok)
	assert.Equal(t, pathKey{relay: pin}, k, "a relay path carries uplink 0 whatever the tunnel's uplink")
}

func TestPathSnapshotsUplinkOrder(t *testing.T) {
	at := time.Unix(100, 0)
	r1, r2 := netip.MustParseAddr("172.1.1.2"), netip.MustParseAddr("172.1.1.3")
	hi := &HostInfo{pathStats: map[pathKey]pathStat{
		{relay: r2}: statWith(at, "."),
		{uplink: 1}: statWith(at, "."),
		{relay: r1}: statWith(at, "."),
		{uplink: 0}: statWith(at, "."),
	}}
	var got []pathKey
	for _, s := range hi.pathSnapshots(at) {
		got = append(got, s.key)
	}
	assert.Equal(t, []pathKey{{uplink: 0}, {uplink: 1}, {relay: r1}, {relay: r2}}, got)
}
