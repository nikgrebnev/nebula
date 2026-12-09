package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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
