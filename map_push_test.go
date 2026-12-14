package nebula

import (
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/header"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mapPushYAML(amLh bool, interval string) string {
	y := "listen:\n  port: 4242\nlighthouse:\n  am_lighthouse: " + map[bool]string{true: "true", false: "false"}[amLh] + "\n"
	if interval != "" {
		y += "  map_push_interval: " + interval + "\n"
	}
	return y
}

func Test_LightHouse_MapPushIntervalReload(t *testing.T) {
	lh, c, _ := syncLighthouse(t, true, "")
	assert.Equal(t, int64(0), lh.mapPushInterval.Load())

	steps := []struct {
		yaml string
		want time.Duration
	}{
		{mapPushYAML(true, "30s"), 30 * time.Second},
		{mapPushYAML(true, "1m"), time.Minute},
		{mapPushYAML(true, "-5s"), 0},
	}
	for _, s := range steps {
		res := c.ReloadConfigString(s.yaml)
		require.NoError(t, res.Err)
		require.False(t, res.Failed)
		assert.Equal(t, int64(s.want), lh.mapPushInterval.Load(), s.yaml)
	}

	node, _, buf := syncLighthouse(t, false, "  map_push_interval: 30s\n")
	assert.Equal(t, int64(0), node.mapPushInterval.Load())
	assert.Contains(t, buf.String(), "lighthouse.map_push_interval is ignored on a non-lighthouse")
}

func Test_RowDue(t *testing.T) {
	t0 := time.Unix(1000, 0)
	row := linkRowView{Seq: 5, Updated: t0}
	mark := sentMark{seq: 5, updated: t0, at: t0}
	tests := []struct {
		name string
		m    sentMark
		ok   bool
		r    linkRowView
		now  time.Time
		want bool
	}{
		{"no mark", sentMark{}, false, row, t0, true},
		{"same, 10s", mark, true, row, t0.Add(10 * time.Second), false},
		{"same, 30s", mark, true, row, t0.Add(30 * time.Second), true},
		{"other seq", mark, true, linkRowView{Seq: 6, Updated: t0}, t0.Add(time.Second), true},
		{"other updated", mark, true, linkRowView{Seq: 5, Updated: t0.Add(time.Second)}, t0.Add(time.Second), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rowDue(tc.m, tc.ok, tc.r, 30*time.Second, tc.now))
		})
	}
}

func Test_MapPushTargets(t *testing.T) {
	self := netip.MustParseAddr("10.128.0.1")
	peer := netip.MustParseAddr("10.128.0.2")
	a, b := netip.MustParseAddr("10.128.0.20"), netip.MustParseAddr("10.128.0.30")
	isSelf := func(x netip.Addr) bool { return x == self }
	inSync := func(x netip.Addr) bool { return x == peer }

	rows := []linkRowView{{Origin: self}, {Origin: b}, {Origin: peer}, {Origin: a}}
	assert.Equal(t, []netip.Addr{a, b}, mapPushTargets(rows, isSelf, inSync))
	assert.Empty(t, mapPushTargets(nil, isSelf, inSync))
}

func Test_MapPushEntries(t *testing.T) {
	now := time.Unix(1000, 0)
	p1, p2, p3 := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.6"), netip.MustParseAddr("10.0.0.7")
	r := linkRowView{Entries: []linkEntryView{
		{Peer: p1, RttUs: 1500, LossPermille: 3, AgeS: 7, Active: true, At: now.Add(-3 * time.Second)},
		{Peer: p2, Via: p3, AgeS: 1, At: now},
		{Peer: p3, AgeS: math.MaxUint32, At: now.Add(-time.Minute)},
	}}
	got := mapPushEntries(r, now)
	require.Len(t, got, 2)
	assert.Equal(t, p1, protoAddrOrZero(got[0].Peer))
	assert.Equal(t, uint32(10), got[0].AgeS)
	assert.Equal(t, uint32(1500), got[0].RttUs)
	assert.Equal(t, uint32(3), got[0].LossPermille)
	assert.True(t, got[0].Active)
	assert.Equal(t, uint32(math.MaxUint32), got[1].AgeS)
	assert.Empty(t, mapPushEntries(linkRowView{}, now))
}

type mapPushTestWriter struct {
	mockEncWriter
	mu    sync.Mutex
	known map[netip.Addr]*HostInfo
	byHI  map[*HostInfo]netip.Addr
	sent  []linkTestSent
}

func newMapPushTestWriter(known ...netip.Addr) *mapPushTestWriter {
	w := &mapPushTestWriter{known: map[netip.Addr]*HostInfo{}, byHI: map[*HostInfo]netip.Addr{}}
	for _, a := range known {
		hi := &HostInfo{}
		w.known[a] = hi
		w.byHI[hi] = a
	}
	return w
}

func (w *mapPushTestWriter) GetHostInfo(a netip.Addr) *HostInfo { return w.known[a] }

func (w *mapPushTestWriter) SendMessageToHostInfo(_ header.MessageType, _ header.MessageSubType, hi *HostInfo, p, _, _ []byte) {
	msg := &NebulaMeta{}
	if err := msg.Unmarshal(p); err != nil {
		panic(err)
	}
	w.mu.Lock()
	w.sent = append(w.sent, linkTestSent{w.byHI[hi], msg})
	w.mu.Unlock()
}

func (w *mapPushTestWriter) take() map[netip.Addr][]netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[netip.Addr][]netip.Addr{}
	for _, s := range w.sent {
		out[s.to] = append(out[s.to], protoAddrOrZero(s.msg.Details.Origin))
	}
	w.sent = nil
	return out
}

func Test_LightHouse_PushRows(t *testing.T) {
	a, b, c := netip.MustParseAddr("10.128.0.20"), netip.MustParseAddr("10.128.0.21"), netip.MustParseAddr("10.128.0.22")
	t0 := time.Unix(1000, 0)
	mkRow := func(o netip.Addr, seq uint64) linkRowView {
		return linkRowView{Origin: o, Seq: seq, Updated: t0, Entries: []linkEntryView{
			{Peer: netip.MustParseAddr("10.128.0.99"), RttUs: 1000, At: t0},
		}}
	}
	rows := []linkRowView{mkRow(a, 1), mkRow(b, 1), mkRow(c, 1)}

	lh, _, _ := syncLighthouse(t, true, "")
	w := newMapPushTestWriter(a, b)
	lh.ifce = w
	pw := newMapPushWorker()
	interval := 30 * time.Second

	lh.pushRows(pw, rows, interval, t0)
	assert.Equal(t, map[netip.Addr][]netip.Addr{a: {b, c}, b: {a, c}}, w.take(), "first tick")

	lh.pushRows(pw, rows, interval, t0.Add(time.Second))
	assert.Empty(t, w.take(), "nothing changed")

	rows[1] = mkRow(b, 2)
	lh.pushRows(pw, rows, interval, t0.Add(2*time.Second))
	assert.Equal(t, map[netip.Addr][]netip.Addr{a: {b}}, w.take(), "b changed")

	lh.pushRows(pw, rows, interval, t0.Add(2*time.Second+interval))
	assert.Equal(t, map[netip.Addr][]netip.Addr{a: {b, c}, b: {a, c}}, w.take(), "interval passed")

	// A node that left the map loses its marks.
	lh.pushRows(pw, rows[:2], interval, t0.Add(3*time.Second+interval))
	assert.NotContains(t, pw.sent, c)
	assert.NotContains(t, pw.sent[a], c)
}

func Test_LightHouse_SendRowChunksShareSeq(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var entries []linkEntryView
	for i := 0; i < 30; i++ {
		entries = append(entries, linkEntryView{
			Peer: netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)}), RttUs: 1000 + uint32(i), At: t0,
		})
	}
	r := linkRowView{Origin: netip.MustParseAddr("10.128.0.20"), Seq: 77, Updated: t0, Flags: linkFlagAmRelay, Entries: entries}
	to := netip.MustParseAddr("10.128.0.21")

	lh, _, _ := syncLighthouse(t, true, "")
	w := newMapPushTestWriter(to)
	lh.ifce = w
	n := lh.sendRow(newMapPushWorker(), w.known[to], r, t0)

	require.Equal(t, 2, n)
	require.Len(t, w.sent, 2)
	total := 0
	for _, s := range w.sent {
		d := s.msg.Details
		assert.Equal(t, NebulaMeta_MapPush, s.msg.Type)
		assert.Equal(t, r.Origin, protoAddrOrZero(d.Origin))
		assert.Equal(t, uint64(77), d.Seq)
		assert.Equal(t, linkFlagAmRelay, d.Flags)
		total += len(d.Links)
	}
	assert.Equal(t, 30, total)
}

// Test_LightHouse_SendRowEmptyDirectStillPushesFlags verifies that a row with
// no direct entries still sends one empty MapPush chunk carrying its Flags.
func Test_LightHouse_SendRowEmptyDirectStillPushesFlags(t *testing.T) {
	t0 := time.Unix(1000, 0)
	to := netip.MustParseAddr("10.128.0.21")
	r := linkRowView{
		Origin:  netip.MustParseAddr("10.128.0.20"),
		Seq:     12,
		Updated: t0,
		Flags:   linkFlagAmRelay | linkFlagLowMTU,
	}
	lh, _, _ := syncLighthouse(t, true, "")
	w := newMapPushTestWriter(to)
	lh.ifce = w

	n := lh.sendRow(newMapPushWorker(), w.known[to], r, t0)
	require.Equal(t, 1, n)
	require.Len(t, w.sent, 1)
	assert.Equal(t, NebulaMeta_MapPush, w.sent[0].msg.Type)
	assert.Equal(t, uint64(12), w.sent[0].msg.Details.Seq)
	assert.Equal(t, linkFlagAmRelay|linkFlagLowMTU, w.sent[0].msg.Details.Flags)
	assert.Empty(t, w.sent[0].msg.Details.Links)
}
