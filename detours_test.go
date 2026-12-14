package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func row(origin string, flags uint32, entries ...linkEntryView) linkRowView {
	return linkRowView{Origin: netip.MustParseAddr("10.128.0." + origin), Seq: 1, Flags: flags, Entries: entries}
}

func direct(peer string, rttUs, loss uint32, at time.Time) linkEntryView {
	return linkEntryView{Peer: netip.MustParseAddr("10.128.0." + peer), RttUs: rttUs, LossPermille: loss, At: at}
}

func Test_ComputeDetours(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	ad := func(s string) netip.Addr { return netip.MustParseAddr("10.128.0." + s) }
	d := func(target, relay string, cost uint32) detour {
		return detour{Target: ad(target), Relay: ad(relay), CostUs: cost}
	}
	const R = linkFlagAmRelay
	ms := uint32(1000)
	e := func(p string) linkEntryView { return direct(p, 10*ms, 0, now) }

	old := direct("2", 10*ms, 0, now.Add(-3*time.Minute))
	aged := direct("2", 10*ms, 0, now)
	aged.AgeS = 400
	via := direct("2", 10*ms, 0, now)
	via.Via = ad("4")
	lossy := direct("2", 10*ms, 1000, now)
	zero := direct("2", 0, 0, now)

	tri := []linkRowView{row("1", 0, e("3")), row("3", R, e("2"))}
	four := []linkRowView{
		row("1", 0, e("3"), e("4"), e("5"), e("6")),
		row("3", R, e("2")), row("4", R, e("2")), row("5", R, e("2")), row("6", R, e("2")),
	}

	tests := []struct {
		name string
		rows []linkRowView
		self string
		want map[string][]detour
	}{
		{"triangle", tri, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"no am_relay", []linkRowView{row("1", 0, e("3")), row("3", 0, e("2"))}, "1", map[string][]detour{"2": nil}},
		{"relay without row", []linkRowView{row("1", 0, e("3")), row("2", 0, e("3"))}, "1", map[string][]detour{"2": nil}},
		{"stale by At", []linkRowView{row("1", 0, e("3")), row("3", R, old)}, "1", map[string][]detour{"2": nil}},
		{"stale by AgeS", []linkRowView{row("1", 0, e("3")), row("3", R, aged)}, "1", map[string][]detour{"2": nil}},
		{"loss costs", []linkRowView{
			row("1", 0, e("3"), e("4")),
			row("3", R, direct("2", 10*ms, 100, now)),
			row("4", R, direct("2", 12*ms, 0, now)),
		}, "1", map[string][]detour{"2": {d("2", "4", 22000), d("2", "3", 23000)}}},
		{"no own row", []linkRowView{row("3", R, e("1"), e("2"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"A-X only in X row", []linkRowView{row("1", 0, e("4")), row("3", R, e("1"), e("2"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"own row wins", []linkRowView{row("1", 0, e("3")), row("3", R, direct("1", 50*ms, 0, now), e("2"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"X-B only in B row", []linkRowView{row("1", 0, e("3")), row("3", R, e("1")), row("2", 0, e("3"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"via is not direct", []linkRowView{row("1", 0, e("3")), row("3", R, via)}, "1", map[string][]detour{"2": nil}},
		{"full loss", []linkRowView{row("1", 0, e("3")), row("3", R, lossy)}, "1", map[string][]detour{"2": nil}},
		{"zero rtt", []linkRowView{row("1", 0, e("3")), row("3", R, zero)}, "1", map[string][]detour{"2": nil}},
		{"four relays", four, "1", map[string][]detour{"2": {d("2", "3", 20000), d("2", "4", 20000), d("2", "5", 20000)}}},
		{"cheapest duplicate entry kept", []linkRowView{row("1", 0, direct("3", 30*ms, 0, now), e("3")), row("3", R, e("2"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"B only in X row", []linkRowView{row("1", 0, e("3")), row("3", R, e("2"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"X == B", []linkRowView{row("2", R, e("1"))}, "1", map[string][]detour{"2": nil}},
		{"X == self", []linkRowView{row("1", R, e("2")), row("3", R, e("1"), e("2"))}, "1", map[string][]detour{"2": {d("2", "3", 20000)}}},
		{"other viewpoint", tri, "3", map[string][]detour{"2": nil, "1": nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeDetours(tt.rows, ad(tt.self), now)
			assert.NotNil(t, got)
			for target, want := range tt.want {
				assert.Equal(t, want, got[ad(target)], target)
			}
		})
	}

	t.Run("invalid self", func(t *testing.T) {
		got := computeDetours(tri, netip.Addr{}, now)
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})
	t.Run("empty", func(t *testing.T) {
		got := computeDetours(nil, ad("1"), now)
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})
	t.Run("X is not self's own transit", func(t *testing.T) {
		got := computeDetours([]linkRowView{row("1", R, e("2")), row("3", R, e("1"), e("2"))}, ad("1"), now)
		for _, ds := range got {
			for _, x := range ds {
				assert.NotEqual(t, ad("1"), x.Relay)
			}
		}
	})
}

func Test_LinkCostUs(t *testing.T) {
	tests := []struct{ rtt, loss, want uint32 }{
		{10000, 0, 10000},
		{10000, 100, 13000},
		{10000, 1000, 40000},
		{10000, 5000, 40000},
		{0, 0, 0},
		{^uint32(0), 500, ^uint32(0)},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, linkCostUs(tt.rtt, tt.loss), "rtt=%d loss=%d", tt.rtt, tt.loss)
	}
}

func Test_ComputeDetoursDeterministic(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	self := netip.MustParseAddr("10.128.0.1")
	e := func(p string) linkEntryView { return direct(p, 10000, 0, now) }
	a := []linkRowView{row("1", 0, e("3"), e("4")), row("3", linkFlagAmRelay, e("2")), row("4", linkFlagAmRelay, e("2"))}
	b := []linkRowView{row("4", linkFlagAmRelay, e("2")), row("3", linkFlagAmRelay, e("2")), row("1", 0, e("4"), e("3"))}
	assert.Equal(t, computeDetours(a, self, now), computeDetours(b, self, now))
}

func Test_ComputeDetoursDoesNotMutate(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	self := netip.MustParseAddr("10.128.0.1")
	e := func(p string) linkEntryView { return direct(p, 10000, 50, now) }
	rows := []linkRowView{row("3", linkFlagAmRelay, e("2"), e("1")), row("1", 0, e("3"))}
	before := []linkRowView{row("3", linkFlagAmRelay, e("2"), e("1")), row("1", 0, e("3"))}
	computeDetours(rows, self, now)
	assert.Equal(t, before, rows)
}

// Test_ComputeDetours_LowMTUAndDeadTombstone verifies that relays advertising
// linkFlagLowMTU are excluded from detours, and that a fresh 100%-loss
// measurement blocks symmetric fallback from the peer's row.
func Test_ComputeDetours_LowMTUAndDeadTombstone(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ad := func(s string) netip.Addr { return netip.MustParseAddr("10.128.0." + s) }
	e := func(p string) linkEntryView { return direct(p, 10000, 0, now) }
	const R = linkFlagAmRelay

	gotLow := computeDetours([]linkRowView{
		row("1", 0, e("3")),
		row("3", R|linkFlagLowMTU, e("2")),
	}, ad("1"), now)
	assert.Empty(t, gotLow[ad("2")], "low-MTU relay excluded from detours")

	// Self reports 100% loss to relay .3, while .3 still has an older row listing self.
	// The dead tombstone must block symmetric fallback.
	gotDead := computeDetours([]linkRowView{
		row("1", 0, direct("3", 0, 1000, now)),
		row("3", R, e("1"), e("2")),
	}, ad("1"), now)
	assert.Empty(t, gotDead[ad("2")], "100%-loss tombstone must block symmetric fallback")
}
