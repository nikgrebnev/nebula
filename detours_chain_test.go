package nebula

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_ChainDetours_Compute(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ad := func(s string) netip.Addr { return netip.MustParseAddr("10.128.0." + s) }
	ms := uint32(1000)
	e := func(p string, rtt uint32) linkEntryView { return direct(p, rtt*ms, 0, now) }
	const R, RC, C = linkFlagAmRelay, linkFlagAmRelay | linkFlagChainReady, linkFlagChainReady
	chain := func(x, y string, cost uint32) detour {
		return detour{Target: ad("2"), Relay: ad(x), Chain: ad(y), CostUs: cost * ms}
	}

	viaXY := e("4", 20)
	viaXY.Via = ad("9")
	staleXY := e("4", 20)
	staleXY.AgeS = uint32(detourLinkMaxAge/time.Second) + 1

	// Self .1, target .2, chain .1 -> .3 -> .4 -> .2 at 10+20+30 ms.
	line := func(xFlags, yFlags uint32, xy linkEntryView) []linkRowView {
		return []linkRowView{row("1", 0, e("3", 10)), row("3", xFlags, xy), row("4", yFlags, e("2", 30))}
	}
	tests := []struct {
		name string
		rows []linkRowView
		want []detour
	}{
		{"single relay wins", []linkRowView{
			row("1", 0, e("3", 10), e("5", 10)),
			row("3", RC, e("4", 20)), row("4", RC, e("2", 30)), row("5", R, e("2", 90)),
		}, []detour{{Target: ad("2"), Relay: ad("5"), CostUs: 100 * ms}}},
		{"chain", line(RC, RC, e("4", 20)), []detour{chain("3", "4", 60)}},
		{"Y not chain ready", line(RC, R, e("4", 20)), nil},
		{"X not chain ready", line(R, RC, e("4", 20)), nil},
		{"X-Y through a relay", line(RC, RC, viaXY), nil},
		{"X-Y stale", line(RC, RC, staleXY), nil},
		{"X == Y", []linkRowView{row("1", 0, e("3", 10)), row("3", C, e("2", 30))}, nil},
		{"X == B", []linkRowView{row("1", 0, e("2", 10)), row("2", RC, e("4", 20)), row("4", RC)}, nil},
		{"Y == self", []linkRowView{row("1", RC, e("3", 10), e("2", 10)), row("3", C)}, nil},
		{"X-Y only in Y's row", []linkRowView{
			row("1", 0, e("3", 10)), row("3", RC), row("4", RC, e("3", 20), e("2", 30)),
		}, []detour{chain("3", "4", 60)}},
		{"five pairs, three best", fivePairs(e), []detour{chain("5", "4", 25), chain("3", "4", 30), chain("3", "6", 30)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := computeDetours(tc.rows, ad("1"), now)[ad("2")]
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("deterministic", func(t *testing.T) {
		rows := fivePairs(e)
		first := computeDetours(rows, ad("1"), now)
		slices.Reverse(rows)
		assert.Equal(t, first, computeDetours(rows, ad("1"), now))
	})
	t.Run("cost saturates", func(t *testing.T) {
		huge := direct("4", 1<<31, 0, now)
		rows := []linkRowView{row("1", 0, direct("3", 1<<31, 0, now)), row("3", RC, huge), row("4", RC, direct("2", 1<<31, 0, now))}
		got := computeDetours(rows, ad("1"), now)[ad("2")]
		require.Len(t, got, 1)
		assert.Equal(t, uint32(1<<32-1), got[0].CostUs)
	})
}

// fivePairs gives self .1 two first links (.3, .5) and three second links
// (.4, .6, .7) to target .2: pairs (3,4) (3,6) (3,7) (5,4) (5,6), all at
// 30 ms except (5,4) at 25 ms.
func fivePairs(e func(string, uint32) linkEntryView) []linkRowView {
	const RC = linkFlagAmRelay | linkFlagChainReady
	return []linkRowView{
		row("1", 0, e("3", 10), e("5", 10)),
		row("3", RC, e("4", 10), e("6", 10), e("7", 10)),
		row("5", RC, e("4", 5), e("6", 10)),
		row("4", RC, e("2", 10)), row("6", RC, e("2", 10)), row("7", RC, e("2", 10)),
	}
}

// chainMap fills a node's copy with self -> X -> Y -> B, X and Y both chain
// ready, and no single relay to B.
func chainMap(lh *LightHouse, self netip.Addr, now time.Time) {
	const RC = linkFlagAmRelay | linkFlagChainReady
	x, y := netip.MustParseAddr(nmX), netip.MustParseAddr(nmC)
	lh.nodeMap.apply(self, 1, 0, []*LinkEntry{linkEntry(nmX, "", 1000, 0)}, now)
	lh.nodeMap.apply(x, 1, RC, []*LinkEntry{linkEntry(nmC, "", 2000, 0)}, now)
	lh.nodeMap.apply(y, 1, RC, []*LinkEntry{linkEntry(nmB, "", 3000, 0)}, now)
}

// Test_ChainDetours_DetourRelaysDetourCost: the single-relay users (049b,
// 052) must not see a chain, the chain user (065) must.
func Test_ChainDetours_DetourRelaysDetourCost(t *testing.T) {
	b, x, y := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX), netip.MustParseAddr(nmC)
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	chainMap(lh, lh.selfAddr(), lmT0)

	assert.Empty(t, lh.detourRelays(b, lmT0, 3))
	_, listed, any := lh.detourCost(b, x, lmT0)
	assert.False(t, listed)
	assert.False(t, any)
	assert.Equal(t, []detour{{Target: b, Relay: x, Chain: y, CostUs: 6000}}, lh.chainDetours(b, lmT0, maxChainsPerTarget))
}

func Test_ChainDetours_MapJSON(t *testing.T) {
	b, x, y := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX), netip.MustParseAddr(nmC)
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	now := time.Now()
	chainMap(lh, lh.selfAddr(), now)
	ctrl := &Control{f: &Interface{lightHouse: lh}}

	ds := ctrl.Detours()
	var toB []ControlDetour
	for _, d := range ds {
		if d.Target == b {
			toB = append(toB, d)
		}
	}
	assert.Equal(t, []ControlDetour{{Target: b, Relay: x, Chain: y, CostUs: 6000}}, toB)

	rows, ok := ctrl.linkMapView(now)
	require.True(t, ok)
	rep := buildMapReport(rows, mapDetours(ds), now)
	assert.Contains(t, rep.Detours, mapDetour{Target: nmB, Relay: nmX, Chain: nmC, CostMs: 6})
	for _, r := range rep.Rows {
		want := r.Origin == nmX || r.Origin == nmC
		assert.Equal(t, want, r.ChainReady, r.Origin)
	}
	js, err := json.Marshal(rep)
	require.NoError(t, err)
	assert.Contains(t, string(js), `"chain":"`+nmC+`"`)
}
