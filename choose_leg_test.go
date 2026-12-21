package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func leg(relay string, ms int) probeLeg {
	var a netip.Addr
	if relay != "" {
		a = netip.MustParseAddr(relay)
	}
	return probeLeg{relay: a, rtt: time.Duration(ms) * time.Millisecond, got: true}
}

func TestChooseLegWithoutSpreadPicksFastest(t *testing.T) {
	legs := []probeLeg{leg("10.0.0.1", 30), leg("10.0.0.2", 10), leg("10.0.0.6", 20)}
	got, ok := chooseLeg(legs, 0, 12345)
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("10.0.0.2"), got.relay)
}

func TestChooseLegPrefersDirectWithinSpread(t *testing.T) {
	legs := []probeLeg{leg("10.0.0.2", 10), leg("", 11), leg("10.0.0.1", 10)}
	got, ok := chooseLeg(legs, 20, 999)
	assert.True(t, ok)
	assert.False(t, got.relay.IsValid(), "the direct path must be chosen")
}

func TestChooseLegPrefersFastestDirectWithinSpread(t *testing.T) {
	legs := []probeLeg{leg("10.0.0.2", 10), leg("", 12), leg("", 11)}
	got, ok := chooseLeg(legs, 25, 999)
	assert.True(t, ok)
	assert.False(t, got.relay.IsValid())
	assert.Equal(t, 11*time.Millisecond, got.rtt)
}

func TestChooseLegSpreadsEqualRelays(t *testing.T) {
	legs := []probeLeg{leg("10.0.0.1", 10), leg("10.0.0.2", 11), leg("10.0.0.6", 10)}
	seen := map[netip.Addr]int{}
	for seed := uint64(0); seed < 300; seed++ {
		got, ok := chooseLeg(legs, 20, seed)
		assert.True(t, ok)
		seen[got.relay]++
	}
	assert.Len(t, seen, 3, "every equal relay must be used")
	for relay, n := range seen {
		assert.Greater(t, n, 50, "path %s was chosen too rarely", relay)
	}
}

func TestChooseLegIsStableForSameSeed(t *testing.T) {
	legs := []probeLeg{leg("10.0.0.1", 10), leg("10.0.0.2", 11), leg("10.0.0.6", 10)}
	first, _ := chooseLeg(legs, 20, 42)
	for range 20 {
		got, _ := chooseLeg(legs, 20, 42)
		assert.Equal(t, first.relay, got.relay)
	}
	// Leg order must not change the answer.
	shuffled := []probeLeg{legs[2], legs[0], legs[1]}
	got, _ := chooseLeg(shuffled, 20, 42)
	assert.Equal(t, first.relay, got.relay)
}

func TestChooseLegExcludesSlowPaths(t *testing.T) {
	legs := []probeLeg{leg("10.0.0.1", 10), leg("10.0.0.2", 100)}
	for seed := uint64(0); seed < 50; seed++ {
		got, ok := chooseLeg(legs, 20, seed)
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddr("10.0.0.1"), got.relay)
	}
}

func TestChooseLegIgnoresSilentPaths(t *testing.T) {
	silent := leg("10.0.0.1", 1)
	silent.got = false
	legs := []probeLeg{silent, leg("10.0.0.2", 50)}
	got, ok := chooseLeg(legs, 20, 7)
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("10.0.0.2"), got.relay)
}

func TestDropPrimaryDirectWhenSecondaryAlive(t *testing.T) {
	u0 := probeLeg{uplink: 0, rtt: 8 * time.Millisecond, got: true}
	u1 := probeLeg{uplink: 1, rtt: 11 * time.Millisecond, got: true}
	u2 := probeLeg{uplink: 2, rtt: 10 * time.Millisecond, got: true}
	rel := leg("10.0.0.10", 12)

	t.Run("drops u0 when healthy secondary direct uplink exists", func(t *testing.T) {
		got := dropPrimaryDirectWhenSecondaryAlive([]probeLeg{u0, u1, u2, rel}, nil)
		assert.Equal(t, []probeLeg{u1, u2, rel}, got)
		best, ok := chooseLeg(got, 20, 1)
		assert.True(t, ok)
		assert.False(t, best.relay.IsValid())
		assert.Equal(t, uint8(2), best.uplink)
	})

	t.Run("keeps u0 when no secondary direct uplink replied (symmetric NAT)", func(t *testing.T) {
		got := dropPrimaryDirectWhenSecondaryAlive([]probeLeg{u0, rel}, nil)
		assert.Equal(t, []probeLeg{u0, rel}, got)
	})

	t.Run("keeps u0 when every secondary direct uplink is bulk-blocked", func(t *testing.T) {
		blocked := func(k pathKey) bool { return !k.relay.IsValid() && k.uplink > 0 }
		got := dropPrimaryDirectWhenSecondaryAlive([]probeLeg{u0, u1, u2}, blocked)
		assert.Equal(t, []probeLeg{u0, u1, u2}, got)
	})

	t.Run("drops u0 when at least one secondary is not bulk-blocked", func(t *testing.T) {
		blocked := func(k pathKey) bool { return !k.relay.IsValid() && k.uplink == 1 }
		got := dropPrimaryDirectWhenSecondaryAlive([]probeLeg{u0, u1, u2}, blocked)
		assert.Equal(t, []probeLeg{u1, u2}, got)
	})
}
