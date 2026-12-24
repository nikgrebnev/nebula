package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExitClient_DynamicSplitRoutes_DefaultDisabledAndBatchUpsert(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	exit1 := netip.MustParseAddr("10.100.0.3")
	exit2 := netip.MustParseAddr("10.100.0.4")
	selfIP := netip.MustParseAddr("10.100.0.10")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: false,
			Exits:          []netip.Addr{exit1},
		},
		Now:    func() time.Time { return now },
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
	})
	require.NoError(t, err)

	// Invalid entries (TTL<=0, self via, IPv4-mapped IPv6, direct+via conflict) are skipped.
	inserted := ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{
			Prefix: netip.MustParsePrefix("198.51.100.10/32"),
			Route:  ExitSplitRoute{Via: exit2},
			TTL:    60 * time.Second,
			Domain: "app.example.org",
		},
		{
			Prefix: netip.MustParsePrefix("2001:db8::10/128"),
			Route:  ExitSplitRoute{Direct: true},
			TTL:    120 * time.Second,
			Domain: "direct.example.org",
		},
		{
			Prefix: netip.MustParsePrefix("203.0.113.5/32"),
			Route:  ExitSplitRoute{Via: exit1},
			TTL:    0, // invalid TTL
			Domain: "zero-ttl.example.org",
		},
		{
			Prefix: netip.MustParsePrefix("203.0.113.6/32"),
			Route:  ExitSplitRoute{Via: selfIP}, // invalid self via
			TTL:    60 * time.Second,
			Domain: "self-via.example.org",
		},
		{
			Prefix: netip.MustParsePrefix("::ffff:192.0.2.1/128"), // invalid 4in6
			Route:  ExitSplitRoute{Direct: true},
			TTL:    60 * time.Second,
			Domain: "mapped.example.org",
		},
		{
			Prefix: netip.MustParsePrefix("203.0.113.7/32"),
			Route:  ExitSplitRoute{Direct: true, Via: exit1}, // invalid conflict
			TTL:    60 * time.Second,
			Domain: "conflict.example.org",
		},
	})
	assert.Equal(t, 2, inserted)
	assert.Equal(t, 2, ec.DynamicSplitRouteCount())

	// Works even though default_enabled is false.
	gw, handled := ec.RouteFor(netip.MustParseAddr("198.51.100.10"))
	assert.True(t, handled)
	assert.Equal(t, exit2, gw)
	assert.True(t, ec.hasExitPeer(exit2))

	gw, handled = ec.RouteFor(netip.MustParseAddr("2001:db8::10"))
	assert.True(t, handled)
	assert.False(t, gw.IsValid()) // direct

	// Unmatched destination remains unhandled when default_enabled is false.
	gw, handled = ec.RouteFor(netip.MustParseAddr("192.0.2.99"))
	assert.False(t, handled)
	assert.False(t, gw.IsValid())
}

func TestExitClient_DynamicSplitRoutes_StaticPrecedenceAndReloadPreservation(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	exit1 := netip.MustParseAddr("10.100.0.3")
	exit2 := netip.MustParseAddr("10.100.0.4")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exit1, exit2},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("198.51.100.10/32"), Direct: true, Comment: "static-direct"},
			},
		},
		Now: func() time.Time { return now },
	})
	require.NoError(t, err)

	// Upsert dynamic route for exact same /32 prefix AND another /32 prefix.
	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{
			Prefix: netip.MustParsePrefix("198.51.100.10/32"),
			Route:  ExitSplitRoute{Via: exit2},
			TTL:    5 * time.Minute,
			Domain: "override.example.org",
		},
		{
			Prefix: netip.MustParsePrefix("198.51.100.20/32"),
			Route:  ExitSplitRoute{Via: exit2},
			TTL:    5 * time.Minute,
			Domain: "dynamic.example.org",
		},
	})

	// Static split_routes MUST win over dynamic route for exact same prefix.
	gw, handled := ec.RouteFor(netip.MustParseAddr("198.51.100.10"))
	assert.True(t, handled)
	assert.False(t, gw.IsValid(), "static Direct=true must take precedence over dynamic Via")

	gw, handled = ec.RouteFor(netip.MustParseAddr("198.51.100.20"))
	assert.True(t, handled)
	assert.Equal(t, exit2, gw)

	// Config reload preserves unexpired dynamic routes.
	c := config.NewC(nil)
	require.NoError(t, c.LoadString(`
exit_client:
  default_enabled: false
  exits: ["10.100.0.3", "10.100.0.4"]
`))
	res := c.ReloadConfigString(`
exit_client:
  default_enabled: true
  exits: ["10.100.0.3", "10.100.0.4"]
  split_routes:
    - cidr: "198.51.100.10/32"
      direct: true
`)
	require.NoError(t, res.Err)
	require.False(t, res.Failed)
	ec.ReloadConfig(c, nil)

	assert.Equal(t, 2, ec.DynamicSplitRouteCount())
	gw, handled = ec.RouteFor(netip.MustParseAddr("198.51.100.20"))
	assert.True(t, handled)
	assert.Equal(t, exit2, gw)
	gw, handled = ec.RouteFor(netip.MustParseAddr("198.51.100.10"))
	assert.True(t, handled)
	assert.False(t, gw.IsValid())
}

func TestExitClient_DynamicSplitRoutes_TTLExtendPruneAndClear(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	exit1 := netip.MustParseAddr("10.100.0.3")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: false,
			Exits:          []netip.Addr{exit1},
		},
		Now: getNow,
	})
	require.NoError(t, err)

	pfx1 := netip.MustParsePrefix("203.0.113.10/32")
	pfx2 := netip.MustParsePrefix("203.0.113.20/32")

	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{Prefix: pfx1, Route: ExitSplitRoute{Via: exit1}, TTL: 60 * time.Second, Domain: "a.example.org"},
		{Prefix: pfx2, Route: ExitSplitRoute{Via: exit1}, TTL: 30 * time.Second, Domain: "b.example.org"},
	})
	assert.Equal(t, 2, ec.DynamicSplitRouteCount())

	// At t+20s, extend pfx1 by another 60s -> expires at t+80s.
	advance(20 * time.Second)
	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{Prefix: pfx1, Route: ExitSplitRoute{Via: exit1}, TTL: 60 * time.Second, Domain: "a.example.org"},
	})

	// Prune at t+20s removes nothing.
	assert.Equal(t, 0, ec.PruneDynamicSplitRoutes(getNow()))
	assert.Equal(t, 2, ec.DynamicSplitRouteCount())

	// Advance to t+30s: pfx2 expires (expiresAt == t+30s), pfx1 remains (expiresAt == t+80s).
	advance(10 * time.Second)
	assert.Equal(t, 1, ec.PruneDynamicSplitRoutes(getNow()))
	assert.Equal(t, 1, ec.DynamicSplitRouteCount())

	_, handled := ec.RouteFor(netip.MustParseAddr("203.0.113.20"))
	assert.False(t, handled)
	gw, handled := ec.RouteFor(netip.MustParseAddr("203.0.113.10"))
	assert.True(t, handled)
	assert.Equal(t, exit1, gw)

	// ClearDynamicSplitRoutes removes remaining route.
	ec.ClearDynamicSplitRoutes()
	assert.Equal(t, 0, ec.DynamicSplitRouteCount())
	_, handled = ec.RouteFor(netip.MustParseAddr("203.0.113.10"))
	assert.False(t, handled)
}

func TestExitClient_DynamicSplitRoutes_ConcurrentRace(t *testing.T) {
	exit1 := netip.MustParseAddr("10.100.0.3")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: false,
			Exits:          []netip.Addr{exit1},
		},
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(10 + id)})
			pfx := netip.PrefixFrom(ip, 32)
			for range 50 {
				ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
					{Prefix: pfx, Route: ExitSplitRoute{Via: exit1}, TTL: time.Second, Domain: "race.example.org"},
				})
				ec.RouteFor(ip)
				ec.DynamicSplitRouteCount()
				ec.PruneDynamicSplitRoutes(time.Now().Add(-time.Second))
			}
		}(i)
	}
	wg.Wait()
	ec.ClearDynamicSplitRoutes()
}

func TestExitClient_DynamicSplitRoutes_BroaderStaticBeatsDynamicAndSafetyFilter(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	exit1 := netip.MustParseAddr("10.100.0.3")
	exit2 := netip.MustParseAddr("10.100.0.4")
	selfIP := netip.MustParseAddr("10.100.0.10")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exit1, exit2},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("192.168.0.0/16"), Direct: true, Comment: "lan"},
			},
		},
		Now:    func() time.Time { return now },
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
	})
	require.NoError(t, err)

	// Broader static /16 Direct must beat dynamic /32 Via exit2 inside 192.168.0.0/16.
	inserted := ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{Prefix: netip.MustParsePrefix("192.168.1.50/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute, Domain: "lan.example"},
	})
	assert.Equal(t, 1, inserted)
	gw, handled := ec.RouteFor(netip.MustParseAddr("192.168.1.50"))
	assert.True(t, handled)
	assert.False(t, gw.IsValid(), "broader static /16 Direct must shadow dynamic /32")

	// Reject unsafe/bogon/self/exit/overlapping prefixes in UpsertDynamicSplitRoutes.
	unsafe := []DynamicSplitRouteEntry{
		{Prefix: netip.MustParsePrefix("0.0.0.0/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("127.0.0.1/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("::1/128"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("169.254.1.1/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("fe80::1/128"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("224.0.0.1/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("ff02::1/128"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("255.255.255.255/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},
		{Prefix: netip.MustParsePrefix("10.100.0.3/32"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},    // known exit
		{Prefix: netip.MustParsePrefix("10.100.0.0/24"), Route: ExitSplitRoute{Via: exit2}, TTL: time.Minute},    // contains Via & self
		{Prefix: netip.MustParsePrefix("10.100.0.10/32"), Route: ExitSplitRoute{Direct: true}, TTL: time.Minute}, // self IP
	}
	assert.Equal(t, 0, ec.UpsertDynamicSplitRoutes(unsafe))
}

func TestExitClient_DynamicSplitRoutes_CapEvictionAndNoOpRebuildSkip(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	exit1 := netip.MustParseAddr("10.100.0.3")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exit1},
		},
		Now: func() time.Time { return now },
	})
	require.NoError(t, err)

	active, ok := ec.ActiveExitForDNS()
	assert.True(t, ok)
	assert.Equal(t, exit1, active)

	// Upserting the same Direct/Via with a different domain/comment should NOT rebuild routeSnap.
	pfx := netip.MustParsePrefix("198.51.100.42/32")
	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{Prefix: pfx, Route: ExitSplitRoute{Direct: true, Comment: "a"}, TTL: 2 * time.Minute, Domain: "a.example"},
	})
	snapBefore := ec.routeSnap.Load()
	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{Prefix: pfx, Route: ExitSplitRoute{Direct: true, Comment: "b"}, TTL: 5 * time.Minute, Domain: "b.example"},
	})
	snapAfter := ec.routeSnap.Load()
	assert.Same(t, snapBefore, snapAfter, "unchanged Direct/Via upsert must not rebuild routeSnap")

	// Fill up to maxDynamicSplitRoutes and confirm oldest entry is evicted cleanly.
	entries := make([]DynamicSplitRouteEntry, 0, maxDynamicSplitRoutes)
	for i := range maxDynamicSplitRoutes {
		b2 := byte((i >> 8) & 0xff)
		b3 := byte(i & 0xff)
		ip := netip.AddrFrom4([4]byte{198, 18, b2, b3})
		ttl := time.Duration(i+10) * time.Second
		entries = append(entries, DynamicSplitRouteEntry{
			Prefix: netip.PrefixFrom(ip, 32),
			Route:  ExitSplitRoute{Direct: true},
			TTL:    ttl,
		})
	}
	ec.ClearDynamicSplitRoutes()
	ec.UpsertDynamicSplitRoutes(entries)
	assert.Equal(t, maxDynamicSplitRoutes, ec.DynamicSplitRouteCount())

	// Add one more -> cap stays maxDynamicSplitRoutes and earliest-expiring (198.18.0.0) is evicted.
	extra := netip.MustParsePrefix("203.0.113.200/32")
	ec.UpsertDynamicSplitRoutes([]DynamicSplitRouteEntry{
		{Prefix: extra, Route: ExitSplitRoute{Direct: true}, TTL: time.Hour},
	})
	assert.Equal(t, maxDynamicSplitRoutes, ec.DynamicSplitRouteCount())
	gw, _ := ec.RouteFor(netip.MustParseAddr("198.18.0.0"))
	assert.Equal(t, exit1, gw, "earliest-expiring dynamic entry should be evicted when capped")
	gw, _ = ec.RouteFor(netip.MustParseAddr("203.0.113.200"))
	assert.False(t, gw.IsValid(), "newly inserted entry should be active")
}
