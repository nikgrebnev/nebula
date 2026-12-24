package nebula

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func makeAppFlowPacket(proto uint8, srcPort, dstPort uint16, dst string) *firewall.Packet {
	return &firewall.Packet{
		LocalAddr:  netip.MustParseAddr("10.42.0.2"),
		RemoteAddr: netip.MustParseAddr(dst),
		LocalPort:  srcPort,
		RemotePort: dstPort,
		Protocol:   proto,
	}
}

func TestExitClient_AppRouting_ZeroOverheadWhenUnused(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("192.168.0.0/16"), Direct: true},
				{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Via: exitB},
			},
		},
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)

	var resolverCalls atomic.Int32
	ec.SetConnectionUIDResolver(func(proto uint8, srcAddr netip.Addr, srcPort uint16, dstAddr netip.Addr, dstPort uint16) int32 {
		resolverCalls.Add(1)
		return 1001
	})

	// 1. No app rules configured -> resolver must NEVER be called.
	pkt := makeAppFlowPacket(iputil.IPProtocolTCP, 50001, 443, "1.1.1.1")
	gw, ok := ec.RouteForPacket(pkt)
	assert.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Zero(t, resolverCalls.Load())
	assert.Zero(t, ec.flowCache.len())

	// 2. Configure an app rule for UID 1001, then verify split routes still win
	// without calling the resolver, and non-TCP/UDP or fragments skip the resolver.
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{{UID: 1001, Exits: []netip.Addr{exitB}}}))

	gw, ok = ec.RouteForPacket(makeAppFlowPacket(iputil.IPProtocolTCP, 50002, 443, "192.168.1.5"))
	assert.True(t, ok)
	assert.False(t, gw.IsValid(), "direct split route must return zero gw with handled=true")
	assert.Zero(t, resolverCalls.Load())

	gw, ok = ec.RouteForPacket(makeAppFlowPacket(iputil.IPProtocolTCP, 50003, 443, "203.0.113.9"))
	assert.True(t, ok)
	assert.Equal(t, exitB, gw)
	assert.Zero(t, resolverCalls.Load())

	// ICMP and IP fragments bypass UID resolver and use activeExit.
	icmpPkt := makeAppFlowPacket(iputil.IPProtocolICMP, 0, 1, "1.1.1.1")
	gw, ok = ec.RouteForPacket(icmpPkt)
	assert.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Zero(t, resolverCalls.Load())

	fragPkt := makeAppFlowPacket(iputil.IPProtocolUDP, 50004, 53, "1.1.1.1")
	fragPkt.Fragment = true
	gw, ok = ec.RouteForPacket(fragPkt)
	assert.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Zero(t, resolverCalls.Load())

	// 3. Clearing app rules restores zero-overhead fast path.
	require.NoError(t, ec.SetAppExitRules(nil))
	gw, ok = ec.RouteForPacket(pkt)
	assert.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Zero(t, resolverCalls.Load())
	assert.Zero(t, ec.flowCache.len())
}

func TestExitClient_AppRouting_LowestRTTAndFlowStability(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")

	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	var mu sync.Mutex
	health := map[netip.Addr]exitPeerHealth{
		exitA: {HasTunnel: true, Reachable: true, RTTMs: 42},
		exitB: {HasTunnel: true, Reachable: true, RTTMs: 12},
		exitC: {HasTunnel: true, Reachable: true, RTTMs: 5},
	}

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB, exitC},
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
	})
	require.NoError(t, err)

	var resolverCalls atomic.Int32
	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		resolverCalls.Add(1)
		return 1001
	})
	// Rule pins UID 1001 to [exitA, exitB] (exitC is faster at 5ms, but unchecked!).
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitA, exitB}},
	}))

	pkt := makeAppFlowPacket(iputil.IPProtocolTCP, 41000, 443, "93.184.216.34")
	gw, ok := ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitB, gw, "must choose lowest-RTT healthy exit within app's allowed subset")
	assert.Equal(t, int32(1), resolverCalls.Load())

	// RTT fluctuates so exitA becomes faster (8ms vs 19ms), but exitB stays healthy.
	// Flow MUST stay pinned to exitB to prevent breaking mid-connection NAT.
	mu.Lock()
	health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 8}
	health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 19}
	now = t0.Add(10 * time.Second)
	mu.Unlock()
	ec.evaluateFailover(now)

	gw, ok = ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitB, gw, "healthy cached flow must stay pinned despite RTT fluctuation")
	assert.Equal(t, int32(1), resolverCalls.Load(), "cached flow must not re-invoke UID resolver")

	// A brand-new 5-tuple for the same UID picks the new lowest-RTT exitA.
	pkt2 := makeAppFlowPacket(iputil.IPProtocolTCP, 41001, 443, "93.184.216.34")
	gw, ok = ec.RouteForPacket(pkt2)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Equal(t, int32(2), resolverCalls.Load())
}

func TestExitClient_AppRouting_FailoverWithinSubsetNoLeak(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12") // global default / unchecked by app

	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	var mu sync.Mutex
	health := map[netip.Addr]exitPeerHealth{
		exitA: {HasTunnel: true, Reachable: true, RTTMs: 10},
		exitB: {HasTunnel: true, Reachable: true, RTTMs: 25},
		exitC: {HasTunnel: true, Reachable: true, RTTMs: 2},
	}

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitC, exitA, exitB}, // exitC is global activeExit
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
	})
	require.NoError(t, err)

	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		return 1002
	})
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1002, Exits: []netip.Addr{exitA, exitB}},
	}))

	pkt := makeAppFlowPacket(iputil.IPProtocolUDP, 55000, 443, "8.8.8.8")
	gw, ok := ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)

	// exitA degrades: flow fails over to exitB (NOT unchecked exitC!).
	mu.Lock()
	health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: false}
	now = t0.Add(5 * time.Second)
	mu.Unlock()
	ec.evaluateFailover(now)

	gw, ok = ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitB, gw, "must fail over inside app's checked subset, never leak to exitC")

	// If BOTH exitA and exitB are unhealthy, fail closed to first checked exit (exitA), never exitC.
	mu.Lock()
	health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true, BulkState: "cut"}
	now = t0.Add(10 * time.Second)
	mu.Unlock()
	ec.evaluateFailover(now)

	gw, ok = ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitA, gw, "when all checked exits are down, must fail closed to allowed[0], never leak to exitC")
}

func TestExitClient_AppRouting_NegativeAndUnknownUIDCached(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	t0 := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	now := t0
	var uidToReturn atomic.Int32
	uidToReturn.Store(-1)
	var resolverCalls atomic.Int32

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB},
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
	})
	require.NoError(t, err)

	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		resolverCalls.Add(1)
		return uidToReturn.Load()
	})
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitB}},
	}))

	// 1. uid == -1 falls back to activeExit and uses short unknown-UID TTL (2s),
	// never sliding-refreshed or pinned for 60s.
	pktUnknown := makeAppFlowPacket(iputil.IPProtocolTCP, 60001, 443, "1.1.1.1")
	for range 5 {
		gw, ok := ec.RouteForPacket(pktUnknown)
		require.True(t, ok)
		assert.Equal(t, exitA, gw)
	}
	assert.Equal(t, int32(1), resolverCalls.Load(), "unknown UID lookup is cached briefly per 5-tuple")

	// Within 2s TTL (t0 + 1s): still cached.
	mu.Lock()
	now = t0.Add(1 * time.Second)
	mu.Unlock()
	gw, ok := ec.RouteForPacket(pktUnknown)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Equal(t, int32(1), resolverCalls.Load())

	// After short unknown-UID TTL (2s): expires and re-queries resolver.
	uidToReturn.Store(1001)
	mu.Lock()
	now = t0.Add(appFlowCacheUnknownUIDTTL + 100*time.Millisecond)
	mu.Unlock()
	gw, ok = ec.RouteForPacket(pktUnknown)
	require.True(t, ok)
	assert.Equal(t, exitB, gw, "expired uid==-1 entry must re-query resolver and pick up UID 1001 rule")
	assert.Equal(t, int32(2), resolverCalls.Load())

	// Verify onRulesUpdated deletes uid==-1 entries rather than bumping rulesGen.
	uidToReturn.Store(-1)
	pktUnknown2 := makeAppFlowPacket(iputil.IPProtocolTCP, 60003, 443, "1.1.1.1")
	gw, ok = ec.RouteForPacket(pktUnknown2)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Equal(t, int32(3), resolverCalls.Load())
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitB}},
		{UID: 1003, Exits: []netip.Addr{exitA}},
	}))
	uidToReturn.Store(1001)
	gw, ok = ec.RouteForPacket(pktUnknown2)
	require.True(t, ok)
	assert.Equal(t, exitB, gw, "onRulesUpdated must delete uid==-1 cache entry instead of bumping rulesGen")
	assert.Equal(t, int32(4), resolverCalls.Load())

	// 2. Resolved unconfigured UID (e.g. 2002 >= 0) keeps 60s negative TTL + sliding refresh.
	mu.Lock()
	now = t0
	mu.Unlock()
	uidToReturn.Store(2002)
	pktOther := makeAppFlowPacket(iputil.IPProtocolTCP, 60002, 443, "1.1.1.1")
	for range 5 {
		gw, ok := ec.RouteForPacket(pktOther)
		require.True(t, ok)
		assert.Equal(t, exitA, gw)
	}
	assert.Equal(t, int32(5), resolverCalls.Load(), "unconfigured UID lookup must be cached per 5-tuple")

	// Sliding refresh at +35s keeps resolved negative entry cached without calling resolver.
	mu.Lock()
	now = t0.Add(35 * time.Second)
	mu.Unlock()
	gw, ok = ec.RouteForPacket(pktOther)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Equal(t, int32(5), resolverCalls.Load())

	// After 60s negative TTL without refresh, entry expires and re-resolves.
	mu.Lock()
	now = t0.Add(35*time.Second + appFlowCacheNegativeTTL + time.Second)
	mu.Unlock()
	gw, ok = ec.RouteForPacket(pktOther)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
	assert.Equal(t, int32(6), resolverCalls.Load())
}

func TestExitClient_AppRouting_UpdateRulesGenValidationAndControl(t *testing.T) {
	selfIP := netip.MustParseAddr("10.42.0.1")
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	nonExitOverlay := netip.MustParseAddr("10.42.0.99")
	exitV6 := netip.MustParseAddr("fd00:42::10")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB, exitC, exitV6},
		},
		Logger: test.NewLogger(),
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
	})
	require.NoError(t, err)

	ctrl := &Control{f: &Interface{exitClient: ec}}
	// Nil-safe on Control without exitClient.
	var nilCtrl *Control
	nilCtrl.SetConnectionUIDResolver(nil)
	require.Error(t, nilCtrl.SetAppExitRules(nil))
	assert.Nil(t, nilCtrl.AppExitRules())

	var currentUID atomic.Int32
	currentUID.Store(1001)
	ctrl.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		return currentUID.Load()
	})

	// Valid rules with ::ffff: IPv4-mapped normalization and deduplication succeed.
	require.NoError(t, ctrl.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{
			netip.MustParseAddr("::ffff:10.42.0.11"), // unmaps to exitB
			exitB,                                    // duplicate
			exitV6,
		}},
		{UID: 1002, Exits: []netip.Addr{exitC}},
	}))

	gotRules := ctrl.AppExitRules()
	require.Equal(t, []AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitB, exitV6}},
		{UID: 1002, Exits: []netip.Addr{exitC}},
	}, gotRules)

	// Invalid, loopback, multicast, unspecified, self, non-exit overlay IP, and
	// negative UID MUST reject the entire update and keep previous rules intact.
	for _, bad := range [][]AppExitRule{
		{{UID: -1, Exits: []netip.Addr{exitB}}},
		{{UID: 1001, Exits: []netip.Addr{netip.Addr{}}}},
		{{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("0.0.0.0")}}},
		{{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}},
		{{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("224.0.0.1")}}},
		{{UID: 1001, Exits: []netip.Addr{selfIP}}},
		{{UID: 1001, Exits: []netip.Addr{nonExitOverlay}}},
		{{UID: 1001, Exits: []netip.Addr{exitB, nonExitOverlay}}},
	} {
		require.Error(t, ctrl.SetAppExitRules(bad))
		assert.Equal(t, gotRules, ctrl.AppExitRules(), "failed update must leave previous rules intact")
	}

	// Defensive copy: mutating returned slice must not affect internal rules.
	gotRules[0].Exits[0] = exitA
	assert.Equal(t, exitB, ctrl.AppExitRules()[0].Exits[0])

	pkt := makeAppFlowPacket(iputil.IPProtocolTCP, 42000, 443, "1.1.1.1")
	gw, ok := ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitB, gw)
	gen1 := ec.appRulesSnap.Load().gen

	// Update UID 1001 to [exitC], delete UID 1002 with empty Exits.
	require.NoError(t, ctrl.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitC}},
		{UID: 1002, Exits: []netip.Addr{}},
	}))
	gen2 := ec.appRulesSnap.Load().gen
	assert.Greater(t, gen2, gen1)

	// Subsequent packet on the exact same 5-tuple immediately uses exitC.
	gw, ok = ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitC, gw)

	// Deleted UID 1002 falls back to global activeExit (exitA).
	currentUID.Store(1002)
	pkt2 := makeAppFlowPacket(iputil.IPProtocolTCP, 42001, 443, "1.1.1.1")
	gw, ok = ec.RouteForPacket(pkt2)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
}

func TestExitClient_AppRouting_ConfigureReconcilesRemovedExits(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB, exitC},
		},
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)

	var currentUID atomic.Int32
	currentUID.Store(1001)
	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		return currentUID.Load()
	})

	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitB, exitC}},
		{UID: 1002, Exits: []netip.Addr{exitB}},
	}))

	pkt1 := makeAppFlowPacket(iputil.IPProtocolTCP, 43001, 443, "1.1.1.1")
	gw, ok := ec.RouteForPacket(pkt1)
	require.True(t, ok)
	assert.Equal(t, exitB, gw)

	currentUID.Store(1002)
	pkt2 := makeAppFlowPacket(iputil.IPProtocolTCP, 43002, 443, "1.1.1.1")
	gw, ok = ec.RouteForPacket(pkt2)
	require.True(t, ok)
	assert.Equal(t, exitB, gw)

	genBefore := ec.appRulesSnap.Load().gen

	// Remove exitB via Configure/ReloadConfig -> UID 1001 pruned to [exitC], UID 1002 removed.
	reconciledExits := []netip.Addr{exitA, exitC}
	require.NoError(t, ec.Configure(ExitClientUpdate{Exits: &reconciledExits}))

	genAfter := ec.appRulesSnap.Load().gen
	assert.Greater(t, genAfter, genBefore)
	assert.Equal(t, []AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitC}},
	}, ec.AppExitRules())

	// Cached flows for both UIDs must immediately reflect pruned rules without stale exitB.
	currentUID.Store(1001)
	gw, ok = ec.RouteForPacket(pkt1)
	require.True(t, ok)
	assert.Equal(t, exitC, gw)

	currentUID.Store(1002)
	gw, ok = ec.RouteForPacket(pkt2)
	require.True(t, ok)
	assert.Equal(t, exitA, gw)
}

func TestExitClient_AppRouting_BoundedFlowCache(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	var mu sync.Mutex

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB},
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
	})
	require.NoError(t, err)

	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		return 1001
	})
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{{UID: 1001, Exits: []netip.Addr{exitB}}}))

	// Insert 5000 distinct 5-tuples (> 4096 max) and verify bounded size.
	for i := range 5000 {
		pkt := makeAppFlowPacket(iputil.IPProtocolTCP, uint16(10000+(i%50000)), 443, "1.1.1.1")
		pkt.RemotePort = uint16(443 + (i / 50000))
		gw, ok := ec.RouteForPacket(pkt)
		require.True(t, ok)
		require.Equal(t, exitB, gw)
	}
	assert.LessOrEqual(t, ec.flowCache.len(), appFlowCacheMaxEntries)
	assert.Equal(t, appFlowCacheMaxEntries, ec.flowCache.len())

	// Advance past TTL so entries expire, then insert one more flow: expired sweep reclaims old entries.
	mu.Lock()
	now = t0.Add(appFlowCacheTTL + time.Second)
	mu.Unlock()

	pktNew := makeAppFlowPacket(iputil.IPProtocolUDP, 65000, 53, "8.8.8.8")
	gw, ok := ec.RouteForPacket(pktNew)
	require.True(t, ok)
	require.Equal(t, exitB, gw)
	assert.Equal(t, 1, ec.flowCache.len(), "expired entries must be swept when cache hits capacity")
}

func TestExitClient_AppRouting_NotifyPeerDegradedAndWarmup(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	exitD := netip.MustParseAddr("10.42.0.13")

	var mu sync.Mutex
	health := map[netip.Addr]exitPeerHealth{
		exitA: {HasTunnel: true, Reachable: true, RTTMs: 10},
		exitB: {HasTunnel: true, Reachable: true, RTTMs: 8},
		exitC: {HasTunnel: true, Reachable: true, RTTMs: 20},
		exitD: {HasTunnel: true, Reachable: true, RTTMs: 30},
	}
	degradedProbed := make(chan struct{}, 2)

	var warmMu sync.Mutex
	var warmed []netip.Addr

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled:        true,
			AutoFailover:          true,
			Exits:                 []netip.Addr{exitA, exitB, exitC, exitD},
			FailoverInterval:      time.Hour, // never ticks naturally
			FailoverThreshold:     1,
			StandbyWarmupInterval: time.Hour,
			StandbyWarmupCount:    1, // only 1 default standby slot
		},
		Logger: test.NewLogger(),
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			h := health[ip]
			mu.Unlock()
			if ip == exitB && h.BulkState == "cut" {
				select {
				case degradedProbed <- struct{}{}:
				default:
				}
			}
			return h
		},
		WarmPeer: func(ip netip.Addr) {
			warmMu.Lock()
			warmed = append(warmed, ip)
			warmMu.Unlock()
		},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ec.Start(ctx)
	defer func() { require.NoError(t, ec.Close()) }()

	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		return 1001
	})
	// Rule references exitB, exitC, exitD (more than StandbyWarmupCount=1).
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{exitB, exitC, exitD}},
	}))

	// warmStandbyExits must warm ALL exits referenced by AppExitRules beyond StandbyWarmupCount.
	ec.warmStandbyExits()
	warmMu.Lock()
	gotWarmed := append([]netip.Addr(nil), warmed...)
	warmMu.Unlock()
	assert.ElementsMatch(t, []netip.Addr{exitB, exitC, exitD}, gotWarmed)

	// Flow starts on lowest-RTT exitB (8ms).
	pkt := makeAppFlowPacket(iputil.IPProtocolTCP, 44444, 443, "1.1.1.1")
	gw, ok := ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitB, gw)

	// Degrade exitB (which is NOT global activeExit=exitA, only referenced by AppExitRule).
	mu.Lock()
	health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true, BulkState: "cut"}
	mu.Unlock()

	ec.NotifyPeerDegraded(exitB)

	select {
	case <-degradedProbed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NotifyPeerDegraded failover wakeup for AppExitRule exit")
	}

	// Next packet on the same 5-tuple immediately fails over from exitB to exitC (20ms < 30ms exitD).
	gw, ok = ec.RouteForPacket(pkt)
	require.True(t, ok)
	assert.Equal(t, exitC, gw)
}

func TestExitClient_AppRouting_HealthSnapSkipsWhenDefaultDisabledAndReReadsInFailover(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	var probeCount atomic.Int32
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: false,
			Exits:          []netip.Addr{exitA, exitB},
		},
		Logger: test.NewLogger(),
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			probeCount.Add(1)
			return exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 5}
		},
	})
	require.NoError(t, err)

	// refreshAppHealthSnapshot must be skipped when !DefaultEnabled.
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{{UID: 1001, Exits: []netip.Addr{exitB}}}))
	assert.Zero(t, probeCount.Load())
	assert.Nil(t, ec.healthSnap.Load())

	// Enable DefaultEnabled: evaluateFailover re-reads appRulesSnap inside probeMu so
	// an exit added concurrently during probing is not dropped from healthSnap.
	enable := true
	require.NoError(t, ec.Configure(ExitClientUpdate{DefaultEnabled: &enable}))
	assert.NotNil(t, ec.appRulesSnap.Load())
	ec.evaluateFailover(time.Now())
	hs := ec.healthSnap.Load()
	require.NotNil(t, hs)
	_, hasB := hs.peers[exitB]
	assert.True(t, hasB)
}

func TestControl_SelectExitRoutesThroughVpnPanelAndBoundAddrOnBindErr(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitA, exitB},
		},
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)

	stateDir := t.TempDir()
	panel := &vpnPanel{
		l:      test.NewLogger(),
		ctx:    context.Background(),
		cfg:    vpnPanelConfig{Listen: "127.0.0.1:4288", StateDir: stateDir},
		stopCh: make(chan struct{}),
		ctrl:   &Control{f: &Interface{exitClient: ec}},
	}
	ctrl := &Control{
		state:            StateStarted,
		f:                &Interface{exitClient: ec, vpnPanel: panel},
		panelListenAddr:  panel.BoundAddr,
		statusListenAddr: (&statusServer{listen: "127.0.0.1:4280"}).BoundAddr,
	}
	panel.ctrl = ctrl

	// Safe fallback while starting.
	assert.Equal(t, "127.0.0.1:4288", ctrl.MobileStatus().PanelListen)
	assert.Equal(t, "127.0.0.1:4280", ctrl.MobileStatus().StatusListen)

	// Control.SelectExit routes through vpnPanel and persists desired.json.
	require.NoError(t, ctrl.SelectExit(exitB.String()))
	assert.Equal(t, exitB, ec.Snapshot(time.Now()).ActiveExit)
	ds, found, err := loadVpnPanelDesiredState(stateDir)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, exitB.String(), ds.ActiveExit)

	// Empty exitIP clears manual pin and persists updated desired state.
	require.NoError(t, ctrl.SelectExit(""))
	assert.Equal(t, exitA, ec.Snapshot(time.Now()).ActiveExit)
	ds, found, err = loadVpnPanelDesiredState(stateDir)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, exitA.String(), ds.ActiveExit)

	// Bind failure clears BoundAddr() to "".
	panel.mu.Lock()
	panel.bindErr = assert.AnError
	panel.mu.Unlock()
	assert.Equal(t, "", panel.BoundAddr())

	ss := &statusServer{listen: "127.0.0.1:4280", bindErr: assert.AnError}
	assert.Equal(t, "", ss.BoundAddr())
}

func TestExitClient_AppRouting_DiscoveredExitsAndStartup(t *testing.T) {
	selfIP := netip.MustParseAddr("10.42.0.1")
	staticExit := netip.MustParseAddr("10.42.0.10")
	discoveredExit := netip.MustParseAddr("10.42.0.20")
	startupSavedExit := netip.MustParseAddr("10.42.0.30")

	t0 := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	now := t0
	mapNodes := []exitNatMapNode{
		{VPNAddr: discoveredExit, Name: "exit-discovered"},
	}
	health := map[netip.Addr]exitPeerHealth{
		staticExit:       {HasTunnel: true, Reachable: true, RTTMs: 40},
		discoveredExit:   {HasTunnel: true, Reachable: true, RTTMs: 8},
		startupSavedExit: {HasTunnel: true, Reachable: true, RTTMs: 12},
	}

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{staticExit},
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		MapNodes: func(time.Time) []exitNatMapNode {
			mu.Lock()
			defer mu.Unlock()
			return append([]exitNatMapNode(nil), mapNodes...)
		},
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
	})
	require.NoError(t, err)

	var currentUID atomic.Int32
	currentUID.Store(1001)
	ec.SetConnectionUIDResolver(func(uint8, netip.Addr, uint16, netip.Addr, uint16) int32 {
		return currentUID.Load()
	})

	// 1. Accept both a currently-discovered exit AND a saved discovered exit at t=0
	// before lighthouse map sync reports startupSavedExit.
	require.NoError(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{discoveredExit}},
		{UID: 1002, Exits: []netip.Addr{startupSavedExit, staticExit}},
	}))

	snap := ec.Snapshot(now)
	assert.Contains(t, snap.Exits, discoveredExit)
	assert.Contains(t, snap.Exits, startupSavedExit)

	// Invalid/self exits are still rejected even with map discovery active.
	require.Error(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{selfIP}},
	}))
	require.Error(t, ec.SetAppExitRules([]AppExitRule{
		{UID: 1001, Exits: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
	}))

	// 2. RouteForPacket routes UID 1001 to discoveredExit and UID 1002 to startupSavedExit (lowest RTT).
	pkt1 := makeAppFlowPacket(iputil.IPProtocolTCP, 51001, 443, "1.1.1.1")
	gw, ok := ec.RouteForPacket(pkt1)
	require.True(t, ok)
	assert.Equal(t, discoveredExit, gw)

	currentUID.Store(1002)
	pkt2 := makeAppFlowPacket(iputil.IPProtocolTCP, 51002, 443, "1.1.1.1")
	gw, ok = ec.RouteForPacket(pkt2)
	require.True(t, ok)
	assert.Equal(t, startupSavedExit, gw)

	// 3. When startupSavedExit becomes unhealthy, evaluateFailover + RouteForPacket fall back to staticExit.
	mu.Lock()
	health[startupSavedExit] = exitPeerHealth{HasTunnel: true, Reachable: false}
	now = t0.Add(5 * time.Second)
	mu.Unlock()
	ec.evaluateFailover(now)

	gw, ok = ec.RouteForPacket(pkt2)
	require.True(t, ok)
	assert.Equal(t, staticExit, gw)
}
