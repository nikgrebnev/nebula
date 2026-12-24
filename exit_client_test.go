package nebula

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/routing"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestExitClient_RouteFor(t *testing.T) {
	exit1 := netip.MustParseAddr("10.42.0.10")
	exit2 := netip.MustParseAddr("10.42.0.11")
	exit3 := netip.MustParseAddr("10.42.0.12")

	tests := []struct {
		name        string
		cfg         ExitClientConfig
		dst         netip.Addr
		wantGW      netip.Addr
		wantHandled bool
	}{
		{
			name:        "unconfigured is neutral",
			cfg:         defaultExitClientConfig(),
			dst:         netip.MustParseAddr("1.1.1.1"),
			wantGW:      netip.Addr{},
			wantHandled: false,
		},
		{
			name: "default disabled honors split via only",
			cfg: ExitClientConfig{
				DefaultEnabled: false,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Via: exit2},
				},
			},
			dst:         netip.MustParseAddr("203.0.113.42"),
			wantGW:      exit2,
			wantHandled: true,
		},
		{
			name: "default disabled passes through non-matching dst",
			cfg: ExitClientConfig{
				DefaultEnabled: false,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Via: exit2},
				},
			},
			dst:         netip.MustParseAddr("8.8.8.8"),
			wantGW:      netip.Addr{},
			wantHandled: false,
		},
		{
			name: "default enabled routes non-matching dst to active exit",
			cfg: ExitClientConfig{
				DefaultEnabled: true,
				Exits:          []netip.Addr{exit1, exit2},
			},
			dst:         netip.MustParseAddr("1.1.1.1"),
			wantGW:      exit1,
			wantHandled: true,
		},
		{
			name: "split direct overrides default exit",
			cfg: ExitClientConfig{
				DefaultEnabled: true,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("192.168.0.0/16"), Direct: true, Comment: "lan"},
				},
			},
			dst:         netip.MustParseAddr("192.168.50.10"),
			wantGW:      netip.Addr{},
			wantHandled: true,
		},
		{
			name: "longest prefix split precedence /8 vs /16 direct vs /24 via",
			cfg: ExitClientConfig{
				DefaultEnabled: true,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("198.51.0.0/16"), Via: exit2},
					{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
					{CIDR: netip.MustParsePrefix("198.51.100.128/25"), Via: exit3},
				},
			},
			dst:         netip.MustParseAddr("198.51.100.200"),
			wantGW:      exit3,
			wantHandled: true,
		},
		{
			name: "longest prefix /24 direct beats /16 via",
			cfg: ExitClientConfig{
				DefaultEnabled: true,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("198.51.0.0/16"), Via: exit2},
					{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
					{CIDR: netip.MustParsePrefix("198.51.100.128/25"), Via: exit3},
				},
			},
			dst:         netip.MustParseAddr("198.51.100.5"),
			wantGW:      netip.Addr{},
			wantHandled: true,
		},
		{
			name: "ipv6 split direct overrides ipv6 default exit",
			cfg: ExitClientConfig{
				DefaultEnabled: true,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("2001:db8::/32"), Direct: true},
				},
			},
			dst:         netip.MustParseAddr("2001:db8::1"),
			wantGW:      netip.Addr{},
			wantHandled: true,
		},
		{
			name: "ipv4-mapped ipv6 dst unmaps cleanly",
			cfg: ExitClientConfig{
				DefaultEnabled: true,
				Exits:          []netip.Addr{exit1},
				SplitRoutes: []ExitSplitRoute{
					{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Via: exit2},
				},
			},
			dst:         netip.MustParseAddr("::ffff:203.0.113.7"),
			wantGW:      exit2,
			wantHandled: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, err := newExitClient(exitClientOptions{Config: tc.cfg, Logger: test.NewLogger()})
			require.NoError(t, err)
			gw, handled := ec.RouteFor(tc.dst)
			assert.Equal(t, tc.wantHandled, handled)
			assert.Equal(t, tc.wantGW, gw)
		})
	}
}

func TestExitClient_FailoverAndFailback(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	t0 := time.Unix(1700000000, 0)

	t.Run("loss 100% hysteresis and sticky standby", func(t *testing.T) {
		var mu sync.Mutex
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, LossPct: 100},
			exitB: {HasTunnel: true, Reachable: true, LossPct: 0, RTTMs: 12},
		}
		var changes []ExitClientSnapshot

		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB},
				AutoFailover:      true,
				AutoFailback:      false,
				FailoverThreshold: 3,
			},
			Logger: test.NewLogger(),
			Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
				mu.Lock()
				defer mu.Unlock()
				return health[ip]
			},
			OnChange: func(s ExitClientSnapshot) { changes = append(changes, s) },
		})
		require.NoError(t, err)

		// Ticks 1 & 2 (< threshold): must NOT switch.
		ec.evaluateFailover(t0.Add(3 * time.Second))
		ec.evaluateFailover(t0.Add(6 * time.Second))
		gw, ok := ec.RouteFor(netip.MustParseAddr("1.1.1.1"))
		assert.True(t, ok)
		assert.Equal(t, exitA, gw)
		assert.Empty(t, changes)

		// Transient recovery resets the unhealthy streak.
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, LossPct: 0}
		mu.Unlock()
		ec.evaluateFailover(t0.Add(9 * time.Second))

		// Fail again: needs full 3 consecutive unhealthy ticks.
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, LossPct: 100}
		mu.Unlock()
		ec.evaluateFailover(t0.Add(12 * time.Second))
		ec.evaluateFailover(t0.Add(15 * time.Second))
		assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

		// 3rd consecutive unhealthy tick switches to exitB.
		switchTime := t0.Add(18 * time.Second)
		ec.evaluateFailover(switchTime)
		snap := ec.Snapshot(switchTime)
		assert.Equal(t, exitB, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "loss=100%")
		assert.Equal(t, switchTime, snap.LastSwitchAt)
		require.Len(t, changes, 1)

		// Primary recovers, but AutoFailback is false (sticky standby).
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, LossPct: 0}
		mu.Unlock()
		for i := 1; i <= 5; i++ {
			ec.evaluateFailover(switchTime.Add(time.Duration(i) * 3 * time.Second))
		}
		assert.Equal(t, exitB, ec.Snapshot(switchTime).ActiveExit)
	})

	t.Run("bulk cut failover and auto failback with hysteresis", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, BulkState: "cut"},
			exitB: {HasTunnel: true, Reachable: true, BulkState: "fail"},
			exitC: {HasTunnel: false}, // cold node is healthy and eligible
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB, exitC},
				AutoFailover:      true,
				AutoFailback:      true,
				FailoverThreshold: 3,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		// Failover skips unhealthy exitB (bulk=fail) and picks cold exitC.
		for i := 1; i <= 3; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i) * 3 * time.Second))
		}
		snap := ec.Snapshot(t0)
		assert.Equal(t, exitC, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "bulk=cut")

		// Cold exitC stays active within the cold grace window.
		for i := 4; i <= 6; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i) * 3 * time.Second))
		}
		assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)

		// Once exitC establishes its tunnel and primary exitA recovers, failback needs 3 healthy ticks.
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: true, BulkState: "ok"}
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, BulkState: "ok"}
		ec.evaluateFailover(t0.Add(21 * time.Second))
		ec.evaluateFailover(t0.Add(24 * time.Second))
		assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)

		failbackAt := t0.Add(27 * time.Second)
		ec.evaluateFailover(failbackAt)
		snap = ec.Snapshot(failbackAt)
		assert.Equal(t, exitA, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "failback")
		assert.Equal(t, failbackAt, snap.LastSwitchAt)
	})

	t.Run("all exits unhealthy stays on active until candidate recovers", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: false},
			exitB: {HasTunnel: true, Reachable: false},
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB},
				AutoFailover:      true,
				FailoverThreshold: 2,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		ec.evaluateFailover(t0)
		ec.evaluateFailover(t0.Add(3 * time.Second))
		assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

		// Once exitB recovers, active has already met threshold and fails over immediately.
		health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true}
		ec.evaluateFailover(t0.Add(6 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)
		assert.Contains(t, ec.Snapshot(t0).LastSwitchReason, "unreachable")
	})

	t.Run("cold standby exit fails over past offline standby to next healthy exit", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, LossPct: 100},
			exitB: {HasTunnel: false}, // offline standby never establishes a tunnel
			exitC: {HasTunnel: false}, // cold initially so configured order selects exitB first
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB, exitC},
				AutoFailover:      true,
				FailoverInterval:  3 * time.Second,
				FailoverThreshold: 3,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		// Failover from unhealthy exitA picks cold standby exitB first when no standby has RTT yet.
		for i := 1; i <= 3; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i) * 3 * time.Second))
		}
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: true, LossPct: 0, RTTMs: 18}

		// Cold grace is max(15s, 3*3s) = 15s from first cold observation (t0+12s).
		// During t0+12s..t0+24s (elapsed 0..12s < 15s), exitB remains active.
		for s := 12; s <= 24; s += 3 {
			ec.evaluateFailover(t0.Add(time.Duration(s) * time.Second))
			assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)
		}

		// At t0+27s (elapsed 15s >= coldGrace), exitB is treated as unhealthy;
		// needs 3 consecutive unhealthy ticks (27s, 30s, 33s) to advance to healthy exitC.
		ec.evaluateFailover(t0.Add(27 * time.Second))
		ec.evaluateFailover(t0.Add(30 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

		switchAt := t0.Add(33 * time.Second)
		ec.evaluateFailover(switchAt)
		snap := ec.Snapshot(switchAt)
		assert.Equal(t, exitC, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "no-tunnel")
		assert.Equal(t, switchAt, snap.LastSwitchAt)

		// Verify coldSince resets whenever HasTunnel becomes true:
		// switch back to exitB manually, stay cold for 12s, briefly establish tunnel,
		// then lose tunnel again -> full 15s grace restarts cleanly.
		require.NoError(t, ec.SelectActiveExit(exitB))
		ec.evaluateFailover(t0.Add(40 * time.Second))
		ec.evaluateFailover(t0.Add(52 * time.Second)) // elapsed 12s < 15s
		health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true}
		ec.evaluateFailover(t0.Add(55 * time.Second)) // resets coldSince
		health[exitB] = exitPeerHealth{HasTunnel: false}
		ec.evaluateFailover(t0.Add(58 * time.Second)) // new coldSince = t0+58s
		ec.evaluateFailover(t0.Add(70 * time.Second)) // elapsed 12s < 15s -> still healthy
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)
	})
}

func TestExitClient_ConfigureSelectSnapshotAndReload(t *testing.T) {
	selfIP := netip.MustParseAddr("10.42.0.1")
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	discC := netip.MustParseAddr("10.42.0.12")
	now := time.Unix(1700001000, 0)

	ec, err := newExitClient(exitClientOptions{
		Config: defaultExitClientConfig(),
		Logger: test.NewLogger(),
		Now:    func() time.Time { return now },
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
		MapNodes: func(time.Time) []exitNatMapNode {
			return []exitNatMapNode{
				{VPNAddr: selfIP, Name: "self-exit", AgeS: 1},
				{VPNAddr: exitA, Name: "map-exit-a", LowMTU: true, AmRelay: true, AgeS: 4},
				{VPNAddr: discC, Name: "exit-c", AgeS: 7},
			}
		},
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			switch ip {
			case exitA:
				return exitPeerHealth{HasTunnel: true, Reachable: true, Direct: true, Uplink: 1, RTTMs: 14.5, LossPct: 0, BulkState: "ok", Name: "cert-exit-a"}
			case exitB:
				return exitPeerHealth{HasTunnel: true, Reachable: true, Direct: false, Via: netip.MustParseAddr("10.42.0.2"), RTTMs: 28.0, LossPct: 100}
			default:
				return exitPeerHealth{}
			}
		},
	})
	require.NoError(t, err)

	// Unconfigured Status returns nil so /status.json omits exitClient.
	assert.Nil(t, ec.Status(now))

	// Invalid Configure updates are rejected without mutating state.
	badCIDR := []ExitSplitRoute{{CIDR: netip.MustParsePrefix("10.0.0.0/8"), Direct: true, Via: exitA}}
	assert.Error(t, ec.Configure(ExitClientUpdate{SplitRoutes: &badCIDR}))
	mappedCIDR := []ExitSplitRoute{{CIDR: netip.MustParsePrefix("::ffff:192.168.1.0/120"), Direct: true}}
	assert.Error(t, ec.Configure(ExitClientUpdate{SplitRoutes: &mappedCIDR}))
	dupCIDR := []ExitSplitRoute{
		{CIDR: netip.MustParsePrefix("192.168.1.10/24"), Direct: true},
		{CIDR: netip.MustParsePrefix("192.168.1.0/24"), Direct: true},
	}
	assert.Error(t, ec.Configure(ExitClientUpdate{SplitRoutes: &dupCIDR}))
	selfExits := []netip.Addr{selfIP}
	assert.Error(t, ec.Configure(ExitClientUpdate{Exits: &selfExits}))
	assert.Error(t, ec.SelectActiveExit(netip.Addr{}))
	assert.Error(t, ec.SelectActiveExit(selfIP))

	// Valid Configure sets exits and split routes atomically.
	enabled := true
	exits := []netip.Addr{exitA, exitB}
	routes := []ExitSplitRoute{{CIDR: netip.MustParsePrefix("192.168.0.0/16"), Direct: true, Comment: "lan"}}
	require.NoError(t, ec.Configure(ExitClientUpdate{
		DefaultEnabled: &enabled,
		Exits:          &exits,
		SplitRoutes:    &routes,
	}))

	// Snapshot merges configured exits + mesh-map discovered exits (excluding self).
	snap := ec.Snapshot(now)
	assert.True(t, snap.DefaultEnabled)
	assert.Equal(t, exitA, snap.ActiveExit)
	require.Len(t, snap.AvailableExits, 3)

	assert.Equal(t, exitA, snap.AvailableExits[0].VPNIP)
	assert.Equal(t, "cert-exit-a", snap.AvailableExits[0].Name)
	assert.True(t, snap.AvailableExits[0].Active)
	assert.True(t, snap.AvailableExits[0].Configured)
	assert.True(t, snap.AvailableExits[0].Discovered)
	assert.True(t, snap.AvailableExits[0].LowMTU)
	assert.True(t, snap.AvailableExits[0].Direct)
	assert.Equal(t, uint32(1), snap.AvailableExits[0].Uplink)
	assert.True(t, snap.AvailableExits[0].Healthy)

	assert.Equal(t, exitB, snap.AvailableExits[1].VPNIP)
	assert.False(t, snap.AvailableExits[1].Healthy)
	assert.Equal(t, netip.MustParseAddr("10.42.0.2"), snap.AvailableExits[1].Via)

	assert.Equal(t, discC, snap.AvailableExits[2].VPNIP)
	assert.Equal(t, "exit-c", snap.AvailableExits[2].Name)
	assert.False(t, snap.AvailableExits[2].Configured)
	assert.True(t, snap.AvailableExits[2].Discovered)
	assert.True(t, snap.AvailableExits[2].Healthy)

	// SelectActiveExit can switch directly to a discovered mesh exit.
	require.NoError(t, ec.SelectActiveExit(discC))
	snap = ec.Snapshot(now)
	assert.Equal(t, discC, snap.ActiveExit)
	assert.Equal(t, "manual", snap.LastSwitchReason)
	assert.Equal(t, now, snap.LastSwitchAt)
	assert.Contains(t, snap.Exits, discC)

	// Status JSON integration via statusServer.
	st := ec.Status(now)
	require.NotNil(t, st)
	assert.Equal(t, discC.String(), st.ActiveExit)

	// YAML config parsing and live reload.
	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString(`
exit_client:
  default_enabled: true
  exits:
    - 10.42.0.10
    - 10.42.0.11
  auto_failover: true
  auto_failback: true
  failover_interval: 5s
  failover_threshold: 4
  split_routes:
    - cidr: 192.168.0.0/16
      direct: true
      comment: local
    - cidr: 203.0.113.0/24
      via: 10.42.0.11
`))
	cfg, err := parseExitClientConfig(c)
	require.NoError(t, err)
	assert.True(t, cfg.DefaultEnabled)
	assert.True(t, cfg.AutoFailback)
	assert.Equal(t, 5*time.Second, cfg.FailoverInterval)
	assert.Equal(t, 4, cfg.FailoverThreshold)
	assert.Len(t, cfg.SplitRoutes, 2)

	c.RegisterReloadCallback(ec.ReloadConfig)
	res := c.ReloadConfigString(`
exit_client:
  default_enabled: false
  exits:
    - 10.42.0.10
  split_routes:
    - cidr: 198.51.100.0/24
      via: 10.42.0.10
`)
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.False(t, ec.Snapshot(now).DefaultEnabled)
	gw, handled := ec.RouteFor(netip.MustParseAddr("198.51.100.5"))
	assert.True(t, handled)
	assert.Equal(t, exitA, gw)

	// Invalid reload fails cleanly and preserves existing active rules.
	badRes := c.ReloadConfigString(`
exit_client:
  default_enabled: true
  split_routes:
    - cidr: not-a-cidr
      direct: true
`)
	require.NoError(t, badRes.Err)
	assert.True(t, badRes.Failed)
	gw, handled = ec.RouteFor(netip.MustParseAddr("198.51.100.5"))
	assert.True(t, handled)
	assert.Equal(t, exitA, gw)
}

func TestExitClient_ProbeInterfacePeerHealth(t *testing.T) {
	now := time.Unix(1700002000, 0)
	l := test.NewLogger()
	hm := newHostMap(l)
	ifce := &Interface{hostMap: hm}

	coldIP := netip.MustParseAddr("10.42.0.10")
	h := probeInterfacePeerHealth(ifce, coldIP, now)
	assert.False(t, h.HasTunnel)
	assert.True(t, h.isHealthy())

	// Direct healthy peer with uplink 2, RTT 12ms, bulk ok.
	directIP := netip.MustParseAddr("10.42.0.11")
	directHI := &HostInfo{
		vpnAddrs: []netip.Addr{directIP},
		bulkStats: map[pathKey]bulkResult{
			{uplink: 2}: {State: "ok", At: now.Add(-10 * time.Second)},
		},
	}
	directHI.remote.Store(&remoteVia{addr: netip.MustParseAddrPort("1.2.3.4:4242"), uplink: 2})
	directHI.notePathRound(&pathProbeState{
		started: now.Add(-time.Second),
		legs:    []probeLeg{{uplink: 2, rtt: 12 * time.Millisecond, got: true}},
	})
	hm.Hosts[directIP] = directHI

	h = probeInterfacePeerHealth(ifce, directIP, now)
	assert.True(t, h.HasTunnel)
	assert.True(t, h.Reachable)
	assert.True(t, h.Direct)
	assert.Equal(t, uint32(2), h.Uplink)
	assert.Equal(t, 12.0, h.RTTMs)
	assert.Equal(t, "ok", h.BulkState)
	assert.True(t, h.isHealthy())

	// Mark pendingDeletion -> unhealthy.
	directHI.setPendingDeletion(true)
	h = probeInterfacePeerHealth(ifce, directIP, now)
	assert.False(t, h.Reachable)
	assert.False(t, h.isHealthy())
	directHI.setPendingDeletion(false)

	// Mark bulk cut -> unhealthy.
	directHI.probeMu.Lock()
	directHI.bulkStats[pathKey{uplink: 2}] = bulkResult{State: "cut", At: now}
	directHI.probeMu.Unlock()
	h = probeInterfacePeerHealth(ifce, directIP, now)
	assert.Equal(t, "cut", h.BulkState)
	assert.False(t, h.isHealthy())

	// Peer with no direct remote and no resolved relay -> unreachable / unhealthy.
	strandedIP := netip.MustParseAddr("10.42.0.12")
	hm.Hosts[strandedIP] = &HostInfo{vpnAddrs: []netip.Addr{strandedIP}}
	h = probeInterfacePeerHealth(ifce, strandedIP, now)
	assert.True(t, h.HasTunnel)
	assert.False(t, h.Reachable)
	assert.False(t, h.isHealthy())

	// Peer reachable via an established relay -> healthy.
	relayIP := netip.MustParseAddr("10.42.0.2")
	relayedIP := netip.MustParseAddr("10.42.0.13")
	relayHI := &HostInfo{vpnAddrs: []netip.Addr{relayIP}}
	relayHI.relayState.InsertRelay(relayedIP, 100, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 100, PeerAddr: relayedIP,
	})
	relayedHI := &HostInfo{vpnAddrs: []netip.Addr{relayedIP}}
	relayedHI.relayState.InsertRelayTo(relayIP)
	hm.Hosts[relayIP] = relayHI
	hm.Hosts[relayedIP] = relayedHI

	h = probeInterfacePeerHealth(ifce, relayedIP, now)
	assert.True(t, h.HasTunnel)
	assert.True(t, h.Reachable)
	assert.False(t, h.Direct)
	assert.Equal(t, relayIP, h.Via)
	assert.False(t, h.Chain.IsValid())
	assert.True(t, h.isHealthy())

	// Peer reachable via an unpinned 2-hop relay chain -> populates Via and Chain.
	hop2IP := netip.MustParseAddr("10.42.0.3")
	chainedIP := netip.MustParseAddr("10.42.0.14")
	relayHI.relayState.InsertRelay(chainedIP, 101, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 101, PeerAddr: chainedIP, ChainNext: hop2IP,
	})
	chainedHI := &HostInfo{vpnAddrs: []netip.Addr{chainedIP}}
	chainedHI.relayState.InsertRelayTo(relayIP)
	hm.Hosts[chainedIP] = chainedHI

	h = probeInterfacePeerHealth(ifce, chainedIP, now)
	assert.True(t, h.HasTunnel)
	assert.True(t, h.Reachable)
	assert.False(t, h.Direct)
	assert.Equal(t, relayIP, h.Via)
	assert.Equal(t, hop2IP, h.Chain)
	assert.True(t, h.isHealthy())

	// Pinned 2-hop chain overrides direct remote and populates Via and Chain.
	chainedHI.remote.Store(&remoteVia{addr: netip.MustParseAddrPort("5.6.7.8:4242"), uplink: 1})
	chainedHI.pinPath(relayIP, hop2IP)
	h = probeInterfacePeerHealth(ifce, chainedIP, now)
	assert.True(t, h.HasTunnel)
	assert.True(t, h.Reachable)
	assert.False(t, h.Direct)
	assert.Equal(t, relayIP, h.Via)
	assert.Equal(t, hop2IP, h.Chain)
}

type stubRouteDevice struct {
	overlay.Device
	routes map[netip.Addr]routing.Gateways
}

func (d *stubRouteDevice) RoutesFor(ip netip.Addr) routing.Gateways {
	return d.routes[ip]
}

func TestExitClient_InsideRoutingHook(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	hs := NewHandshakeManager(l, hm, &LightHouse{amLighthouse: true}, nil, defaultHandshakeConfig)

	meshPeer := netip.MustParseAddr("10.42.0.5")
	exitActive := netip.MustParseAddr("10.42.0.10")
	exitSplit := netip.MustParseAddr("10.42.0.11")
	unsafeGW := netip.MustParseAddr("10.42.0.20")

	meshHI := &HostInfo{vpnAddrs: []netip.Addr{meshPeer}}
	activeHI := &HostInfo{vpnAddrs: []netip.Addr{exitActive}}
	splitHI := &HostInfo{vpnAddrs: []netip.Addr{exitSplit}}
	unsafeHI := &HostInfo{vpnAddrs: []netip.Addr{unsafeGW}}
	hm.Hosts[meshPeer] = meshHI
	hm.Hosts[exitActive] = activeHI
	hm.Hosts[exitSplit] = splitHI
	hm.Hosts[unsafeGW] = unsafeHI

	vpnTable := new(bart.Lite)
	vpnTable.Insert(netip.MustParsePrefix("10.42.0.0/16"))

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitActive, exitSplit},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("192.168.0.0/16"), Direct: true},
				{CIDR: netip.MustParsePrefix("203.0.113.0/24"), Via: exitSplit},
			},
		},
		Logger: l,
	})
	require.NoError(t, err)

	tun := &stubRouteDevice{
		routes: map[netip.Addr]routing.Gateways{
			netip.MustParseAddr("192.168.1.5"): {routing.NewGateway(unsafeGW, 1)},
			netip.MustParseAddr("1.1.1.1"):     {routing.NewGateway(unsafeGW, 1)},
		},
	}
	ifce := &Interface{
		l:                  l,
		hostMap:            hm,
		handshakeManager:   hs,
		inside:             tun,
		myVpnNetworksTable: vpnTable,
		exitClient:         ec,
	}

	// 1. Mesh peer stays on mesh, never sent to exit.
	got, ready := ifce.getOrHandshakeConsiderRouting(&firewall.Packet{RemoteAddr: meshPeer}, nil)
	assert.True(t, ready)
	assert.Same(t, meshHI, got)

	// 2. Direct split rule returns nil and does NOT fall into default exit or unsafe_routes.
	got, ready = ifce.getOrHandshakeConsiderRouting(&firewall.Packet{RemoteAddr: netip.MustParseAddr("192.168.1.5")}, nil)
	assert.Nil(t, got)
	assert.False(t, ready)

	// 3. Split Via routes directly to split exit.
	got, ready = ifce.getOrHandshakeConsiderRouting(&firewall.Packet{RemoteAddr: netip.MustParseAddr("203.0.113.9")}, nil)
	assert.True(t, ready)
	assert.Same(t, splitHI, got)

	// 4. Default exit routes directly to single active exit (overrides unsafe_routes).
	got, ready = ifce.getOrHandshakeConsiderRouting(&firewall.Packet{RemoteAddr: netip.MustParseAddr("1.1.1.1")}, nil)
	assert.True(t, ready)
	assert.Same(t, activeHI, got)

	// 5. Disabling default exit lets non-split destinations fall through to unsafe_routes.
	disabled := false
	require.NoError(t, ec.Configure(ExitClientUpdate{DefaultEnabled: &disabled}))
	got, ready = ifce.getOrHandshakeConsiderRouting(&firewall.Packet{RemoteAddr: netip.MustParseAddr("1.1.1.1")}, nil)
	assert.True(t, ready)
	assert.Same(t, unsafeHI, got)
}

func TestExitClient_StartCloseNoLeak(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	var probes atomic.Int32
	probed := make(chan struct{}, 1)

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled:    false,
			Exits:             []netip.Addr{exitA, exitB},
			AutoFailover:      true,
			FailoverInterval:  5 * time.Millisecond,
			FailoverThreshold: 3,
		},
		Logger: test.NewLogger(),
		Probe: func(netip.Addr, time.Time) exitPeerHealth {
			if probes.Add(1) == 1 {
				select {
				case probed <- struct{}{}:
				default:
				}
			}
			return exitPeerHealth{HasTunnel: true, Reachable: true}
		},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ec.Start(ctx)
	ec.Start(ctx) // idempotent

	// Enabling default_enabled wakes the idle monitor loop cleanly.
	enabled := true
	require.NoError(t, ec.Configure(ExitClientUpdate{DefaultEnabled: &enabled}))

	select {
	case <-probed:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor loop did not wake and probe")
	}

	require.NoError(t, ec.Close())
	require.NoError(t, ec.Close()) // idempotent
}

func TestExitClient_StatusJSONExposure(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	hm := newHostMap(l)
	hm.preferredRanges.Store(new([]netip.Prefix))
	ec, err := newExitClient(exitClientOptions{Config: defaultExitClientConfig(), Logger: l})
	require.NoError(t, err)

	s := &statusServer{
		l:    l,
		c:    c,
		ctrl: &Control{f: &Interface{hostMap: hm, exitClient: ec}},
	}
	mux := newStatusMux(s)

	// When unconfigured, exitClient is omitted from /status.json.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status.json", nil))
	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), `"exitClient"`)

	// When configured, exitClient is included.
	enabled := true
	exits := []netip.Addr{netip.MustParseAddr("10.42.0.10")}
	require.NoError(t, ec.Configure(ExitClientUpdate{DefaultEnabled: &enabled, Exits: &exits}))

	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status.json", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var rep statusReport
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rep))
	require.NotNil(t, rep.ExitClient)
	assert.True(t, rep.ExitClient.DefaultEnabled)
	assert.Equal(t, "10.42.0.10", rep.ExitClient.ActiveExit)
}

func TestExitClient_StandbyWarmupAndConfig(t *testing.T) {
	t.Run("config parsing defaults, disable with 0, cap at 3, and reload", func(t *testing.T) {
		cases := []struct {
			name         string
			yaml         string
			wantInterval time.Duration
			wantCount    int
			wantErr      bool
		}{
			{
				name:         "defaults when omitted",
				yaml:         "exit_client:\n  default_enabled: false\n",
				wantInterval: 20 * time.Second,
				wantCount:    2,
			},
			{
				name:         "zero integer disables warmup",
				yaml:         "exit_client:\n  standby_warmup_interval: 0\n",
				wantInterval: 0,
				wantCount:    2,
			},
			{
				name:         "0s string disables warmup",
				yaml:         "exit_client:\n  standby_warmup_interval: 0s\n",
				wantInterval: 0,
				wantCount:    2,
			},
			{
				name:         "count capped at 3",
				yaml:         "exit_client:\n  standby_warmup_interval: 15s\n  standby_warmup_count: 9\n",
				wantInterval: 15 * time.Second,
				wantCount:    3,
			},
			{
				name:    "negative interval rejected",
				yaml:    "exit_client:\n  standby_warmup_interval: -5s\n",
				wantErr: true,
			},
			{
				name:    "zero count rejected",
				yaml:    "exit_client:\n  standby_warmup_count: 0\n",
				wantErr: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(test.NewLogger())
				require.NoError(t, c.LoadString(tc.yaml))
				cfg, err := parseExitClientConfig(c)
				if tc.wantErr {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tc.wantInterval, cfg.StandbyWarmupInterval)
				assert.Equal(t, tc.wantCount, cfg.StandbyWarmupCount)
			})
		}

		// Verify live YAML reload updates standby warmup knobs.
		c := config.NewC(test.NewLogger())
		require.NoError(t, c.LoadString("exit_client:\n  standby_warmup_interval: 20s\n  standby_warmup_count: 2\n"))
		initial, err := parseExitClientConfig(c)
		require.NoError(t, err)
		ec, err := newExitClient(exitClientOptions{Config: initial, Logger: test.NewLogger()})
		require.NoError(t, err)
		c.RegisterReloadCallback(ec.ReloadConfig)

		res := c.ReloadConfigString("exit_client:\n  standby_warmup_interval: 10s\n  standby_warmup_count: 5\n")
		require.NoError(t, res.Err)
		snap := ec.Snapshot(time.Now())
		assert.Equal(t, 10*time.Second, snap.StandbyWarmupInterval)
		assert.Equal(t, 3, snap.StandbyWarmupCount)
	})

	t.Run("warmStandbyExits skips active exit and respects standby_warmup_count cap", func(t *testing.T) {
		exitA := netip.MustParseAddr("10.42.0.10")
		exitB := netip.MustParseAddr("10.42.0.11")
		exitC := netip.MustParseAddr("10.42.0.12")
		exitD := netip.MustParseAddr("10.42.0.13")
		exitE := netip.MustParseAddr("10.42.0.14")

		var mu sync.Mutex
		var warmed []netip.Addr
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:        true,
				AutoFailover:          true,
				Exits:                 []netip.Addr{exitA, exitB, exitC, exitD, exitE},
				StandbyWarmupInterval: 20 * time.Second,
				StandbyWarmupCount:    2,
			},
			Logger: test.NewLogger(),
			WarmPeer: func(ip netip.Addr) {
				mu.Lock()
				warmed = append(warmed, ip)
				mu.Unlock()
			},
		})
		require.NoError(t, err)
		require.NoError(t, ec.SelectActiveExit(exitB))

		ec.warmStandbyExits()
		assert.Equal(t, []netip.Addr{exitA, exitC}, warmed, "must skip active exitB and warm top 2 standbys")

		// Raising count above 3 caps at 3 standbys.
		warmed = nil
		cnt := 10
		require.NoError(t, ec.Configure(ExitClientUpdate{StandbyWarmupCount: &cnt}))
		ec.warmStandbyExits()
		assert.Equal(t, []netip.Addr{exitA, exitC, exitD}, warmed, "standby_warmup_count must cap at 3")

		// Disabling warmup interval (0) suppresses warmup calls.
		warmed = nil
		zero := time.Duration(0)
		require.NoError(t, ec.Configure(ExitClientUpdate{StandbyWarmupInterval: &zero}))
		ec.warmStandbyExits()
		assert.Empty(t, warmed)
	})
}

func TestExitClient_NotifyPeerDegradedWakesMonitor(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	other := netip.MustParseAddr("10.42.0.99")

	var mu sync.Mutex
	health := map[netip.Addr]exitPeerHealth{
		exitA: {HasTunnel: true, Reachable: true, Direct: true, BulkState: "cut"},
		exitB: {HasTunnel: true, Reachable: true, Direct: true},
	}
	switchedCh := make(chan ExitClientSnapshot, 2)

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled:    true,
			AutoFailover:      true,
			Exits:             []netip.Addr{exitA, exitB},
			FailoverInterval:  time.Hour, // never ticks naturally during test
			FailoverThreshold: 1,
		},
		Logger: test.NewLogger(),
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			mu.Lock()
			defer mu.Unlock()
			return health[ip]
		},
		OnChange: func(s ExitClientSnapshot) {
			select {
			case switchedCh <- s:
			default:
			}
		},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ec.Start(ctx)
	defer func() { require.NoError(t, ec.Close()) }()

	// Unrelated peer degradation is ignored.
	ec.NotifyPeerDegraded(other)
	assert.Equal(t, exitA, ec.Snapshot(time.Now()).ActiveExit)

	// Active exit degradation wakes monitorLoop immediately and switches to exitB.
	ec.NotifyPeerDegraded(exitA)
	select {
	case snap := <-switchedCh:
		assert.Equal(t, exitB, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "bulk=cut")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for NotifyPeerDegraded failover wakeup")
	}
}

func TestExitClient_DegradedCooldownAndIndependentTimers(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	t.Run("back-to-back degraded evaluations respect FailoverInterval/2 cooldown", func(t *testing.T) {
		t0 := time.Unix(1_700_000_000, 0)
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, BulkState: "cut"},
			exitB: {HasTunnel: true, Reachable: true, BulkState: "ok"},
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				AutoFailover:      true,
				Exits:             []netip.Addr{exitA, exitB},
				FailoverInterval:  4 * time.Second,
				FailoverThreshold: 3,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		// First degraded evaluation increments unhealthyTicks 0 -> 1 immediately.
		ec.evaluateFailover(t0)
		assert.Equal(t, 1, ec.unhealthyTicks)
		assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

		// Burst within < FailoverInterval/2 (2s) does NOT increment unhealthyTicks.
		ec.evaluateFailover(t0.Add(10 * time.Millisecond))
		ec.evaluateFailover(t0.Add(1900 * time.Millisecond))
		assert.Equal(t, 1, ec.unhealthyTicks)
		assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

		// Next evaluation >= 2s after first increments 1 -> 2.
		ec.evaluateFailover(t0.Add(2 * time.Second))
		assert.Equal(t, 2, ec.unhealthyTicks)
		assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

		// Healthy tick resets both unhealthyTicks and lastUnhealthyAt.
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, BulkState: "ok"}
		ec.evaluateFailover(t0.Add(2500 * time.Millisecond))
		assert.Equal(t, 0, ec.unhealthyTicks)
		assert.True(t, ec.lastUnhealthyAt.IsZero())

		// New degradation starts immediately again at 0 -> 1, then spaced by >= 2s to threshold 3.
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, BulkState: "fail"}
		t1 := t0.Add(2600 * time.Millisecond)
		ec.evaluateFailover(t1)
		assert.Equal(t, 1, ec.unhealthyTicks)
		ec.evaluateFailover(t1.Add(2 * time.Second))
		assert.Equal(t, 2, ec.unhealthyTicks)
		ec.evaluateFailover(t1.Add(4 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(t1).ActiveExit)
		assert.Equal(t, 0, ec.unhealthyTicks)
		assert.True(t, ec.lastUnhealthyAt.IsZero())
	})

	t.Run("warmupTimer firing does not starve failoverTimer", func(t *testing.T) {
		var mu sync.Mutex
		probes := 0
		warms := 0
		probeDone := make(chan struct{}, 4)

		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:        true,
				AutoFailover:          true,
				Exits:                 []netip.Addr{exitA, exitB},
				FailoverInterval:      80 * time.Millisecond,
				FailoverThreshold:     3,
				StandbyWarmupInterval: 15 * time.Millisecond,
				StandbyWarmupCount:    1,
			},
			Logger: test.NewLogger(),
			Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
				mu.Lock()
				probes++
				mu.Unlock()
				select {
				case probeDone <- struct{}{}:
				default:
				}
				return exitPeerHealth{HasTunnel: true, Reachable: true}
			},
			WarmPeer: func(netip.Addr) {
				mu.Lock()
				warms++
				mu.Unlock()
			},
		})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ec.Start(ctx)
		defer func() { require.NoError(t, ec.Close()) }()

		// Even though warmupTimer fires every 15ms (< 80ms FailoverInterval),
		// failoverTimer must still fire around 80ms without being reset.
		select {
		case <-probeDone:
		case <-time.After(1 * time.Second):
			t.Fatal("failoverTimer was starved by warmupTimer")
		}
		mu.Lock()
		gotWarms := warms
		gotProbes := probes
		mu.Unlock()
		assert.GreaterOrEqual(t, gotWarms, 1)
		assert.GreaterOrEqual(t, gotProbes, 1)
	})
}

func TestExitClient_FastestRTTSmartFailback(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	exitD := netip.MustParseAddr("10.42.0.13")
	t0 := time.Unix(1700003000, 0)

	t.Run("failover and initial auto-selection pick lowest-RTT healthy candidate", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, LossPct: 100},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 45},
			exitC: {HasTunnel: true, Reachable: true, RTTMs: 11},
			exitD: {HasTunnel: false}, // cold unmeasured
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB, exitC, exitD},
				AutoFailover:      true,
				FailoverInterval:  2 * time.Second,
				FailoverThreshold: 2,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		// Failover skips slower exitB (45ms) and cold exitD, picking lowest-RTT exitC (11ms).
		ec.evaluateFailover(t0.Add(2 * time.Second))
		ec.evaluateFailover(t0.Add(4 * time.Second))
		assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)

		// Initial auto-selection when activeExit is unset also picks lowest-RTT healthy exit.
		ec.mu.Lock()
		ec.activeExit = netip.Addr{}
		ec.publishSnapshotLocked()
		ec.mu.Unlock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 30}
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 14}
		ec.evaluateFailover(t0.Add(6 * time.Second))
		assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)
	})

	t.Run("tie-break and unmeasured fallback use configured exits order", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, LossPct: 100},
			exitB: {HasTunnel: false},                            // unmeasured
			exitC: {HasTunnel: true, Reachable: true, RTTMs: 20}, // measured tie
			exitD: {HasTunnel: true, Reachable: true, RTTMs: 20}, // measured tie
		}
		cand, ok := bestHealthyCandidate([]netip.Addr{exitA, exitB, exitC, exitD}, exitA, health)
		require.True(t, ok)
		assert.Equal(t, exitC, cand)

		// Measured beats unmeasured even when unmeasured appears earlier.
		health[exitD] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 15}
		cand, ok = bestHealthyCandidate([]netip.Addr{exitA, exitB, exitC, exitD}, exitA, health)
		require.True(t, ok)
		assert.Equal(t, exitD, cand)

		// Warm unmeasured candidate (HasTunnel=true, RTTMs=0) beats cold candidate (HasTunnel=false).
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: false}
		health[exitD] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 0}
		cand, ok = bestHealthyCandidate([]netip.Addr{exitA, exitB, exitC, exitD}, exitA, health)
		require.True(t, ok)
		assert.Equal(t, exitD, cand)

		// When all healthy candidates are cold (or same unmeasured tier), fall back to exits order.
		health[exitD] = exitPeerHealth{HasTunnel: false}
		cand, ok = bestHealthyCandidate([]netip.Addr{exitA, exitB, exitC, exitD}, exitA, health)
		require.True(t, ok)
		assert.Equal(t, exitB, cand)
	})

	t.Run("auto_failback moves from 45ms to 11ms after hold without flapping on 11ms vs 13ms jitter", func(t *testing.T) {
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, LossPct: 100},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 45},
			exitC: {HasTunnel: true, Reachable: true, RTTMs: 11},
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB, exitC},
				AutoFailover:      true,
				AutoFailback:      true,
				FailoverInterval:  2 * time.Second,
				FailoverThreshold: 3,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		// Make exitC temporarily unhealthy so failover lands on 45ms exitB.
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: false}
		for i := 1; i <= 3; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		}
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

		// exitC recovers at 11ms (11 + max(10, 9) = 21 < 45): must hold for 3 ticks before switching.
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 11}
		ec.evaluateFailover(t0.Add(8 * time.Second))
		ec.evaluateFailover(t0.Add(10 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

		ec.evaluateFailover(t0.Add(12 * time.Second))
		snap := ec.Snapshot(t0.Add(12 * time.Second))
		assert.Equal(t, exitC, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "failback")

		// Small jitter must NOT flap:
		// 1) Higher-priority exitA is slower (13ms > 11ms), so active exitC (11ms) stays.
		// 2) Even if exitC jitters to 13ms while lower-priority exitB is 11ms,
		//    11 + max(10, 13/5) = 21 < 13 is false, so exitC does NOT flap.
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 13}
		health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 45}
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 11}
		for i := 7; i <= 10; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		}
		assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)

		// Put exitA=40ms (slower higher-priority) and test exitC=13ms vs lower-priority exitB?
		// Since exits=[exitA, exitB, exitC], make exitB active at 13ms and exitC at 11ms:
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 40}
		health[exitB] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 13}
		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: false}
		for i := 11; i <= 13; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		}
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

		health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 11}
		for i := 14; i <= 18; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		}
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

		// Cold/unmeasured higher-priority exit must NOT pull traffic off a measured healthy exit.
		health[exitA] = exitPeerHealth{HasTunnel: false}
		for i := 19; i <= 23; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		}
		assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)
	})

	t.Run("manual SelectActiveExit is respected by auto_failback and restored after outage", func(t *testing.T) {
		fastExit := exitA
		midExit := exitB
		slowExit := exitC // e.g., Germany g1 intentionally selected by user
		health := map[netip.Addr]exitPeerHealth{
			fastExit: {HasTunnel: true, Reachable: true, RTTMs: 11},
			midExit:  {HasTunnel: true, Reachable: true, RTTMs: 15},
			slowExit: {HasTunnel: true, Reachable: true, RTTMs: 55},
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{fastExit, midExit, slowExit},
				AutoFailover:      true,
				AutoFailback:      true,
				FailoverInterval:  2 * time.Second,
				FailoverThreshold: 2,
			},
			Logger: test.NewLogger(),
			Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
		})
		require.NoError(t, err)

		// User explicitly selects slowExit: auto_failback must NOT switch back to fastExit while slowExit is healthy.
		require.NoError(t, ec.SelectActiveExit(slowExit))
		for i := 1; i <= 6; i++ {
			ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		}
		assert.Equal(t, slowExit, ec.Snapshot(t0).ActiveExit)

		// If slowExit goes unhealthy, failover picks lowest-RTT healthy fastExit (11ms).
		health[slowExit] = exitPeerHealth{HasTunnel: true, Reachable: false}
		ec.evaluateFailover(t0.Add(14 * time.Second))
		ec.evaluateFailover(t0.Add(16 * time.Second))
		assert.Equal(t, fastExit, ec.Snapshot(t0).ActiveExit)

		// Once slowExit recovers and holds for FailoverThreshold ticks, auto_failback returns to manual slowExit.
		health[slowExit] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 55}
		ec.evaluateFailover(t0.Add(18 * time.Second))
		assert.Equal(t, fastExit, ec.Snapshot(t0).ActiveExit) // 1 tick < threshold 2
		ec.evaluateFailover(t0.Add(20 * time.Second))
		snap := ec.Snapshot(t0.Add(20 * time.Second))
		assert.Equal(t, slowExit, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "failback")
	})
}

func TestExitClient_RebindGraceWindow(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")

	t.Run("NotifyRebind suppresses failover during grace window even with NotifyPeerDegraded", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Unix(1700004000, 0)
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: false, BulkState: "fail"},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 12},
		}
		probeCount := 0
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB},
				AutoFailover:      true,
				AutoFailback:      true,
				FailoverInterval:  20 * time.Millisecond,
				FailoverThreshold: 2,
			},
			Logger: test.NewLogger(),
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
			Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
				mu.Lock()
				defer mu.Unlock()
				probeCount++
				return health[ip]
			},
		})
		require.NoError(t, err)
		require.NoError(t, ec.SelectActiveExit(exitA))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ec.Start(ctx)
		defer func() { require.NoError(t, ec.Close()) }()

		ec.NotifyRebind()
		for i := 0; i < 4; i++ {
			ec.NotifyPeerDegraded(exitA)
			time.Sleep(15 * time.Millisecond)
		}

		assert.Equal(t, exitA, ec.Snapshot(now).ActiveExit)
		ec.mu.Lock()
		assert.Equal(t, 0, ec.unhealthyTicks)
		assert.True(t, ec.lastUnhealthyAt.IsZero())
		assert.True(t, ec.coldSince.IsZero())
		ec.mu.Unlock()

		// Also verify auto mode (no manualExit) is protected during the 8s grace window.
		require.NoError(t, ec.Configure(ExitClientUpdate{ActiveExit: &exitA}))
		ec.NotifyRebind()
		ec.evaluateFailover(now.Add(3 * time.Second))
		ec.evaluateFailover(now.Add(5 * time.Second))
		ec.evaluateFailover(now.Add(7 * time.Second))
		assert.Equal(t, exitA, ec.Snapshot(now).ActiveExit)
		mu.Lock()
		assert.GreaterOrEqual(t, probeCount, 1)
		mu.Unlock()
	})

	t.Run("persistent failure fails over after 8s grace expires and auto_failback restores manualExit", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Unix(1700005000, 0)
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, RTTMs: 40},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 12},
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB},
				AutoFailover:      true,
				AutoFailback:      true,
				FailoverInterval:  2 * time.Second,
				FailoverThreshold: 2,
			},
			Logger: test.NewLogger(),
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
			Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
				mu.Lock()
				defer mu.Unlock()
				return health[ip]
			},
		})
		require.NoError(t, err)
		require.NoError(t, ec.SelectActiveExit(exitA))

		// Simulate roam drop during 8s grace window: stays on exitA.
		ec.NotifyRebind()
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: false}
		mu.Unlock()
		ec.evaluateFailover(now.Add(3 * time.Second))
		ec.evaluateFailover(now.Add(7 * time.Second))
		assert.Equal(t, exitA, ec.Snapshot(now).ActiveExit)

		// After grace window expires (8s), persistent failure triggers failover after threshold=2 ticks.
		ec.evaluateFailover(now.Add(8 * time.Second))
		assert.Equal(t, exitA, ec.Snapshot(now).ActiveExit) // 1 unhealthy tick
		ec.evaluateFailover(now.Add(10 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(now).ActiveExit) // failed over to exitB

		// Once exitA recovers healthy and holds for threshold=2 ticks, auto_failback returns to manual exitA.
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 40}
		mu.Unlock()
		ec.evaluateFailover(now.Add(12 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(now).ActiveExit) // 1 failback tick
		ec.evaluateFailover(now.Add(14 * time.Second))
		snap := ec.Snapshot(now.Add(14 * time.Second))
		assert.Equal(t, exitA, snap.ActiveExit)
		assert.Contains(t, snap.LastSwitchReason, "failback")
	})

	t.Run("post-rebind probe clears grace window early on confirmed 100% loss or recovery", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Unix(1700005500, 0)
		health := map[netip.Addr]exitPeerHealth{
			exitA: {HasTunnel: true, Reachable: true, LossPct: 0, LastProbeAt: now.Add(-10 * time.Second)},
			exitB: {HasTunnel: true, Reachable: true, RTTMs: 12},
		}
		ec, err := newExitClient(exitClientOptions{
			Config: ExitClientConfig{
				DefaultEnabled:    true,
				Exits:             []netip.Addr{exitA, exitB},
				AutoFailover:      true,
				AutoFailback:      true,
				FailoverInterval:  2 * time.Second,
				FailoverThreshold: 2,
			},
			Logger: test.NewLogger(),
			Now: func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			},
			Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
				mu.Lock()
				defer mu.Unlock()
				return health[ip]
			},
		})
		require.NoError(t, err)
		require.NoError(t, ec.SelectActiveExit(exitA))

		ec.NotifyRebind()

		// Pre-rebind stale probe (LastProbeAt <= rebindAt) with 100% loss does NOT end grace early.
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: false, LossPct: 100, LastProbeAt: now.Add(-time.Second)}
		mu.Unlock()
		ec.evaluateFailover(now.Add(1 * time.Second))
		assert.Equal(t, exitA, ec.Snapshot(now).ActiveExit)
		ec.mu.Lock()
		assert.False(t, ec.rebindGraceUntil.IsZero())
		assert.Equal(t, 0, ec.unhealthyTicks)
		ec.mu.Unlock()

		// Post-rebind probe completes (LastProbeAt > rebindAt) with 100% loss: ends grace early at +2s!
		mu.Lock()
		health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: false, LossPct: 100, LastProbeAt: now.Add(500 * time.Millisecond)}
		mu.Unlock()
		ec.evaluateFailover(now.Add(2 * time.Second))
		ec.mu.Lock()
		assert.True(t, ec.rebindGraceUntil.IsZero(), "post-rebind 100% loss probe must clear rebind grace early")
		assert.Equal(t, 1, ec.unhealthyTicks)
		ec.mu.Unlock()
		assert.Equal(t, exitA, ec.Snapshot(now).ActiveExit)

		// Second unhealthy tick at +4s (still well inside 8s grace) fails over to exitB immediately.
		ec.evaluateFailover(now.Add(4 * time.Second))
		assert.Equal(t, exitB, ec.Snapshot(now.Add(4*time.Second)).ActiveExit)
	})
}

func TestExitClient_PinManualExitNeverFailsOver(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	slowExit := netip.MustParseAddr("10.42.0.11")
	t0 := time.Unix(1700006000, 0)

	health := map[netip.Addr]exitPeerHealth{
		exitA:    {HasTunnel: true, Reachable: true, RTTMs: 10},
		slowExit: {HasTunnel: true, Reachable: true, RTTMs: 60},
	}

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled:    true,
			Exits:             []netip.Addr{exitA, slowExit},
			PinManualExit:     true,
			AutoFailover:      true,
			AutoFailback:      true,
			FailoverInterval:  2 * time.Second,
			FailoverThreshold: 2,
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { return t0 },
		Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
	})
	require.NoError(t, err)

	require.NoError(t, ec.SelectActiveExit(slowExit))
	assert.Equal(t, slowExit, ec.Snapshot(t0).ActiveExit)

	// Even after FailoverThreshold + 5 unhealthy ticks, pinned slowExit never fails over.
	health[slowExit] = exitPeerHealth{HasTunnel: true, Reachable: false, BulkState: "fail"}
	for i := 1; i <= 7; i++ {
		ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		assert.Equal(t, slowExit, ec.Snapshot(t0).ActiveExit)
	}
	ec.mu.Lock()
	assert.Equal(t, 0, ec.unhealthyTicks)
	assert.True(t, ec.coldSince.IsZero())
	ec.mu.Unlock()

	// Clearing manual pin (Auto mode) restores automatic failover.
	auto := netip.Addr{}
	require.NoError(t, ec.Configure(ExitClientUpdate{ActiveExit: &auto}))
	assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

	health[exitA] = exitPeerHealth{HasTunnel: true, Reachable: false}
	health[slowExit] = exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 60}
	ec.evaluateFailover(t0.Add(20 * time.Second))
	ec.evaluateFailover(t0.Add(22 * time.Second))
	assert.Equal(t, slowExit, ec.Snapshot(t0).ActiveExit)
}

func TestExitClient_ExitPoolRestrictsAutoAndFailover(t *testing.T) {
	exitA := netip.MustParseAddr("10.42.0.10")
	exitB := netip.MustParseAddr("10.42.0.11")
	exitC := netip.MustParseAddr("10.42.0.12")
	t0 := time.Unix(1700007000, 0)

	health := map[netip.Addr]exitPeerHealth{
		exitA: {HasTunnel: true, Reachable: true, RTTMs: 8},
		exitB: {HasTunnel: true, Reachable: true, RTTMs: 30},
		exitC: {HasTunnel: true, Reachable: true, RTTMs: 20},
	}

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled:    true,
			Exits:             []netip.Addr{exitA, exitB, exitC},
			AutoFailover:      true,
			AutoFailback:      true,
			FailoverInterval:  2 * time.Second,
			FailoverThreshold: 2,
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { return t0 },
		Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
	})
	require.NoError(t, err)
	assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)

	// Restricting exitPool to [exitB, exitC] immediately switches off exitA to fastest in pool (exitC).
	ec.SetExitPool([]netip.Addr{exitB, exitC})
	snap := ec.Snapshot(t0)
	assert.Equal(t, exitC, snap.ActiveExit)
	assert.Equal(t, "exit pool updated", snap.LastSwitchReason)

	// AvailableExits still includes excluded exitA.
	var availableIPs []netip.Addr
	for _, ex := range snap.AvailableExits {
		availableIPs = append(availableIPs, ex.VPNIP)
	}
	assert.Contains(t, availableIPs, exitA)
	assert.Contains(t, availableIPs, exitB)
	assert.Contains(t, availableIPs, exitC)

	// Auto-failback must NEVER return to exitA even though exitA is healthy & fastest.
	for i := 1; i <= 4; i++ {
		ec.evaluateFailover(t0.Add(time.Duration(i*2) * time.Second))
		assert.Equal(t, exitC, ec.Snapshot(t0).ActiveExit)
	}

	// If exitC becomes unhealthy, failover picks exitB (in pool), NEVER exitA.
	health[exitC] = exitPeerHealth{HasTunnel: true, Reachable: false}
	ec.evaluateFailover(t0.Add(10 * time.Second))
	ec.evaluateFailover(t0.Add(12 * time.Second))
	assert.Equal(t, exitB, ec.Snapshot(t0).ActiveExit)

	// Clearing exitPool allows exitA again on auto-failback.
	ec.SetExitPool(nil)
	ec.evaluateFailover(t0.Add(14 * time.Second))
	ec.evaluateFailover(t0.Add(16 * time.Second))
	assert.Equal(t, exitA, ec.Snapshot(t0).ActiveExit)
}

func TestExitClient_PendingDeletionInboundRecovery(t *testing.T) {
	l := test.NewLogger()
	now := time.Unix(1700005000, 0)
	hm := newHostMap(l)
	ifce := &Interface{hostMap: hm}

	exitIP := netip.MustParseAddr("10.42.0.10")
	hi := &HostInfo{
		vpnAddrs: []netip.Addr{exitIP},
	}
	hi.remote.Store(&remoteVia{addr: netip.MustParseAddrPort("1.2.3.4:4242"), uplink: 0})
	hi.notePathRound(&pathProbeState{
		started: now.Add(-time.Second),
		legs:    []probeLeg{{uplink: 0, rtt: 28 * time.Millisecond, got: true}},
	})
	hm.Hosts[exitIP] = hi

	// Enter pendingDeletion (no inbound traffic yet) -> unhealthy.
	hi.setPendingDeletion(true)
	h := probeInterfacePeerHealth(ifce, exitIP, now)
	assert.False(t, h.Reachable)
	assert.False(t, h.isHealthy())

	// Inbound TestReply arrives via markIn() before next doTrafficCheck tick:
	// peer health must immediately recover to Reachable=true / isHealthy()=true.
	hi.markIn()
	h = probeInterfacePeerHealth(ifce, exitIP, now)
	assert.True(t, h.Reachable)
	assert.True(t, h.isHealthy())

	// And connectionManager.In clears pendingDeletion immediately while keeping stateIn.
	cm := &connectionManager{}
	hi.state.Store(0)
	hi.setPendingDeletion(true)
	cm.In(hi)
	assert.False(t, hi.isPendingDeletion())
	assert.True(t, hi.hasInboundTraffic())
	h = probeInterfacePeerHealth(ifce, exitIP, now)
	assert.True(t, h.Reachable)
	assert.True(t, h.isHealthy())
}

func TestExitClient_FailoverPrefersWarmExitOverColdExit(t *testing.T) {
	activeExit := netip.MustParseAddr("10.42.0.10")
	coldExit := netip.MustParseAddr("10.42.0.11")
	warmExit := netip.MustParseAddr("10.42.0.12")
	t0 := time.Unix(1700008000, 0)

	health := map[netip.Addr]exitPeerHealth{
		activeExit: {HasTunnel: true, Reachable: true, RTTMs: 12},
		coldExit:   {HasTunnel: false},
		warmExit:   {HasTunnel: true, Reachable: true, RTTMs: 40},
	}

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled:    true,
			Exits:             []netip.Addr{activeExit, coldExit, warmExit},
			AutoFailover:      true,
			AutoFailback:      false,
			FailoverInterval:  2 * time.Second,
			FailoverThreshold: 2,
		},
		Logger: test.NewLogger(),
		Now:    func() time.Time { return t0 },
		Probe:  func(ip netip.Addr, _ time.Time) exitPeerHealth { return health[ip] },
	})
	require.NoError(t, err)
	assert.Equal(t, activeExit, ec.Snapshot(t0).ActiveExit)

	// Active exit fails; even though coldExit precedes warmExit in exits,
	// failover must pick warmExit (Tier 1) over coldExit (Tier 3).
	health[activeExit] = exitPeerHealth{HasTunnel: true, Reachable: false}
	ec.evaluateFailover(t0.Add(2 * time.Second))
	ec.evaluateFailover(t0.Add(4 * time.Second))
	assert.Equal(t, warmExit, ec.Snapshot(t0).ActiveExit)

	// Also verify Tier 2 (warm healthy exit with RTTMs == 0) beats Tier 3 (cold exit).
	cand, ok := bestHealthyCandidate(
		[]netip.Addr{coldExit, warmExit},
		netip.Addr{},
		map[netip.Addr]exitPeerHealth{
			coldExit: {HasTunnel: false},
			warmExit: {HasTunnel: true, Reachable: true, RTTMs: 0},
		},
	)
	assert.True(t, ok)
	assert.Equal(t, warmExit, cand)
}

func TestExitClient_ProbePortOverride(t *testing.T) {
	exit1 := netip.MustParseAddr("10.42.0.10")
	exit2 := netip.MustParseAddr("10.42.0.11")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exit1, exit2},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Direct: true},
			},
		},
		Logger: test.NewLogger(),
	})
	require.NoError(t, err)
	defer ec.Close()

	require.Nil(t, ec.probePortOverrides.Load())

	tcpProbe := &firewall.Packet{
		Protocol:   iputil.IPProtocolTCP,
		LocalAddr:  netip.MustParseAddr("10.42.0.99"),
		LocalPort:  58001,
		RemoteAddr: netip.MustParseAddr("1.1.1.1"),
		RemotePort: 443,
	}
	tcpOther := &firewall.Packet{
		Protocol:   iputil.IPProtocolTCP,
		LocalAddr:  netip.MustParseAddr("10.42.0.99"),
		LocalPort:  58002,
		RemoteAddr: netip.MustParseAddr("1.1.1.1"),
		RemotePort: 443,
	}
	tcpSplitDirect := &firewall.Packet{
		Protocol:   iputil.IPProtocolTCP,
		LocalAddr:  netip.MustParseAddr("10.42.0.99"),
		LocalPort:  58001,
		RemoteAddr: netip.MustParseAddr("198.51.100.10"),
		RemotePort: 80,
	}
	udpProbe := &firewall.Packet{
		Protocol:   iputil.IPProtocolUDP,
		LocalAddr:  netip.MustParseAddr("10.42.0.99"),
		LocalPort:  58001,
		RemoteAddr: netip.MustParseAddr("1.1.1.1"),
		RemotePort: 53,
	}
	icmpProbe := &firewall.Packet{
		Protocol:   iputil.IPProtocolICMP,
		LocalAddr:  netip.MustParseAddr("10.42.0.99"),
		LocalPort:  58001,
		RemoteAddr: netip.MustParseAddr("1.1.1.1"),
	}

	gw, ok := ec.RouteForPacket(tcpProbe)
	require.True(t, ok)
	assert.Equal(t, exit1, gw)

	// Register override for 58001 -> exit2.
	ec.SetProbePortExit(58001, exit2)
	require.NotNil(t, ec.probePortOverrides.Load())

	gw, ok = ec.RouteForPacket(tcpProbe)
	require.True(t, ok)
	assert.Equal(t, exit2, gw)

	gw, ok = ec.RouteForPacket(udpProbe)
	require.True(t, ok)
	assert.Equal(t, exit2, gw)

	// Overrides split direct routes for the probe port as well.
	gw, ok = ec.RouteForPacket(tcpSplitDirect)
	require.True(t, ok)
	assert.Equal(t, exit2, gw)

	// Non-registered port and ICMP stay on normal routing.
	gw, ok = ec.RouteForPacket(tcpOther)
	require.True(t, ok)
	assert.Equal(t, exit1, gw)

	gw, ok = ec.RouteForPacket(icmpProbe)
	require.True(t, ok)
	assert.Equal(t, exit1, gw)

	// Clearing last port stores nil back into probePortOverrides and restores normal routing.
	ec.ClearProbePortExit(58001)
	assert.Nil(t, ec.probePortOverrides.Load())

	gw, ok = ec.RouteForPacket(tcpProbe)
	require.True(t, ok)
	assert.Equal(t, exit1, gw)

	gw, ok = ec.RouteForPacket(tcpSplitDirect)
	require.True(t, ok)
	assert.False(t, gw.IsValid())

	// Multiple ports + ClearAllProbePorts.
	ec.SetProbePortExit(58001, exit2)
	ec.SetProbePortExit(58002, exit2)
	ec.ClearAllProbePorts()
	assert.Nil(t, ec.probePortOverrides.Load())
}
