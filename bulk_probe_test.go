package nebula

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_BulkProbePayload(t *testing.T) {
	p := bulkProbePayload(42, 7, 30, bulkProbePacketBytes)
	assert.Len(t, p, bulkProbePacketBytes)
	assert.True(t, isBulkProbePayload(p))

	round, seq, total, ok := parseBulkProbePayload(p)
	require.True(t, ok)
	assert.Equal(t, uint64(42), round)
	assert.Equal(t, uint16(7), seq)
	assert.Equal(t, uint16(30), total)

	req := &header.H{Type: header.Test, Subtype: header.TestRequest}
	rep := &header.H{Type: header.Test, Subtype: header.TestReply}
	assert.True(t, isBulkProbeRequest(req, p))
	assert.False(t, isBulkProbeRequest(rep, p))

	// Invalid payloads are rejected.
	assert.False(t, isBulkProbePayload([]byte("short")))
	_, _, _, ok = parseBulkProbePayload(pathProbePayload(1, 0))
	assert.False(t, ok)
}

func Test_HostInfo_BulkProbeLifecycle(t *testing.T) {
	now := time.Unix(1000, 0)
	hi := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}
	key := pathKey{}

	t.Run("ok 30/30 closes done early", func(t *testing.T) {
		st := hi.startBulkProbe(1, key, 30, 1152, now)
		require.NotNil(t, st)
		// Second concurrent start is rejected.
		assert.Nil(t, hi.startBulkProbe(2, key, 30, 1152, now))

		for seq := uint16(0); seq < 30; seq++ {
			payload := bulkProbePayload(1, seq, 30, 1152)
			assert.True(t, hi.noteBulkProbeReply(payload, now.Add(10*time.Millisecond)))
		}
		// Duplicate reply is ignored cleanly.
		assert.True(t, hi.noteBulkProbeReply(bulkProbePayload(1, 0, 30, 1152), now.Add(15*time.Millisecond)))
		// Stale round is rejected.
		assert.False(t, hi.noteBulkProbeReply(bulkProbePayload(99, 0, 30, 1152), now.Add(15*time.Millisecond)))

		select {
		case <-st.done:
		default:
			t.Fatal("expected done channel to be closed on 30/30 replies")
		}

		res, ok := hi.finishBulkProbe(1, now.Add(20*time.Millisecond))
		require.True(t, ok)
		assert.Equal(t, "ok", res.State)
		assert.Equal(t, uint16(30), res.RecvPackets)
		assert.Equal(t, uint32(34560), res.RecvBytes)
		assert.Equal(t, uint32(34560), res.MaxContigBytes)
		assert.True(t, hi.bulkPassedRecently(key, now.Add(time.Minute), bulkProbeBlockTTL))
		assert.False(t, hi.bulkBlocked(key, now.Add(time.Minute)))
	})

	t.Run("mid-stream 16KB cut signature (14/30)", func(t *testing.T) {
		t1 := now.Add(2 * time.Minute)
		st := hi.startBulkProbe(2, key, 30, 1152, t1)
		require.NotNil(t, st)
		for seq := uint16(0); seq < 14; seq++ {
			assert.True(t, hi.noteBulkProbeReply(bulkProbePayload(2, seq, 30, 1152), t1.Add(8*time.Millisecond)))
		}
		res, ok := hi.finishBulkProbe(2, t1.Add(time.Second))
		require.True(t, ok)
		assert.Equal(t, "cut", res.State)
		assert.Equal(t, uint16(14), res.RecvPackets)
		assert.Equal(t, uint32(14*1152), res.MaxContigBytes)
		assert.True(t, hi.bulkBlocked(key, t1.Add(time.Minute)))
		assert.False(t, hi.bulkBlocked(key, t1.Add(bulkProbeBlockTTL+time.Minute)))
	})

	t.Run("total fail (0/30)", func(t *testing.T) {
		t2 := now.Add(4 * time.Minute)
		st := hi.startBulkProbe(3, key, 30, 1152, t2)
		require.NotNil(t, st)
		res, ok := hi.finishBulkProbe(3, t2.Add(time.Second))
		require.True(t, ok)
		assert.Equal(t, "fail", res.State)
		assert.Equal(t, uint16(0), res.RecvPackets)
		assert.True(t, hi.bulkBlocked(key, t2.Add(time.Minute)))
	})
}

func Test_FilterBulkBlocked(t *testing.T) {
	now := time.Now()
	peer := netip.MustParseAddr("10.0.0.35")
	relay := netip.MustParseAddr("10.0.0.10")

	hi := &HostInfo{
		vpnAddrs: []netip.Addr{peer},
		bulkStats: map[pathKey]bulkResult{
			{}: {At: now, SentPackets: 30, RecvPackets: 14, State: "cut"},
		},
	}
	legs := []probeLeg{
		{rtt: 9 * time.Millisecond, got: true},
		{relay: relay, rtt: 15 * time.Millisecond, got: true},
	}

	filtered := filterBulkBlocked(hi, legs, now)
	require.Len(t, filtered, 1)
	assert.Equal(t, relay, filtered[0].relay)

	// When all legs are blocked, filterBulkBlocked preserves fallback instead of returning empty.
	hi.bulkStats[pathKey{relay: relay}] = bulkResult{At: now, SentPackets: 30, RecvPackets: 0, State: "fail"}
	fallback := filterBulkBlocked(hi, legs, now)
	assert.Len(t, fallback, 2)
}

func Test_BulkGate_JudgePathProbe(t *testing.T) {
	now := time.Now()
	peer := netip.MustParseAddr("10.0.0.35")
	relay := netip.MustParseAddr("10.0.0.10")

	newCM := func(gated bool) *connectionManager {
		cm := &connectionManager{l: test.NewLogger()}
		cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
		cm.bulkProbeGate.Store(gated)
		return cm
	}
	newPeer := func() *HostInfo {
		hi := &HostInfo{
			vpnAddrs: []netip.Addr{peer},
		}
		hi.SetRemotes(NewRemoteList([]netip.Addr{peer}, nil))
		hi.SetRemote(netip.MustParseAddrPort("198.51.100.4:4242"))
		return hi
	}

	t.Run("observe mode ignores bulk cut and keeps direct", func(t *testing.T) {
		cm := newCM(false)
		hi := newPeer()
		hi.bulkStats = map[pathKey]bulkResult{
			{}: {At: now, SentPackets: 30, RecvPackets: 14, State: "cut"},
		}
		round := &pathProbeState{
			started: now,
			legs: []probeLeg{
				{rtt: 9 * time.Millisecond, got: true},
				{relay: relay, rtt: 12 * time.Millisecond, got: true},
			},
		}
		cm.judgePathProbe(hi, round)
		assert.False(t, hi.PinnedRelay().IsValid())
	})

	t.Run("gated mode moves off 16KB-cut direct onto slower relay immediately", func(t *testing.T) {
		cm := newCM(true)
		hi := newPeer()
		hi.bulkStats = map[pathKey]bulkResult{
			{}: {At: now, SentPackets: 30, RecvPackets: 14, State: "cut"},
		}
		round := &pathProbeState{
			started: now,
			legs: []probeLeg{
				{rtt: 9 * time.Millisecond, got: true},
				{relay: relay, rtt: 15 * time.Millisecond, got: true},
			},
		}
		cm.judgePathProbe(hi, round)
		assert.Equal(t, relay, hi.PinnedRelay())
	})

	t.Run("gated mode holds direct promotion until 32KB passes", func(t *testing.T) {
		cm := newCM(true)
		hi := newPeer()
		hi.pinRelay(relay)
		round := &pathProbeState{
			started: now,
			legs: []probeLeg{
				{rtt: 5 * time.Millisecond, got: true},
				{relay: relay, rtt: 30 * time.Millisecond, got: true},
			},
		}
		// No passing bulk result on direct yet -> stay pinned to relay.
		cm.judgePathProbe(hi, round)
		assert.Equal(t, relay, hi.PinnedRelay())

		// Once direct passes 32KB bulk check, promotion succeeds.
		hi.probeMu.Lock()
		hi.bulkStats = map[pathKey]bulkResult{
			{}: {At: now, SentPackets: 30, RecvPackets: 30, State: "ok"},
		}
		hi.probeMu.Unlock()
		cm.judgePathProbe(hi, round)
		assert.False(t, hi.PinnedRelay().IsValid())
	})
}

func Test_BulkProbe_ControlAndConfigReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("timers:\n  path_probe_interval: 30s\n"))
	cm, err := newConnectionManagerFromConfig(l, c, newHostMap(l), nil)
	require.NoError(t, err)
	assert.Equal(t, int64(bulkDefaultInterval), cm.bulkProbeInterval.Load())
	assert.False(t, cm.bulkProbeGate.Load())

	res := c.ReloadConfigString("timers:\n  path_probe_interval: 30s\n  bulk_probe_interval: 10m\n  bulk_probe_gate: true\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(10*time.Minute), cm.bulkProbeInterval.Load())
	assert.True(t, cm.bulkProbeGate.Load())

	ctrl := &Control{
		f: &Interface{
			myVpnAddrs:        []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			connectionManager: cm,
		},
	}

	rep := ctrl.LastBulkTest()
	assert.Equal(t, "10.0.0.1", rep.Origin)
	assert.Equal(t, bulkProbePacketBytes*bulkProbePacketCount, rep.BurstB)
	assert.True(t, rep.BulkGate)

	// Cooldown returns errBulkTestCooldown.
	ctrl.bulkMu.Lock()
	ctrl.bulkLastAt = time.Now()
	ctrl.bulkMu.Unlock()
	_, rem, err := ctrl.RunBulkTest(context.Background())
	assert.ErrorIs(t, err, errBulkTestCooldown)
	assert.Greater(t, rem, time.Duration(0))

	// Concurrent run returns errBulkTestInProgress.
	ctrl.bulkMu.Lock()
	ctrl.bulkRunning = true
	ctrl.bulkMu.Unlock()
	_, _, err = ctrl.RunBulkTest(context.Background())
	assert.ErrorIs(t, err, errBulkTestInProgress)
}

func Test_RunBulkTest_WakesIdleLinkMapPeers(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("timers:\n  path_probe_interval: 30s\n"))
	hm := newHostMap(l)
	lh := newTestLighthouse()
	lh.linkMap = newLinkMap()

	self := netip.MustParseAddr("10.0.0.1")
	idlePeer := netip.MustParseAddr("10.0.0.25")
	lh.linkMap.apply(idlePeer, 1, 0, nil, time.Now())

	cm, err := newConnectionManagerFromConfig(l, c, hm, nil)
	require.NoError(t, err)
	hsm := NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig)

	ctrl := &Control{
		f: &Interface{
			myVpnAddrs:        []netip.Addr{self},
			hostMap:           hm,
			lightHouse:        lh,
			connectionManager: cm,
			handshakeManager:  hsm,
		},
	}

	rep, _, err := ctrl.RunBulkTest(context.Background())
	require.NoError(t, err)
	require.True(t, hsm.hasPendingVpnAddr(idlePeer), "idle link-map peer should have a handshake started")
	require.Len(t, rep.Results, 1)
	assert.Equal(t, idlePeer.String(), rep.Results[0].Peer)
	assert.Equal(t, "no_tunnel", rep.Results[0].State)
	assert.Equal(t, 1, rep.Summary.NoTunnel)
}

func Test_MaybeBulkProbe_SkipsPrimaryUplinkOnMultiUplinkLighthouse(t *testing.T) {
	l := test.NewLogger()
	now := time.Now()
	peer := netip.MustParseAddr("10.0.0.35")

	newSetup := func(amLighthouse bool, uplinkCount int, activeUplink uint8) (*connectionManager, *HostInfo) {
		lh := newTestLighthouse()
		lh.amLighthouse = amLighthouse
		ups := make([]UplinkConn, uplinkCount)
		for i := range ups {
			ups[i] = UplinkConn{Name: "u", Conn: &udp.NoopConn{}}
		}
		cm := &connectionManager{
			l: l,
			intf: &Interface{
				lightHouse: lh,
				uplinks:    ups,
			},
			bulkCtx: context.Background(),
		}
		cm.bulkProbeInterval.Store(int64(time.Minute))

		hi := &HostInfo{vpnAddrs: []netip.Addr{peer}}
		hi.SetRemoteVia(netip.MustParseAddrPort("198.51.100.4:4242"), activeUplink)
		return cm, hi
	}

	t.Run("multi-uplink lighthouse skips background bulk probe on u0", func(t *testing.T) {
		cm, hi := newSetup(true, 4, 0)
		cm.maybeBulkProbe(hi, now)
		cm.bulkBgMu.Lock()
		busy := cm.bulkBgBusy
		nextAt := cm.bulkBgNextAt
		cm.bulkBgMu.Unlock()
		assert.False(t, busy, "u0 must not launch background bulk probe")
		assert.True(t, nextAt.IsZero(), "stagger window must not be consumed")
		assert.True(t, hi.bulkDue(now, time.Minute), "peer remains due once migrated to u1..u3")
	})

	t.Run("multi-uplink lighthouse allows background bulk probe on u1", func(t *testing.T) {
		cm, hi := newSetup(true, 4, 1)
		cm.maybeBulkProbe(hi, now)
		cm.bulkBgMu.Lock()
		nextAt := cm.bulkBgNextAt
		cm.bulkBgMu.Unlock()
		assert.False(t, nextAt.IsZero(), "u1 should schedule background bulk probe")
	})

	t.Run("non-lighthouse with multiple uplinks still probes u0", func(t *testing.T) {
		cm, hi := newSetup(false, 2, 0)
		cm.maybeBulkProbe(hi, now)
		cm.bulkBgMu.Lock()
		nextAt := cm.bulkBgNextAt
		cm.bulkBgMu.Unlock()
		assert.False(t, nextAt.IsZero(), "non-lighthouse should probe u0 normally")
	})
}
