package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var oneRelay = []netip.Addr{netip.MustParseAddr("172.1.1.2")}

func probePeer(t *testing.T, addr string, relays ...string) *HostInfo {
	t.Helper()
	hi := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr(addr)}}
	r := netip.MustParseAddrPort("10.1.1.5:4242")
	hi.remote.Store(&remoteVia{addr: r})
	for _, relay := range relays {
		hi.relayState.InsertRelayTo(netip.MustParseAddr(relay))
	}
	return hi
}

func Test_PathProbe_LegsCoverEveryPath(t *testing.T) {
	two := []netip.Addr{netip.MustParseAddr("172.1.1.2"), netip.MustParseAddr("172.1.1.3")}
	one := two[:1]
	hi := probePeer(t, "172.1.1.9", "172.1.1.2", "172.1.1.3")
	now := time.Now()

	legs := hi.startPathProbe(7, now, two, 0)
	assert.Len(t, legs, 3, "one leg for the direct remote and one per relay")
	assert.False(t, legs[0].relay.IsValid(), "leg 0 is always the direct remote")
	assert.Equal(t, two[0], legs[1].relay)
	assert.Equal(t, two[1], legs[2].relay)

	// Single-path peers are measured in measureOnly mode for observability.
	single := probePeer(t, "172.1.1.9").startPathProbe(8, now, nil, 0)
	assert.Len(t, single, 1)
	assert.False(t, single[0].relay.IsValid())

	relayOnly := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("172.1.1.9")}}
	oneRelayLeg := relayOnly.startPathProbe(9, now, one, 0)
	assert.Len(t, oneRelayLeg, 1)
	assert.Equal(t, one[0], oneRelayLeg[0].relay)
	assert.True(t, relayOnly.probe.measureOnly)

	assert.Nil(t, relayOnly.startPathProbe(11, now, nil, 0), "no remote and no relay means no round")

	legs = relayOnly.startPathProbe(10, now, two, 0)
	assert.Len(t, legs, 2, "relay against relay is a valid comparison")
	assert.Equal(t, two[0], legs[0].relay)
}

func Test_PathProbe_MatchesReplyToLeg(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(5*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 0), now.Add(80*time.Millisecond))

	// Stale round, empty payload, and out-of-range leg index are ignored.
	hi.notePathProbeReply(pathProbePayload(6, 1), now.Add(time.Millisecond))
	hi.notePathProbeReply([]byte(""), now.Add(time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 99), now.Add(time.Millisecond))

	p := hi.takePathProbe(now.Add(100 * time.Millisecond))
	if assert.NotNil(t, p) {
		direct, ok := p.leg(pathKey{})
		assert.True(t, ok)
		assert.Equal(t, 80*time.Millisecond, direct.rtt)

		best, ok := p.best()
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddr("172.1.1.2"), best.relay)
		assert.Equal(t, 5*time.Millisecond, best.rtt)
	}

	assert.Nil(t, hi.takePathProbe(now.Add(time.Second)), "a round is only taken once")
}

func Test_PathProbe_FirstReplyIsTheMeasurement(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(5*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(500*time.Millisecond))

	p := hi.takePathProbe(now.Add(pathProbeWait))
	if assert.NotNil(t, p) {
		assert.Equal(t, 5*time.Millisecond, p.legs[1].rtt)
	}
}

func Test_PathProbe_RoundStaysOpenUntilAnsweredOrTimedOut(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	hi.notePathProbeReply(pathProbePayload(7, 0), now.Add(time.Millisecond))
	assert.Nil(t, hi.takePathProbe(now.Add(time.Second)))

	p := hi.takePathProbe(now.Add(pathProbeWait))
	if assert.NotNil(t, p) {
		assert.False(t, p.legs[1].got)
		assert.Contains(t, p.describe(), "relay 172.1.1.2=no reply")
	}
}

func Test_PathProbe_SilentRoundJudgedEarly(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 0)

	// No leg answered yet -> stays open.
	assert.Nil(t, hi.takeSilentPathProbe())

	// Relay answered while direct timed out -> takeSilentPathProbe returns immediately.
	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(10*time.Millisecond))
	p := hi.takeSilentPathProbe()
	require.NotNil(t, p)
	assert.False(t, p.legs[0].got)
	assert.True(t, p.legs[1].got)
}

func Test_PathProbe_DueAndEmergencyGating(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()

	assert.True(t, hi.probeDue(now, time.Minute))
	assert.False(t, hi.probeDue(now.Add(time.Second), time.Minute))

	// A recent routine probe must not block the first emergency failover probe.
	assert.True(t, hi.emergencyProbeCanStart(now.Add(time.Second), emergencyProbeCooldown))
	assert.True(t, hi.emergencyProbeDue(now.Add(time.Second), emergencyProbeCooldown))
	assert.False(t, hi.emergencyProbeCanStart(now.Add(2*time.Second), emergencyProbeCooldown))
	assert.True(t, hi.emergencyProbeCanStart(now.Add(time.Second+emergencyProbeCooldown), emergencyProbeCooldown))

	hi.startPathProbe(1, now, oneRelay, 0)
	assert.False(t, hi.probeDue(now.Add(time.Hour), time.Minute))
	assert.False(t, hi.emergencyProbeCanStart(now.Add(time.Hour), emergencyProbeCooldown))

	hi.takePathProbe(now.Add(pathProbeWait))
	assert.True(t, hi.probeDue(now.Add(time.Hour), time.Minute))
}

func Test_PathProbe_PreferenceSurvivesRehandshake(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	prev := probePeer(t, "172.1.1.9", "172.1.1.2")
	next := probePeer(t, "172.1.1.9", "172.1.1.2")

	carryPathPreference(prev, next)
	assert.False(t, next.PinnedRelay().IsValid())

	prev.pinRelay(relay)
	carryPathPreference(prev, next)
	assert.Equal(t, relay, next.PinnedRelay())

	carryPathPreference(nil, next)
	assert.Equal(t, relay, next.PinnedRelay())
	carryPathPreference(next, next)
	assert.Equal(t, relay, next.PinnedRelay())
}

func Test_PathProbe_PinIsVisibleInControl(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	hi.remotes = NewRemoteList(nil, nil)

	assert.False(t, copyHostInfo(hi, nil).PinnedRelay.IsValid())

	hi.pinRelay(relay)
	assert.Equal(t, relay, copyHostInfo(hi, nil).PinnedRelay)
}

func Test_PathProbe_DataPathHonoursThePin(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	f := &Interface{hostMap: hm, l: l}

	relayAddr := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	relayHI := &HostInfo{
		vpnAddrs:     []netip.Addr{relayAddr},
		localIndexId: 1,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	relayHI.relayState.InsertRelay(peerAddr, 100, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 100, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(relayHI, f)

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	direct := netip.MustParseAddrPort("192.0.2.30:4242")
	peer.remote.Store(&remoteVia{addr: direct})
	peer.relayState.InsertRelayTo(relayAddr)

	hi, r := f.relayForSending(peer)
	assert.Nil(t, hi)
	assert.Nil(t, r)

	peer.pinRelay(relayAddr)
	hi, r = f.relayForSending(peer)
	if assert.NotNil(t, hi) {
		assert.Equal(t, relayHI, hi)
		assert.Equal(t, uint32(100), r.LocalIndex)
	}

	// A stale pin falls back to direct instead of dropping traffic.
	peer.relayState.DeleteRelay(relayAddr)
	hi, _ = f.relayForSending(peer)
	assert.Nil(t, hi)

	// Relay-only peer without a pin uses any available relay.
	peer.relayState.InsertRelayTo(relayAddr)
	peer.pinRelay(netip.Addr{})
	peer.remote.Store(nil)
	hi, _ = f.relayForSending(peer)
	assert.NotNil(t, hi)

	// Requesting an unheld relay does not silently fall back to another relay.
	hi, _ = f.resolveRelay(peer, netip.MustParseAddr("10.0.0.9"))
	assert.Nil(t, hi)
}

func Test_PathProbe_PinDoesNotStrandARelayOnlyPeer(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	f := &Interface{hostMap: hm, l: l}

	goneAddr := netip.MustParseAddr("10.0.0.2")
	liveAddr := netip.MustParseAddr("10.0.0.6")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	liveHI := &HostInfo{
		vpnAddrs:     []netip.Addr{liveAddr},
		localIndexId: 2,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	liveHI.relayState.InsertRelay(peerAddr, 200, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 200, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(liveHI, f)

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	peer.relayState.InsertRelayTo(goneAddr)
	peer.relayState.InsertRelayTo(liveAddr)
	peer.pinRelay(goneAddr)

	hi, r := f.relayForSending(peer)
	if assert.NotNil(t, hi) {
		assert.Equal(t, liveHI, hi)
		assert.Equal(t, uint32(200), r.LocalIndex)
	}
	assert.False(t, peer.PinnedRelay().IsValid())

	hi, _ = f.relayForSending(peer)
	assert.Equal(t, liveHI, hi)
}

func Test_PathProbe_AsksForARelayItLost(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	rm := &relayManager{l: l, hostmap: hm}
	rm.useRelays.Store(true)

	relayAddr := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	f := &Interface{
		hostMap:      hm,
		l:            l,
		relayManager: rm,
		myVpnAddrs:   []netip.Addr{netip.MustParseAddr("10.0.0.21")},
	}
	cm := &connectionManager{l: l, intf: f, hostMap: hm}

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}

	cm.askForRelay(peer, relayAddr)
	assert.Empty(t, hm.Relays)

	relayHI := &HostInfo{
		vpnAddrs:     []netip.Addr{relayAddr},
		localIndexId: 1,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
		ConnectionState: &ConnectionState{
			peerCert: &cert.CachedCertificate{Certificate: &dummyCert{version: cert.Version2}},
		},
	}
	remote := netip.MustParseAddrPort("198.51.100.138:4242")
	relayHI.remote.Store(&remoteVia{addr: remote})
	hm.unlockedAddHostInfo(relayHI, f)

	cm.askForRelay(peer, relayAddr)
	_, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)

	before := len(hm.Relays)
	cm.askForRelay(peer, relayAddr)
	assert.Len(t, hm.Relays, before)
	again, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)
	assert.Equal(t, Requested, again.State)

	relayHI.relayState.UpdateRelayForByIpState(peerAddr, Disestablished)
	cm.askForRelay(peer, relayAddr)
	back, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)
	assert.Equal(t, Requested, back.State)

	relayHI.relayState.UpdateRelayForByIpState(peerAddr, Established)
	cm.askForRelay(peer, relayAddr)
	still, _ := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.Equal(t, Established, still.State)

	rm.useRelays.Store(false)
	other := netip.MustParseAddr("10.0.0.55")
	cm.askForRelay(&HostInfo{vpnAddrs: []netip.Addr{other}}, relayAddr)
	_, ok = relayHI.relayState.QueryRelayForByIp(other)
	assert.False(t, ok)
}

func Test_PathProbe_LogNamesThePathInUse(t *testing.T) {
	relay := netip.MustParseAddr("10.0.0.2")
	hi := probePeer(t, "10.0.0.54", "10.0.0.2")

	assert.Contains(t, describeCarriedPath(hi, ViaSender{}), "direct")

	hi.pinRelay(relay)
	assert.Equal(t, "relay via 10.0.0.2", describeCarriedPath(hi, ViaSender{}))

	hi.relayState.DeleteRelay(relay)
	assert.Contains(t, describeCarriedPath(hi, ViaSender{}), "direct")
}

func Test_PathProbe_PreferenceFollowsThePrimary(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	cm := &connectionManager{l: l, hostMap: hm}

	relay := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	old := probePeer(t, "10.0.0.54", "10.0.0.2")
	old.localIndexId = 1
	promoted := probePeer(t, "10.0.0.54", "10.0.0.2")
	promoted.localIndexId = 2

	f := &Interface{hostMap: hm, l: l}
	hm.unlockedAddHostInfo(promoted, f)
	hm.unlockedAddHostInfo(old, f)
	assert.Equal(t, old, hm.Hosts[peerAddr])

	old.pinRelay(relay)
	cm.swapPrimary(promoted, old)

	assert.Equal(t, relay, promoted.PinnedRelay())
}

func Test_RelayState_HasRelay(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	assert.True(t, hi.relayState.hasRelay(netip.MustParseAddr("172.1.1.2")))
	assert.False(t, hi.relayState.hasRelay(netip.MustParseAddr("172.1.1.3")))
}

func Test_ConnectionManager_JudgePathProbe(t *testing.T) {
	l := test.NewLogger()
	cm := &connectionManager{l: l}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))

	relay := netip.MustParseAddr("172.1.1.2")
	round := func(directRTT, relayRTT time.Duration, directAnswered, relayAnswered bool) *pathProbeState {
		return &pathProbeState{
			round:   1,
			started: time.Now(),
			legs: []probeLeg{
				{rtt: directRTT, got: directAnswered},
				{relay: relay, rtt: relayRTT, got: relayAnswered},
			},
		}
	}
	peer := func() *HostInfo { return probePeer(t, "172.1.1.9", "172.1.1.2") }

	// A relay beating direct by more than the margin takes over.
	hi := peer()
	cm.judgePathProbe(hi, round(80*time.Millisecond, 5*time.Millisecond, true, true))
	assert.Equal(t, relay, hi.PinnedRelay())

	// A margin-sized advantage does not switch paths.
	hi = peer()
	cm.judgePathProbe(hi, round(20*time.Millisecond, 15*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid())

	// Recovering direct path releases the pin.
	hi = peer()
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(5*time.Millisecond, 80*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid())

	// Unanswering direct path fails over immediately without waiting for margin.
	hi = peer()
	cm.judgePathProbe(hi, round(0, 80*time.Millisecond, false, true))
	assert.Equal(t, relay, hi.PinnedRelay())

	// Silence from every leg changes nothing.
	hi = peer()
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(0, 0, false, false))
	assert.Equal(t, relay, hi.PinnedRelay())

	// A single jitter spike does not move traffic once rolling medians are established.
	hi = peer()
	for range 3 {
		cm.judgePathProbe(hi, round(8*time.Millisecond, 40*time.Millisecond, true, true))
	}
	assert.False(t, hi.PinnedRelay().IsValid())
	cm.judgePathProbe(hi, round(90*time.Millisecond, 5*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid())

	// A path silent in the current round cannot win on remembered historical medians.
	hi = peer()
	hi.pinRelay(relay)
	for range 3 {
		cm.judgePathProbe(hi, round(5*time.Millisecond, 40*time.Millisecond, true, true))
	}
	assert.False(t, hi.PinnedRelay().IsValid())
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(0, 180*time.Millisecond, false, true))
	assert.Equal(t, relay, hi.PinnedRelay())

	// A sustained difference over multiple rounds moves traffic.
	for range 3 {
		cm.judgePathProbe(hi, round(90*time.Millisecond, 5*time.Millisecond, true, true))
	}
	assert.Equal(t, relay, hi.PinnedRelay())
}

func Test_PathProbe_StatsSurviveRehandshake(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	direct := pathKey{}
	viaA := pathKey{relay: relay}
	at := time.Now()
	stat := func(rtt time.Duration) pathStat {
		var s pathStat
		s.record(rtt, true, at)
		return s
	}
	ms := time.Millisecond

	tests := []struct {
		name string
		prev map[pathKey]pathStat
		next map[pathKey]pathStat
		want map[pathKey]time.Duration
	}{
		{"nothing measured", nil, nil, nil},
		{"carried", map[pathKey]pathStat{direct: stat(5 * ms), viaA: stat(20 * ms)}, nil,
			map[pathKey]time.Duration{direct: 5 * ms, viaA: 20 * ms}},
		{"next measured its own", map[pathKey]pathStat{direct: stat(5 * ms)},
			map[pathKey]pathStat{direct: stat(7 * ms)}, map[pathKey]time.Duration{direct: 7 * ms}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prev := probePeer(t, "172.1.1.9", "172.1.1.2")
			next := probePeer(t, "172.1.1.9", "172.1.1.2")
			prev.pathStats, next.pathStats = tc.prev, tc.next
			carryPathPreference(prev, next)
			assert.Len(t, next.pathStats, len(tc.want))
			for k, w := range tc.want {
				got, ok := next.pathTypical(k)
				assert.True(t, ok)
				assert.Equal(t, w, got)
			}
		})
	}

	t.Run("copy is independent", func(t *testing.T) {
		prev := probePeer(t, "172.1.1.9", "172.1.1.2")
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		prev.pathStats = map[pathKey]pathStat{direct: stat(5 * ms)}
		carryPathPreference(prev, next)
		prev.pathStats[viaA] = stat(20 * ms)
		assert.Len(t, next.pathStats, 1)
	})

	t.Run("guards", func(t *testing.T) {
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		next.pathStats = map[pathKey]pathStat{direct: stat(7 * ms)}
		carryPathPreference(nil, next)
		carryPathPreference(next, next)
		got, ok := next.pathTypical(direct)
		assert.True(t, ok)
		assert.Equal(t, 7*ms, got)
		assert.Len(t, next.pathStats, 1)
	})
}

func Test_PathProbe_CarryDuringARound(t *testing.T) {
	prev := probePeer(t, "172.1.1.9", "172.1.1.2")
	round := &pathProbeState{started: time.Now(), legs: []probeLeg{
		{rtt: time.Millisecond, got: true},
		{relay: netip.MustParseAddr("172.1.1.2"), rtt: 2 * time.Millisecond, got: true},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			prev.notePathRound(round)
		}
	}()
	for range 200 {
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		carryPathPreference(prev, next)
		next.pathTypical(pathKey{})
	}
	<-done
}

func Test_ConnectionManager_MeasureOnlyNeverPins(t *testing.T) {
	l := test.NewLogger()
	cm := &connectionManager{l: l}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
	relayA := netip.MustParseAddr("172.1.1.2")

	tests := []struct {
		name   string
		pinned netip.Addr
		leg    probeLeg
		lossy  bool
	}{
		{"direct answered", netip.Addr{}, probeLeg{rtt: 5 * time.Millisecond, got: true}, false},
		{"relay answered", netip.Addr{}, probeLeg{relay: relayA, rtt: 5 * time.Millisecond, got: true}, false},
		{"pinned and lost", relayA, probeLeg{relay: relayA}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			if tc.pinned.IsValid() {
				hi.pinRelay(tc.pinned)
			}
			now := time.Now()
			var legs []probeLeg
			if tc.leg.relay.IsValid() {
				hi.remote.Store(nil)
				legs = hi.startPathProbe(1, now, []netip.Addr{tc.leg.relay}, 0)
			} else {
				legs = hi.startPathProbe(1, now, nil, 0)
			}
			require.Len(t, legs, 1)
			p := hi.probe
			require.True(t, p.measureOnly)
			p.legs[0].rtt, p.legs[0].got = tc.leg.rtt, tc.leg.got

			cm.judgePathProbe(hi, p)

			assert.Equal(t, tc.pinned, hi.PinnedRelay())
			stats := hi.copyPathStats()
			st, ok := stats[pathKey{relay: tc.leg.relay}]
			require.True(t, ok)
			assert.Equal(t, tc.lossy, st.lossRatio() > 0)
		})
	}
}

func Test_ConnectionManager_PathProbeSpreadReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("timers:\n  path_probe_interval: 30s\n  path_probe_spread: 15\n"))
	cm, err := newConnectionManagerFromConfig(l, c, newHostMap(l), nil)
	require.NoError(t, err)
	assert.Equal(t, int64(15), cm.pathProbeSpread.Load())

	// Changing only path_probe_spread must take effect on HUP reload.
	res := c.ReloadConfigString("timers:\n  path_probe_interval: 30s\n  path_probe_spread: 25\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(25), cm.pathProbeSpread.Load())
}

func Test_ConnectionManager_JudgePathProbe_DirectReturnAntiFlap(t *testing.T) {
	l := test.NewLogger()
	cm := &connectionManager{l: l}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
	cm.pathProbeSpread.Store(15)

	relay := netip.MustParseAddr("172.1.1.2")
	round := func(directRTT, relayRTT time.Duration, directAnswered, relayAnswered bool) *pathProbeState {
		return &pathProbeState{
			round:   1,
			started: time.Now(),
			legs: []probeLeg{
				{rtt: directRTT, got: directAnswered},
				{relay: relay, rtt: relayRTT, got: relayAnswered},
			},
		}
	}

	t.Run("releases pinned relay after consecutive clean direct rounds within cap", func(t *testing.T) {
		hi := probePeer(t, "172.1.1.9", "172.1.1.2")
		hi.pinRelay(relay)

		// Direct matches relay (within margin=10ms, so margin alone would stay pinned).
		// Must wait for pathProbeRounds consecutive clean answers before releasing.
		cm.judgePathProbe(hi, round(20*time.Millisecond, 20*time.Millisecond, true, true))
		assert.Equal(t, relay, hi.PinnedRelay())
		cm.judgePathProbe(hi, round(20*time.Millisecond, 20*time.Millisecond, true, true))
		assert.Equal(t, relay, hi.PinnedRelay())
		cm.judgePathProbe(hi, round(20*time.Millisecond, 20*time.Millisecond, true, true))
		assert.False(t, hi.PinnedRelay().IsValid(), "3 clean rounds matching relay should release pin")
	})

	t.Run("lossy direct path does not release pinned relay", func(t *testing.T) {
		hi := probePeer(t, "172.1.1.9", "172.1.1.2")
		hi.pinRelay(relay)

		cm.judgePathProbe(hi, round(0, 20*time.Millisecond, false, true))
		cm.judgePathProbe(hi, round(18*time.Millisecond, 20*time.Millisecond, true, true))
		cm.judgePathProbe(hi, round(18*time.Millisecond, 20*time.Millisecond, true, true))
		assert.Equal(t, relay, hi.PinnedRelay(), "recent loss must keep relay pinned")
	})

	t.Run("spreadCap prevents flapping when relay beats direct by more than margin", func(t *testing.T) {
		// Margin 2ms, spread 15%, relay 100ms, direct 105ms:
		// spread% would be 15ms, but spreadCap = min(15ms, margin/2=1ms) = 1ms.
		// Direct (105ms) must not release the relay (100ms), avoiding a release->repin loop.
		cmTight := &connectionManager{l: l}
		cmTight.pathProbeMargin.Store(int64(2 * time.Millisecond))
		cmTight.pathProbeSpread.Store(15)

		hi := probePeer(t, "172.1.1.9", "172.1.1.2")
		hi.pinRelay(relay)
		for range 4 {
			cmTight.judgePathProbe(hi, round(105*time.Millisecond, 100*time.Millisecond, true, true))
		}
		assert.Equal(t, relay, hi.PinnedRelay(), "relay beating direct by > margin must stay pinned")
	})
}
