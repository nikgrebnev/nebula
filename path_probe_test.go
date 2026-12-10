package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oneRelay is the candidate list for the common shape: one relay against the
// direct remote.
var oneRelay = []netip.Addr{netip.MustParseAddr("172.1.1.2")}

// probePeer builds a peer with a direct remote and the named relays, which is
// the only shape worth probing: something to compare against something else.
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

	legs := hi.startPathProbe(7, now, two, 1)
	assert.Len(t, legs, 3, "one leg for the direct remote and one per relay")
	assert.False(t, legs[0].relay.IsValid(), "leg 0 is always the direct remote")
	assert.Equal(t, two[0], legs[1].relay)
	assert.Equal(t, two[1], legs[2].relay)

	// A peer with one path is measured, not compared: the numbers feed the link map.
	single := probePeer(t, "172.1.1.9").startPathProbe(8, now, nil, 1)
	assert.Len(t, single, 1, "a direct peer with no relay has one path to measure")
	assert.False(t, single[0].relay.IsValid(), "the one leg is the direct remote")

	relayOnly := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("172.1.1.9")}}
	oneRelayLeg := relayOnly.startPathProbe(9, now, one, 1)
	assert.Len(t, oneRelayLeg, 1, "one relay and no direct remote is one path to measure")
	assert.Equal(t, one[0], oneRelayLeg[0].relay)
	assert.True(t, relayOnly.probe.measureOnly, "a single path is never judged")

	// No path at all: nothing to measure.
	assert.Nil(t, relayOnly.startPathProbe(11, now, nil, 1), "no remote and no relay means no round")

	// Two relays and no direct remote is a choice worth measuring: the send
	// path otherwise just takes the first relay in the list.
	legs = relayOnly.startPathProbe(10, now, two, 1)
	assert.Len(t, legs, 2, "relay against relay is a comparison too")
	assert.Equal(t, two[0], legs[0].relay, "with no direct remote there is no leg 0 to skip")
}

func Test_PathProbe_MatchesReplyToLeg(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 1)

	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(5*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 0), now.Add(80*time.Millisecond))

	// A reply from a round that is over says nothing about this one.
	hi.notePathProbeReply(pathProbePayload(6, 1), now.Add(time.Millisecond))
	// Neither does a test packet that carries no payload of ours.
	hi.notePathProbeReply([]byte(""), now.Add(time.Millisecond))
	// Nor does a leg index that does not exist.
	hi.notePathProbeReply(pathProbePayload(7, 99), now.Add(time.Millisecond))

	p := hi.takePathProbe(now.Add(100 * time.Millisecond))
	if assert.NotNil(t, p, "every leg answered, so the round is finished") {
		direct, ok := p.leg(pathKey{})
		assert.True(t, ok, "the direct leg is named by the zero address")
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
	hi.startPathProbe(7, now, oneRelay, 1)

	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(5*time.Millisecond))
	hi.notePathProbeReply(pathProbePayload(7, 1), now.Add(500*time.Millisecond))

	p := hi.takePathProbe(now.Add(pathProbeWait))
	if assert.NotNil(t, p) {
		assert.Equal(t, 5*time.Millisecond, p.legs[1].rtt, "a duplicate must not overwrite the first reply")
	}
}

func Test_PathProbe_RoundStaysOpenUntilAnsweredOrTimedOut(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()
	hi.startPathProbe(7, now, oneRelay, 1)

	hi.notePathProbeReply(pathProbePayload(7, 0), now.Add(time.Millisecond))
	assert.Nil(t, hi.takePathProbe(now.Add(time.Second)),
		"one leg is still out and the wait has not run out")

	p := hi.takePathProbe(now.Add(pathProbeWait))
	if assert.NotNil(t, p, "the wait ran out, judge with what arrived") {
		assert.False(t, p.legs[1].got)
		assert.Contains(t, p.describe(), "relay 172.1.1.2=no reply")
	}
}

func Test_PathProbe_SilentTunnelJudgesAnsweredRoundEarly(t *testing.T) {
	tests := []struct {
		name    string
		answer  []int
		wantNil bool
	}{
		{"another leg answered", []int{1}, false},
		{"nothing answered", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			now := time.Now()
			hi.startPathProbe(7, now, oneRelay, 1)
			for _, l := range tt.answer {
				hi.notePathProbeReply(pathProbePayload(7, l), now.Add(time.Millisecond))
			}
			require.Nil(t, hi.takePathProbe(now.Add(time.Second)), "the ordinary take still waits")
			p := hi.takeSilentPathProbe()
			assert.Equal(t, tt.wantNil, p == nil)
			if p != nil {
				assert.False(t, p.legs[0].got, "the silent path is judged as silent")
				assert.Nil(t, hi.takeSilentPathProbe(), "a round is only taken once")
			}
		})
	}
}

func Test_PathProbe_DueGating(t *testing.T) {
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	now := time.Now()

	assert.True(t, hi.probeDue(now, time.Minute), "the first round is always due")
	assert.False(t, hi.probeDue(now.Add(time.Second), time.Minute), "not due again yet")

	hi.startPathProbe(1, now, oneRelay, 1)
	assert.False(t, hi.probeDue(now.Add(time.Hour), time.Minute),
		"a round in flight must not be joined by another")

	hi.takePathProbe(now.Add(pathProbeWait))
	assert.True(t, hi.probeDue(now.Add(time.Hour), time.Minute), "due again once the round is over")
}

func Test_PathProbe_PreferenceSurvivesRehandshake(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	prev := probePeer(t, "172.1.1.9", "172.1.1.2")
	next := probePeer(t, "172.1.1.9", "172.1.1.2")

	// Nothing measured yet means nothing to carry.
	carryPathPreference(prev, next)
	assert.False(t, next.PinnedRelay().IsValid())

	// A measured preference belongs to the peer, so it survives the tunnel it
	// was measured on. Without this a rehandshake puts traffic straight back on
	// the path the probe rejected, every time, until the next round.
	prev.pinRelay(relay)
	carryPathPreference(prev, next)
	assert.Equal(t, relay, next.PinnedRelay())

	// Guards, so a caller cannot make it undo itself.
	carryPathPreference(nil, next)
	assert.Equal(t, relay, next.PinnedRelay(), "no previous tunnel must not clear the pin")
	carryPathPreference(next, next)
	assert.Equal(t, relay, next.PinnedRelay(), "carrying onto itself must be a no-op")
}

func Test_PathProbe_PinIsVisibleInControl(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	hi.remotes = NewRemoteList(nil, nil)

	// An unpinned peer must not claim a path it is not on.
	assert.False(t, copyHostInfo(hi, nil).PinnedRelay.IsValid())

	hi.pinRelay(relay)
	assert.Equal(t, relay, copyHostInfo(hi, nil).PinnedRelay,
		"which path a peer is on has to be answerable without grepping the log")
}

// Test_PathProbe_DataPathHonoursThePin covers where the traffic actually goes.
//
// This is the code that fooled me: the decision was logged, the tests passed,
// and every data packet still went direct, because sendInsideMessage resolved
// the relay with its own copy of the logic. Nothing here was covered, which is
// exactly why it survived. A preference the data path ignores is not a
// preference.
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
		Type: ForwardingType, State: Established, LocalIndex: 100, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(relayHI, f)

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	direct := netip.MustParseAddrPort("10.8.0.30:51107")
	peer.remote.Store(&remoteVia{addr: direct})
	peer.relayState.InsertRelayTo(relayAddr)

	// Unpinned, with a direct remote: the original rule stands, no relay.
	hi, r := f.relayForSending(peer)
	assert.Nil(t, hi, "without a pin a peer with a direct remote goes direct")
	assert.Nil(t, r)

	// Pinned: traffic goes through the named relay even though the direct remote
	// is perfectly valid. This is the whole point of the feature.
	peer.pinRelay(relayAddr)
	hi, r = f.relayForSending(peer)
	if assert.NotNil(t, hi, "a pin has to reach the data path") {
		assert.Equal(t, relayHI, hi)
		assert.Equal(t, uint32(100), r.LocalIndex)
	}

	// A pin whose relay we no longer hold must not strand the peer: fall back to
	// the direct remote rather than dropping the packet.
	peer.relayState.DeleteRelay(relayAddr)
	hi, _ = f.relayForSending(peer)
	assert.Nil(t, hi, "a stale pin falls back to direct, it does not black-hole")

	// No direct remote and no pin: any usable relay will do, which is what a
	// relayed tunnel did before this change and still does.
	peer.relayState.InsertRelayTo(relayAddr)
	peer.pinRelay(netip.Addr{})
	peer.remote.Store(nil)
	hi, _ = f.relayForSending(peer)
	assert.NotNil(t, hi, "with no direct remote a relay is the only path")

	// Naming a relay we do not hold resolves to nothing rather than to some
	// other relay: a probe leg must measure the path it asked for.
	hi, _ = f.resolveRelay(peer, netip.MustParseAddr("10.0.0.9"))
	assert.Nil(t, hi, "an unheld relay must not silently resolve to another one")
}

// Test_PathProbe_PinDoesNotStrandARelayOnlyPeer covers the case the pin was most
// dangerous in: a peer reachable only through relays, pinned to one of them,
// where that relay goes away. Nothing else clears such a pin - clearing happens
// when a probe round is judged, and a round needs two paths to open, so a peer
// down to one candidate never gets another round. Meanwhile the service path
// drops the pin on its own and keeps answering, so both ends see a healthy
// tunnel that carries no data.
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
		Type: ForwardingType, State: Established, LocalIndex: 200, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(liveHI, f)

	// No direct remote at all: relays are the only way to this peer. It holds
	// two, and is pinned to the one we have no tunnel to.
	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	peer.relayState.InsertRelayTo(goneAddr)
	peer.relayState.InsertRelayTo(liveAddr)
	peer.pinRelay(goneAddr)

	hi, r := f.relayForSending(peer)
	if assert.NotNil(t, hi, "a pin on a relay we cannot resolve must not swallow the peer's traffic") {
		assert.Equal(t, liveHI, hi, "the other relay it holds is a path and has to be used")
		assert.Equal(t, uint32(200), r.LocalIndex)
	}
	assert.False(t, peer.PinnedRelay().IsValid(),
		"a pin that led nowhere is dropped, or every packet pays for resolving it again")

	// And once dropped it stays dropped: the peer keeps sending over the relay
	// that works instead of retrying the one that is gone.
	hi, _ = f.relayForSending(peer)
	assert.Equal(t, liveHI, hi)
}

// Test_PathProbe_AsksForARelayItLost covers the decisions around rebuilding a
// relay so a lost path can be measured again. Without this the probe compares
// only what survived: a relay that dropped out never returns to the list and the
// best path is gone for good. Seen in the field, not imagined.
func Test_PathProbe_AsksForARelayItLost(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	rm := &relayManager{l: l, hostmap: hm}
	rm.useRelays.Store(true)

	relayAddr := netip.MustParseAddr("10.0.0.2")
	peerAddr := netip.MustParseAddr("10.0.0.54")

	f := &Interface{hostMap: hm, l: l, relayManager: rm,
		myVpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.21")}}
	cm := &connectionManager{l: l, intf: f, hostMap: hm}

	peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}

	// No tunnel to the relay itself: there is nothing to ask over, and asking
	// must not blow up either.
	cm.askForRelay(peer, relayAddr)
	assert.Empty(t, hm.Relays, "with no tunnel to the relay nothing can be built")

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

	// Now the relay can be rebuilt, and must be: this is the whole point.
	cm.askForRelay(peer, relayAddr)
	_, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok, "a lost relay has to be asked for, or the path never returns")

	// Asking again re-sends the same request rather than building a second relay:
	// a CreateRelayRequest can be lost, and with probing alone nothing else would
	// ever ask again, so the path would never come back.
	before := len(hm.Relays)
	cm.askForRelay(peer, relayAddr)
	assert.Len(t, hm.Relays, before, "a re-send must reuse the index, not build a second relay")
	again, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)
	assert.Equal(t, Requested, again.State, "an unanswered relay stays Requested and keeps being asked for")

	// A relay that fell over is asked for again too, from Disestablished.
	relayHI.relayState.UpdateRelayForByIpState(peerAddr, Disestablished)
	cm.askForRelay(peer, relayAddr)
	back, ok := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.True(t, ok)
	assert.Equal(t, Requested, back.State, "a disestablished relay is requested again, not abandoned")

	// An established relay needs nothing: it is already measurable.
	relayHI.relayState.UpdateRelayForByIpState(peerAddr, Established)
	cm.askForRelay(peer, relayAddr)
	still, _ := relayHI.relayState.QueryRelayForByIp(peerAddr)
	assert.Equal(t, Established, still.State, "an established relay must be left alone")

	// use_relays: false means do not ask at all.
	rm.useRelays.Store(false)
	other := netip.MustParseAddr("10.0.0.55")
	cm.askForRelay(&HostInfo{vpnAddrs: []netip.Addr{other}}, relayAddr)
	_, ok = relayHI.relayState.QueryRelayForByIp(other)
	assert.False(t, ok, "relays turned off means no relay is built")
}

// Test_PathProbe_LogNamesThePathInUse guards the log against the same lie the
// data path already told once: reporting "direct" while a pin sends every packet
// through a relay. describeCarriedPath exists precisely to name the path traffic
// takes, so a pin has to win there as well.
func Test_PathProbe_LogNamesThePathInUse(t *testing.T) {
	relay := netip.MustParseAddr("10.0.0.2")
	hi := probePeer(t, "10.0.0.54", "10.0.0.2")

	assert.Contains(t, describeCarriedPath(hi, ViaSender{}), "direct",
		"without a pin the direct remote is the path in use")

	hi.pinRelay(relay)
	assert.Equal(t, "relay via 10.0.0.2", describeCarriedPath(hi, ViaSender{}),
		"a pin is the path in use, whatever hostinfo.remote still says")

	// A pin whose relay is gone is not a path, and must not be named as one.
	hi.relayState.DeleteRelay(relay)
	assert.Contains(t, describeCarriedPath(hi, ViaSender{}), "direct",
		"a stale pin must not be reported as the path in use")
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
	assert.Equal(t, old, hm.Hosts[peerAddr], "the last one added is primary")

	// The primary moved to a relay after the other tunnel was built, so the
	// tunnel about to be promoted does not know about it yet.
	old.pinRelay(relay)
	cm.swapPrimary(promoted, old)

	assert.Equal(t, relay, promoted.PinnedRelay(),
		"promoting a tunnel must not silently revert a measured path preference")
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
	// Each case gets its own peer: a decision looks back over several rounds now,
	// so sharing one peer would carry history between unrelated scenarios.
	peer := func() *HostInfo { return probePeer(t, "172.1.1.9", "172.1.1.2") }

	// A relay that beats the direct path by more than the margin takes over.
	hi := peer()
	cm.judgePathProbe(hi, round(80*time.Millisecond, 5*time.Millisecond, true, true))
	assert.Equal(t, relay, hi.PinnedRelay(), "the faster path must win")

	// A relay faster by less than the margin does not, or a pair of near-equal
	// paths would swap back and forth on noise.
	hi = peer()
	cm.judgePathProbe(hi, round(20*time.Millisecond, 15*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid(), "a margin-sized win is not a win")

	// The direct path recovering releases the pin.
	hi = peer()
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(5*time.Millisecond, 80*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid(), "traffic must come back off the relay")

	// A direct path that stopped answering is left behind even without a margin.
	hi = peer()
	cm.judgePathProbe(hi, round(0, 80*time.Millisecond, false, true))
	assert.Equal(t, relay, hi.PinnedRelay(), "an unanswering direct path is not a path")

	// Silence from every leg changes nothing: it is not evidence about the path
	// in use, and moving on it would be guessing.
	hi = peer()
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(0, 0, false, false))
	assert.Equal(t, relay, hi.PinnedRelay(), "no replies means no decision")

	// ONE bad round must not move traffic. That is what an unstable link looks
	// like, and acting on every swing is how four peers out of fourteen spent a
	// night moving back and forth while the peers on a healthy link never moved.
	hi = peer()
	for range 3 {
		cm.judgePathProbe(hi, round(8*time.Millisecond, 40*time.Millisecond, true, true))
	}
	assert.False(t, hi.PinnedRelay().IsValid(), "direct is usually better here")
	cm.judgePathProbe(hi, round(90*time.Millisecond, 5*time.Millisecond, true, true))
	assert.False(t, hi.PinnedRelay().IsValid(), "a single swing is not a reason to move traffic")

	// A path that is SILENT this round must not win on what it used to cost.
	// Seen in the field: a peer was moved onto a direct path that had not
	// answered at all, because its median from earlier rounds still looked good.
	hi = peer()
	hi.pinRelay(relay)
	for range 3 {
		cm.judgePathProbe(hi, round(5*time.Millisecond, 40*time.Millisecond, true, true))
	}
	assert.False(t, hi.PinnedRelay().IsValid(), "direct is genuinely better here")
	hi.pinRelay(relay)
	cm.judgePathProbe(hi, round(0, 180*time.Millisecond, false, true))
	assert.Equal(t, relay, hi.PinnedRelay(),
		"a path that answered nothing must not be chosen on its remembered numbers")

	// A difference that PERSISTS does move it.
	for range 3 {
		cm.judgePathProbe(hi, round(90*time.Millisecond, 5*time.Millisecond, true, true))
	}
	assert.Equal(t, relay, hi.PinnedRelay(), "a difference that holds up over rounds is a real one")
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

// Test_PathProbe_CarryDuringARound is for -race: a round finishing on the old
// tunnel while the new one adopts its statistics.
func Test_PathProbe_CarryDuringARound(t *testing.T) {
	prev := probePeer(t, "172.1.1.9", "172.1.1.2")
	round := &pathProbeState{started: time.Now(), legs: []probeLeg{
		{rtt: time.Millisecond, got: true},
		{relay: netip.MustParseAddr("172.1.1.2"), rtt: 2 * time.Millisecond, got: true},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			prev.notePathRound(round)
		}
	}()
	for i := 0; i < 200; i++ {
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
			// Offer the one path through the same entry point the manager uses.
			var legs []probeLeg
			if tc.leg.relay.IsValid() {
				hi.remote.Store(nil)
				legs = hi.startPathProbe(1, now, []netip.Addr{tc.leg.relay}, 1)
			} else {
				legs = hi.startPathProbe(1, now, nil, 1)
			}
			require.Len(t, legs, 1)
			p := hi.probe
			require.True(t, p.measureOnly)
			p.legs[0].rtt, p.legs[0].got = tc.leg.rtt, tc.leg.got

			cm.judgePathProbe(hi, p)

			assert.Equal(t, tc.pinned, hi.PinnedRelay(), "a measure-only round never changes the pin")
			stats := hi.copyPathStats()
			st, ok := stats[pathKey{relay: tc.leg.relay}]
			require.True(t, ok, "the measurement must be filed")
			assert.Equal(t, tc.lossy, st.lossRatio() > 0)
		})
	}
}

func Test_RelayManager_UseMapReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	rm := &relayManager{l: l}

	require.NoError(t, c.LoadString("relay:\n  am_relay: false\n"))
	require.NoError(t, rm.reload(c, true))
	assert.False(t, rm.GetUseMap(), "off without the key")

	require.NoError(t, c.ReloadConfigString("relay:\n  use_map: true\n"))
	require.NoError(t, rm.reload(c, false))
	assert.True(t, rm.GetUseMap(), "a change of only use_map is picked up")

	require.NoError(t, c.ReloadConfigString("relay:\n  use_map: false\n"))
	require.NoError(t, rm.reload(c, false))
	assert.False(t, rm.GetUseMap(), "a reload can turn it off again")
}

// mapProbeFixture builds a connection manager for peer P with relayState
// entry R1 and detours H1..H4 (cheapest first) in the lighthouse's map.
type mapProbeFixture struct {
	cm     *connectionManager
	peer   *HostInfo
	rm     *relayManager
	hm     *HostMap
	hsm    *HandshakeManager
	relays map[string]netip.Addr
}

func newMapProbeFixture(t *testing.T) *mapProbeFixture {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	l := lh.l
	// A handshake starts a lighthouse query in the background; it needs a writer.
	lh.ifce = &mockEncWriter{}
	hm := newHostMap(l)
	rm := &relayManager{l: l, hostmap: hm}
	rm.useRelays.Store(true)
	f := &Interface{hostMap: hm, l: l, relayManager: rm, lightHouse: lh,
		myVpnAddrs: []netip.Addr{netip.MustParseAddr("10.128.0.1")}}
	hsm := NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	hsm.f = f
	f.handshakeManager = hsm

	fx := &mapProbeFixture{rm: rm, hm: hm, hsm: hsm, relays: map[string]netip.Addr{}}
	for i, n := range []string{"R1", "H1", "H2", "H3", "H4"} {
		fx.relays[n] = netip.MustParseAddr("10.128.1." + string(rune('1'+i)))
	}
	p := netip.MustParseAddr("10.128.2.1")
	fx.peer = &HostInfo{vpnAddrs: []netip.Addr{p}}
	fx.peer.relayState.InsertRelayTo(fx.relays["R1"])

	var ds []detour
	for _, n := range []string{"H1", "H2", "H3", "H4"} {
		ds = append(ds, detour{Target: p, Relay: fx.relays[n]})
	}
	lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{p: ds}})
	fx.cm = &connectionManager{l: l, intf: f, hostMap: hm}
	return fx
}

// tunnel gives us an established tunnel to relay name; established also makes
// that relay carry the peer.
func (fx *mapProbeFixture) tunnel(name string, established bool) {
	h := &HostInfo{
		vpnAddrs:     []netip.Addr{fx.relays[name]},
		localIndexId: uint32(len(fx.hm.Hosts) + 1),
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	if established {
		h.relayState.relayForByAddr[fx.peer.vpnAddrs[0]] = &Relay{State: Established, PeerAddr: fx.peer.vpnAddrs[0]}
	}
	fx.hm.Hosts[fx.relays[name]] = h
}

func Test_ProbeCandidates_Map(t *testing.T) {
	tests := []struct {
		name        string
		useMap      bool
		noLH        bool
		h1IsR1      bool
		established []string
		noTunnel    []string // relays with no tunnel at all
		want        []string
		handshook   []string
	}{
		{name: "off", established: []string{"R1", "H1"}, want: []string{"R1"}},
		{name: "on", useMap: true, established: []string{"R1", "H1", "H2", "H3"}, want: []string{"R1", "H1", "H2", "H3"}},
		{name: "on, only R1 carries", useMap: true, established: []string{"R1"}, want: []string{"R1"}},
		{name: "H1 is R1", useMap: true, h1IsR1: true, established: []string{"R1", "H2"}, want: []string{"R1", "H2"}},
		{name: "no tunnel to H1", useMap: true, established: []string{"R1", "H2"}, noTunnel: []string{"H1"}, want: []string{"R1", "H2"}, handshook: []string{"H1"}},
		{name: "no lighthouse", useMap: true, noLH: true, established: []string{"R1", "H1"}, want: []string{"R1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx := newMapProbeFixture(t)
			fx.rm.useMap.Store(tc.useMap)
			if tc.h1IsR1 {
				fx.relays["H1"] = fx.relays["R1"]
				p := fx.peer.vpnAddrs[0]
				fx.cm.intf.lightHouse.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{p: {
					{Target: p, Relay: fx.relays["R1"]}, {Target: p, Relay: fx.relays["H2"]}}}})
			}
			for _, n := range []string{"R1", "H1", "H2", "H3", "H4"} {
				if slices.Contains(tc.noTunnel, n) || (tc.h1IsR1 && n == "H1") {
					continue
				}
				fx.tunnel(n, slices.Contains(tc.established, n))
			}
			if tc.noLH {
				fx.cm.intf.lightHouse = nil
			}

			got := fx.cm.probeCandidates(fx.peer, lmT0)
			var want []netip.Addr
			for _, n := range tc.want {
				want = append(want, fx.relays[n])
			}
			assert.Equal(t, want, got)

			for _, n := range tc.handshook {
				assert.Contains(t, fx.hsm.vpnIps, fx.relays[n], "a handshake to %s must be started", n)
			}
			if len(tc.handshook) == 0 {
				assert.Empty(t, fx.hsm.vpnIps)
			}
		})
	}
}

func Test_MapWarrants(t *testing.T) {
	x, y := netip.MustParseAddr("10.128.1.1"), netip.MustParseAddr("10.128.1.2")
	none := netip.Addr{}
	tests := []struct {
		name     string
		seen     netip.Addr
		seenCost uint32
		o        mapObs
		warrants bool
	}{
		{"not pinned", none, 0, mapObs{cost: 20000, listed: true, any: true}, false},
		{"same", x, 20000, mapObs{pinned: x, cost: 20000, listed: true, any: true}, false},
		{"just under double", x, 20000, mapObs{pinned: x, cost: 39000, listed: true, any: true}, false},
		{"double", x, 20000, mapObs{pinned: x, cost: 40000, listed: true, any: true}, true},
		{"vanished", x, 20000, mapObs{pinned: x, any: true}, true},
		{"no detours at all", x, 20000, mapObs{pinned: x}, false},
		{"baseline for another relay", y, 20000, mapObs{pinned: x, cost: 90000, listed: true, any: true}, false},
		{"first observation", none, 0, mapObs{pinned: x, cost: 20000, listed: true, any: true}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.warrants, mapWarrants(tc.seen, tc.seenCost, tc.o))
		})
	}
}

func Test_HostInfo_NoteMap(t *testing.T) {
	x := netip.MustParseAddr("10.128.1.1")
	hi := probePeer(t, "10.128.2.1")
	at := func(s int) time.Time { return lmT0.Add(time.Duration(s) * time.Second) }
	obs := func(cost uint32, listed bool) mapObs {
		return mapObs{pinned: x, cost: cost, listed: listed, any: true}
	}
	hi.lastProbeAt = at(0)

	assert.False(t, hi.noteMap(obs(20000, true), at(0)), "baseline only")
	assert.True(t, hi.noteMap(obs(0, false), at(1)), "relay vanished")
	assert.True(t, hi.lastProbeAt.IsZero(), "the probe is due")
	assert.False(t, hi.noteMap(obs(0, false), at(11)), "same change is not warned twice")
	assert.False(t, hi.noteMap(obs(20000, true), at(13)), "back, new baseline")
	assert.False(t, hi.noteMap(obs(45000, true), at(18)), "doubled but within 30s")
	assert.False(t, hi.noteMap(obs(46000, true), at(25)), "baseline moved to 45ms")
	assert.True(t, hi.noteMap(obs(92000, true), at(49)), "doubled again after the limit")
}

func Test_MaybePathProbe_EarlyWarning(t *testing.T) {
	fx := newMapProbeFixture(t)
	fx.rm.useMap.Store(true)
	fx.cm.pathProbeInterval.Store(int64(2 * time.Minute))
	lh := fx.cm.intf.lightHouse
	b, x, y := netip.MustParseAddr(nmB), netip.MustParseAddr(nmX), netip.MustParseAddr(nmC)
	self := lh.selfAddr()

	fx.peer.vpnAddrs = []netip.Addr{b}
	fx.peer.ConnectionState = &ConnectionState{}
	r := netip.MustParseAddrPort("10.1.1.5:4242")
	fx.peer.remote.Store(&remoteVia{addr: r})
	fx.peer.pinRelay(x)

	// Our copy of the map: B is reachable through Y only; the X-B link is gone.
	lh.nodeMap.apply(self, 1, 0, []*LinkEntry{linkEntry(nmC, "", 1000, 0)}, lmT0)
	lh.nodeMap.apply(y, 1, linkFlagAmRelay,
		[]*LinkEntry{linkEntry(self.String(), "", 1000, 0), linkEntry(nmB, "", 1000, 0)}, lmT0)
	lh.nodeMap.apply(b, 1, 0, []*LinkEntry{linkEntry(nmC, "", 1000, 0)}, lmT0)

	// Baseline from an earlier look, when X was a detour for B.
	fx.peer.noteMap(mapObs{pinned: x, cost: 20000, listed: true, any: true}, lmT0)
	now := lmT0.Add(10 * time.Second) // the detour cache is older than 5s
	fx.peer.lastProbeAt = now.Add(-10 * time.Second)

	fx.cm.maybePathProbe(fx.peer, make([]byte, 2048), make([]byte, 2048), now, false)
	require.NotNil(t, fx.peer.probe, "a round was opened in the same pass")
	assert.Equal(t, now, fx.peer.mapWarnAt)
}

func TestStartPathProbeUplinks(t *testing.T) {
	now := time.Now()
	hi := probePeer(t, "172.1.1.9")
	legs := hi.startPathProbe(1, now, nil, 2)
	require.Len(t, legs, 2, "two uplinks and no relay are two direct paths")
	assert.Equal(t, probeLeg{uplink: 0}, legs[0])
	assert.Equal(t, probeLeg{uplink: 1}, legs[1])
	assert.False(t, hi.probe.measureOnly, "two channels are a choice")

	hi.probe.legs[0].rtt, hi.probe.legs[0].got = 12300*time.Microsecond, true
	assert.Equal(t, "direct@0=12.3ms direct@1=no reply", hi.probe.describe())

	// Without uplinks the round is what it always was: one measure-only leg.
	single := probePeer(t, "172.1.1.9")
	legs = single.startPathProbe(2, now, nil, 1)
	require.Len(t, legs, 1)
	assert.True(t, single.probe.measureOnly)
	single.probe.legs[0].rtt, single.probe.legs[0].got = 12300*time.Microsecond, true
	assert.Equal(t, "direct=12.3ms", single.probe.describe())

	// A count of zero (no listen.uplinks) is the same as one.
	assert.Len(t, probePeer(t, "172.1.1.9").startPathProbe(3, now, nil, 0), 1)
}

func TestPathProbeLegMatchesUplink(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	p := &pathProbeState{legs: []probeLeg{
		{uplink: 0, rtt: time.Millisecond, got: true},
		{uplink: 1, rtt: 2 * time.Millisecond, got: true},
		{relay: relay, chainNext: netip.MustParseAddr("172.1.1.3"), got: true},
	}}
	l, ok := p.leg(pathKey{uplink: 1})
	require.True(t, ok)
	assert.Equal(t, 2*time.Millisecond, l.rtt)
	assert.True(t, p.carries(pathKey{relay: relay}), "a relay key finds a chain through that relay, as before")
	assert.False(t, p.carries(pathKey{uplink: 2}))
}

// Test_ConnectionManager_JudgePathProbeUplink: an uplink is chosen like a
// relay, against the path in use and by the same margin (Р23). The relay leg
// in these rounds is always slow, so it only keeps them honest.
func Test_ConnectionManager_JudgePathProbeUplink(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	ms := time.Millisecond
	tests := []struct {
		name       string
		pinned     netip.Addr
		up0, up1   time.Duration // 0 means no reply
		wantUplink uint8
		wantPin    netip.Addr
		wantReason string
	}{
		{"uplink 1 faster by more than the margin", netip.Addr{}, 40 * ms, 5 * ms, 1, netip.Addr{}, "faster by more than the margin"},
		{"uplink 1 faster by less than the margin", netip.Addr{}, 12 * ms, 5 * ms, 0, netip.Addr{}, ""},
		{"uplink in use stopped answering", netip.Addr{}, 0, 30 * ms, 1, netip.Addr{}, "path in use stopped answering"},
		{"pinned relay gives way to uplink 1", relay, 90 * ms, 5 * ms, 1, netip.Addr{}, "faster by more than the margin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			cm := &connectionManager{l: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
			cm.pathProbeMargin.Store(int64(10 * ms))
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			hi.pinRelay(tt.pinned)
			p := &pathProbeState{round: 1, started: time.Now(), legs: []probeLeg{
				{uplink: 0, rtt: tt.up0, got: tt.up0 > 0},
				{uplink: 1, rtt: tt.up1, got: tt.up1 > 0},
				{relay: relay, rtt: 60 * ms, got: true},
			}}

			cm.judgePathProbe(hi, p)

			addr, up := hi.GetRemoteVia()
			assert.Equal(t, netip.MustParseAddrPort("10.1.1.5:4242"), addr, "the address does not move")
			assert.Equal(t, tt.wantUplink, up)
			assert.Equal(t, tt.wantPin, hi.PinnedRelay())
			if tt.wantReason == "" {
				assert.NotContains(t, logs.String(), "Path probe moved the peer")
				return
			}
			assert.Contains(t, logs.String(), "Path probe moved the peer to another uplink")
			assert.Contains(t, logs.String(), `reason="`+tt.wantReason+`"`)
		})
	}
}

// Test_PathProbe_CarryPathPreferenceUplink: a rehandshake keeps the uplink the
// new handshake settled on; the old tunnel's uplink may be the one that died.
func Test_PathProbe_CarryPathPreferenceUplink(t *testing.T) {
	addr := netip.MustParseAddrPort("10.1.1.5:4242")
	for _, tt := range []struct{ prev, next uint8 }{{1, 0}, {0, 1}} {
		prev := probePeer(t, "172.1.1.9", "172.1.1.2")
		next := probePeer(t, "172.1.1.9", "172.1.1.2")
		prev.remote.Store(&remoteVia{addr: addr, uplink: tt.prev})
		next.remote.Store(&remoteVia{addr: addr, uplink: tt.next})

		carryPathPreference(prev, next)

		_, up := next.GetRemoteVia()
		assert.Equal(t, tt.next, up, "prev on uplink %d", tt.prev)
	}
}
