package nebula

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	caSelf   = netip.MustParseAddr("10.128.0.1")
	caR1     = netip.MustParseAddr("10.128.1.1")
	caR2     = netip.MustParseAddr("10.128.1.2")
	caTarget = netip.MustParseAddr("10.128.2.1")
)

func TestChainDue(t *testing.T) {
	remote := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:4242")}
	relay := []netip.Addr{caR1}
	tests := []struct {
		name    string
		counter int
		remotes []netip.AddrPort
		relays  []netip.Addr
		want    bool
	}{
		{"first attempt, paths exist", 1, remote, relay, false},
		{"fourth attempt", 4, remote, relay, false},
		{"fifth attempt", chainAfterAttempts, remote, relay, true},
		{"first attempt, nothing else to try", 1, nil, nil, true},
		{"no remotes but a relay", 1, nil, relay, false},
		{"no relays but a remote", 1, remote, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hh := &HandshakeHostInfo{counter: int64(tc.counter), lastRemotes: tc.remotes}
			assert.Equal(t, tc.want, chainDue(hh, tc.relays))
		})
	}
}

// chainEnv is a node A that wants to reach caTarget through caR1 and caR2.
type chainEnv struct {
	rm         *relayManager
	f          *Interface
	hm         *HostMap
	r1         *HostInfo
	target     *HostInfo
	hh         *HandshakeHostInfo
	sent       []sentControl
	handshakes []netip.Addr
}

func newChainEnv(t *testing.T) *chainEnv {
	t.Helper()
	e := &chainEnv{}
	l := test.NewLogger()
	e.hm = newHostMap(l)
	e.r1 = newChainTestHost(caR1.String())
	e.r1.localIndexId = 10
	ap := netip.MustParseAddrPort("192.0.2.1:4242")
	e.r1.remote.Store(&remoteVia{addr: ap})
	e.hm.Hosts[caR1] = e.r1
	e.hm.Indexes[10] = e.r1

	table := new(bart.Lite)
	table.Insert(netip.PrefixFrom(caSelf, caSelf.BitLen()))
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	e.f = &Interface{hostMap: e.hm, myVpnAddrsTable: table, myVpnAddrs: []netip.Addr{caSelf}, l: l, lightHouse: lh}
	e.rm = &relayManager{l: l, hostmap: e.hm}
	e.rm.useRelays.Store(true)
	e.rm.useChains.Store(true)
	e.rm.sendControl = func(_ *Interface, hi *HostInfo, msg []byte) {
		var m NebulaControl
		require.NoError(t, m.Unmarshal(msg))
		e.sent = append(e.sent, sentControl{to: hi.vpnAddrs[0], msg: m})
	}
	e.rm.startHandshake = func(_ *Interface, addr netip.Addr) { e.handshakes = append(e.handshakes, addr) }

	e.target = newChainTestHost(caTarget.String())
	e.hh = &HandshakeHostInfo{hostinfo: e.target, counter: chainAfterAttempts}
	e.setChains(detour{Target: caTarget, Relay: caR1, Chain: caR2})
	return e
}

// setChains replaces the hand-written chains the lighthouse knows.
func (e *chainEnv) setChains(ds ...detour) {
	m := map[netip.Addr][]detour{caTarget: ds}
	e.f.lightHouse.pinnedChains.Store(&m)
}

func TestStartChainsSkips(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(e *chainEnv)
		wantSent  int
		wantShake []netip.Addr
	}{
		{"orders the chain", func(e *chainEnv) {}, 1, nil},
		{"use_chains off", func(e *chainEnv) { e.rm.useChains.Store(false) }, 0, nil},
		{"use_relays off", func(e *chainEnv) { e.rm.useRelays.Store(false) }, 0, nil},
		{"not due yet", func(e *chainEnv) {
			e.hh.counter = 1
			e.hh.lastRemotes = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:4242")}
		}, 0, nil},
		{"R1 already a one-hop relay of the peer", func(e *chainEnv) { e.target.relayState.InsertRelayTo(caR1) }, 0, nil},
		{"R2 already a one-hop relay of the peer", func(e *chainEnv) { e.target.relayState.InsertRelayTo(caR2) }, 0, nil},
		{"R1 is the target", func(e *chainEnv) {
			e.setChains(detour{Target: caTarget, Relay: caTarget, Chain: caR2})
		}, 0, nil},
		{"R2 is the target", func(e *chainEnv) {
			e.setChains(detour{Target: caTarget, Relay: caR1, Chain: caTarget})
		}, 0, nil},
		{"R2 is me", func(e *chainEnv) {
			e.setChains(detour{Target: caTarget, Relay: caR1, Chain: caSelf})
		}, 0, nil},
		{"a live one-hop relay through R1", func(e *chainEnv) {
			e.r1.relayState.InsertRelay(caTarget, 5, &Relay{Type: TerminalType, State: Established, LocalIndex: 5, PeerAddr: caTarget})
		}, 0, nil},
		{"no tunnel to R1", func(e *chainEnv) { delete(e.hm.Hosts, caR1) }, 0, []netip.Addr{caR1}},
		{"no chains known", func(e *chainEnv) { e.setChains() }, 0, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newChainEnv(t)
			tc.setup(e)
			e.rm.startChains(e.f, caTarget, e.hh, nil, nil, nil)
			require.Len(t, e.sent, tc.wantSent)
			assert.Equal(t, tc.wantShake, e.handshakes)
			if tc.wantSent == 1 {
				assert.Equal(t, caR1, e.sent[0].to)
				assert.Equal(t, caR2, protoAddrToNetAddr(e.sent[0].msg.ChainNext))
				rec, ok := e.r1.relayState.QueryRelayForByIp(caTarget)
				require.True(t, ok)
				assert.Equal(t, caR2, rec.ChainNext, "the order is remembered for the re-send")
			}
		})
	}
}

func TestStartChainsOrdersAtMostTwo(t *testing.T) {
	e := newChainEnv(t)
	r3, r4 := netip.MustParseAddr("10.128.1.3"), netip.MustParseAddr("10.128.1.4")
	e.setChains(
		detour{Target: caTarget, Relay: caR1, Chain: caR2},
		detour{Target: caTarget, Relay: r3, Chain: r4},
		detour{Target: caTarget, Relay: r4, Chain: r3},
	)
	e.rm.startChains(e.f, caTarget, e.hh, nil, nil, nil)
	assert.Equal(t, []netip.Addr{r3}, e.handshakes, "the second chain has no tunnel to its R1 yet")
	assert.Len(t, e.sent, 1, "the third chain is not ordered")
}

// verCert gives a stand-in peer certificate of a chosen version.
type verCert struct {
	cert.Certificate
	v cert.Version
}

func (c verCert) Version() cert.Version { return c.v }

func TestRequestRelayKeepsChainNextWhileInMap(t *testing.T) {
	tests := []struct {
		name     string
		inMap    bool
		wantNext netip.Addr
	}{
		{"detour alive", true, caR2},
		{"detour gone", false, netip.Addr{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newChainEnv(t)
			e.r1.ConnectionState = &ConnectionState{peerCert: &cert.CachedCertificate{Certificate: verCert{v: cert.Version2}}}
			hl := test.NewLogger()
			e.rm.requestChainRelay(e.f, hl, slog.LevelDebug, e.r1, caTarget, caR2)
			require.Len(t, e.sent, 1)
			assert.Equal(t, caR2, protoAddrToNetAddr(e.sent[0].msg.ChainNext))

			if !tc.inMap {
				e.setChains()
			}
			e.rm.requestRelay(e.f, hl, slog.LevelDebug, e.r1, caTarget)
			require.Len(t, e.sent, 2, "the request is sent again")
			assert.Equal(t, e.sent[0].msg.InitiatorRelayIndex, e.sent[1].msg.InitiatorRelayIndex)
			if tc.wantNext.IsValid() {
				require.NotNil(t, e.sent[1].msg.ChainNext)
				assert.Equal(t, tc.wantNext, protoAddrToNetAddr(e.sent[1].msg.ChainNext))
			} else {
				assert.Nil(t, e.sent[1].msg.ChainNext)
			}
			rec, _ := e.r1.relayState.QueryRelayForByIp(caTarget)
			assert.Equal(t, tc.wantNext, rec.ChainNext)
		})
	}
}

func TestRequestChainRelayLeavesLiveOneHop(t *testing.T) {
	e := newChainEnv(t)
	e.r1.relayState.InsertRelay(caTarget, 5, &Relay{Type: TerminalType, State: Established, LocalIndex: 5, PeerAddr: caTarget})
	e.rm.requestChainRelay(e.f, test.NewLogger(), slog.LevelDebug, e.r1, caTarget, caR2)
	assert.Empty(t, e.sent)
	rec, _ := e.r1.relayState.QueryRelayForByIp(caTarget)
	assert.False(t, rec.ChainNext.IsValid())
}

func TestJudgePrefersSingleHop(t *testing.T) {
	cm := &connectionManager{l: test.NewLogger()}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
	single := netip.MustParseAddr("172.1.1.3")
	chainRelay := netip.MustParseAddr("172.1.1.2")
	next := netip.MustParseAddr("172.1.1.4")

	tests := []struct {
		name     string
		legs     []probeLeg
		wantPin  netip.Addr
		wantWant bool
	}{
		{"one-hop beats a faster chain", []probeLeg{
			{relay: single, rtt: 80 * time.Millisecond, got: true},
			{relay: chainRelay, chainNext: next, rtt: 5 * time.Millisecond, got: true},
		}, single, false},
		{"direct beats a faster chain", []probeLeg{
			{rtt: 80 * time.Millisecond, got: true},
			{relay: chainRelay, chainNext: next, rtt: 5 * time.Millisecond, got: true},
		}, netip.Addr{}, false},
		{"only the chain answers", []probeLeg{
			{rtt: 0, got: false},
			{relay: single, got: false},
			{relay: chainRelay, chainNext: next, rtt: 50 * time.Millisecond, got: true},
		}, chainRelay, false},
		{"nothing answers", []probeLeg{
			{got: false}, {relay: single, got: false}, {relay: chainRelay, chainNext: next, got: false},
		}, netip.Addr{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hi := probePeer(t, "172.1.1.9", "172.1.1.2")
			cm.judgePathProbe(hi, &pathProbeState{round: 1, started: time.Now(), legs: tc.legs})
			assert.Equal(t, tc.wantPin, hi.PinnedRelay())
			assert.Equal(t, tc.wantWant, hi.wantChain.Load())
		})
	}
}

func TestJudgeMovesOffChainWhenSingleHopLives(t *testing.T) {
	cm := &connectionManager{l: test.NewLogger()}
	cm.pathProbeMargin.Store(int64(10 * time.Millisecond))
	single := netip.MustParseAddr("172.1.1.3")
	chainRelay := netip.MustParseAddr("172.1.1.2")
	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	hi.pinRelay(chainRelay)
	cm.judgePathProbe(hi, &pathProbeState{round: 1, started: time.Now(), legs: []probeLeg{
		{relay: single, rtt: 40 * time.Millisecond, got: true},
		{relay: chainRelay, chainNext: caR2, rtt: 38 * time.Millisecond, got: true},
	}})
	assert.Equal(t, single, hi.PinnedRelay())
}

func TestPathKeySeparatesChain(t *testing.T) {
	a := probeLeg{relay: caR1}
	b := probeLeg{relay: caR1, chainNext: caR2}
	assert.NotEqual(t, a.key(), b.key())
}

func TestDetourConsumersSkipChains(t *testing.T) {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	x := netip.MustParseAddr("10.128.1.9")
	lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{caTarget: {
		{Target: caTarget, Relay: caR1, Chain: caR2, CostUs: 1},
		{Target: caTarget, Relay: x, CostUs: 5},
	}}})
	assert.Equal(t, []netip.Addr{x}, lh.detourRelays(caTarget, lmT0, 3))
	_, listed, any := lh.detourCost(caTarget, caR1, lmT0)
	assert.False(t, listed)
	assert.True(t, any)
	cost, listed, _ := lh.detourCost(caTarget, x, lmT0)
	assert.True(t, listed)
	assert.EqualValues(t, 5, cost)

	// The hand-written chains stay out of the one-hop consumers too.
	m := map[netip.Addr][]detour{caTarget: {{Target: caTarget, Relay: caR2, Chain: caR1}}}
	lh.pinnedChains.Store(&m)
	assert.Equal(t, []netip.Addr{x}, lh.detourRelays(caTarget, lmT0, 3))
	_, listed, _ = lh.detourCost(caTarget, caR2, lmT0)
	assert.False(t, listed)
}

func Test_LightHouse_ChainDetours(t *testing.T) {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	r3, r4 := netip.MustParseAddr("10.128.1.3"), netip.MustParseAddr("10.128.1.4")
	one := detour{Target: caTarget, Relay: r3, CostUs: 1}
	c1 := detour{Target: caTarget, Relay: caR1, Chain: caR2, CostUs: 10}
	c2 := detour{Target: caTarget, Relay: r3, Chain: r4, CostUs: 20}
	c3 := detour{Target: caTarget, Relay: r4, Chain: r3, CostUs: 30}
	lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{caTarget: {one, c1, c2, c3}}})

	tests := []struct {
		name   string
		target netip.Addr
		max    int
		want   []detour
	}{
		{"only chains, in order", caTarget, 10, []detour{c1, c2, c3}},
		{"bounded by max", caTarget, 2, []detour{c1, c2}},
		{"max zero", caTarget, 0, nil},
		{"negative max", caTarget, -1, nil},
		{"other target", caR1, 3, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, lh.chainDetours(tc.target, lmT0, tc.max))
		})
	}

	t.Run("nil lighthouse", func(t *testing.T) {
		var nilLH *LightHouse
		assert.Nil(t, nilLH.chainDetours(caTarget, lmT0, 3))
	})

	t.Run("hand-written chain, no duplicate", func(t *testing.T) {
		m := map[netip.Addr][]detour{caTarget: {
			{Target: caTarget, Relay: caR1, Chain: caR2}, // same pair as c1
			{Target: caTarget, Relay: caR2, Chain: caR1},
		}}
		lh.pinnedChains.Store(&m)
		got := lh.chainDetours(caTarget, lmT0, 10)
		assert.Equal(t, []detour{c1, c2, c3, {Target: caTarget, Relay: caR2, Chain: caR1}}, got)
	})

	t.Run("hand-written chain only", func(t *testing.T) {
		lh2, _, _ := syncLighthouse(t, false, nodeHosts)
		m := map[netip.Addr][]detour{caTarget: {{Target: caTarget, Relay: caR1, Chain: caR2}}}
		lh2.pinnedChains.Store(&m)
		assert.Equal(t, []detour{{Target: caTarget, Relay: caR1, Chain: caR2}}, lh2.chainDetours(caTarget, lmT0, 2))
	})
}

func TestProbeCandidatesChains(t *testing.T) {
	tests := []struct {
		name        string
		want        bool
		useChains   bool
		established bool
		wantLegs    int
		wantSent    int
	}{
		{"not wanted", false, true, true, 0, 0},
		{"use_chains off", true, false, true, 0, 0},
		{"wanted, chain established", true, true, true, 1, 0},
		{"wanted, chain not yet", true, true, false, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newChainEnv(t)
			var sent int
			e.rm.sendControl = func(*Interface, *HostInfo, []byte) { sent++ }
			e.rm.useChains.Store(tc.useChains)
			e.f.relayManager = e.rm
			e.target.vpnAddrs = []netip.Addr{caTarget}
			e.target.wantChain.Store(tc.want)
			if tc.established {
				e.r1.relayState.InsertRelay(caTarget, 5, &Relay{Type: TerminalType, State: Established, LocalIndex: 5, PeerAddr: caTarget, ChainNext: caR2})
			}
			cm := &connectionManager{l: e.f.l, intf: e.f, hostMap: e.hm}
			got := cm.probeCandidates(e.target, lmT0)
			assert.Len(t, got, tc.wantLegs)
			assert.Equal(t, tc.wantSent, sent)
			if tc.wantLegs == 1 {
				assert.Equal(t, map[netip.Addr]netip.Addr{caR1: caR2}, cm.chainLegs(e.target, got))
			}
		})
	}
}

// Test_LightHouse_ChainDetoursDeduplicatesFirstHop verifies that chainDetours
// never returns two chains sharing the same first hop Relay, so endpoint A does
// not overwrite its own ChainNext slot in one tick.
func Test_LightHouse_ChainDetoursDeduplicatesFirstHop(t *testing.T) {
	lh, _, _ := syncLighthouse(t, false, nodeHosts)
	r3, r4 := netip.MustParseAddr("10.128.1.3"), netip.MustParseAddr("10.128.1.4")
	c1 := detour{Target: caTarget, Relay: caR1, Chain: caR2, CostUs: 10}
	c2 := detour{Target: caTarget, Relay: caR1, Chain: r3, CostUs: 15}
	c3 := detour{Target: caTarget, Relay: r3, Chain: r4, CostUs: 20}
	lh.detours.Store(&detourSnap{at: lmT0, by: map[netip.Addr][]detour{caTarget: {c1, c2, c3}}})

	got := lh.chainDetours(caTarget, lmT0, maxChainsPerTarget)
	assert.Equal(t, []detour{c1, c3}, got, "second chain sharing caR1 is skipped in favor of distinct R1")
}
