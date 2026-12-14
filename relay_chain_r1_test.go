package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sentControl struct {
	to  netip.Addr
	msg NebulaControl
}

// r1Env is the middle of a chain as R1 sees it: a tunnel to A, a tunnel to R2
// and a way to read what R1 sent.
type r1Env struct {
	rm         *relayManager
	f          *Interface
	hm         *HostMap
	a, r2, b   *HostInfo
	self       netip.Addr
	sent       []sentControl
	handshakes []netip.Addr
	log        *bytes.Buffer
}

func newR1Env(t *testing.T, a, r2, b, self string) *r1Env {
	t.Helper()
	e := &r1Env{log: &bytes.Buffer{}, self: netip.MustParseAddr(self)}
	l := test.NewLoggerWithOutputAndLevel(e.log, slog.LevelDebug)
	e.hm = newHostMap(l)
	e.a, e.r2 = newChainTestHost(a), newChainTestHost(r2)
	e.b = newChainTestHost(b)
	for i, hi := range []*HostInfo{e.a, e.r2} {
		hi.localIndexId = uint32(100 + i)
		e.hm.Hosts[hi.vpnAddrs[0]] = hi
		e.hm.Indexes[hi.localIndexId] = hi
		ap := netip.MustParseAddrPort("192.0.2." + string(rune('1'+i)) + ":4242")
		hi.remote.Store(&remoteVia{addr: ap})
	}
	table := new(bart.Lite)
	table.Insert(netip.PrefixFrom(e.self, e.self.BitLen()))
	e.f = &Interface{hostMap: e.hm, myVpnAddrsTable: table, myVpnAddrs: []netip.Addr{e.self}, l: l}
	e.rm = &relayManager{l: l, hostmap: e.hm}
	e.rm.amRelay.Store(true)
	peers := map[netip.Addr]struct{}{e.r2.vpnAddrs[0]: {}}
	e.rm.chainPeers.Store(&peers)
	e.rm.sendControl = func(_ *Interface, hi *HostInfo, msg []byte) {
		var m NebulaControl
		require.NoError(t, m.Unmarshal(msg))
		e.sent = append(e.sent, sentControl{to: hi.vpnAddrs[0], msg: m})
	}
	e.rm.startHandshake = func(_ *Interface, addr netip.Addr) { e.handshakes = append(e.handshakes, addr) }
	return e
}

func defaultR1Env(t *testing.T) *r1Env {
	return newR1Env(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9")
}

func (e *r1Env) request(v cert.Version, idx uint32, next netip.Addr, transits uint32) {
	m := &NebulaControl{
		Type:                NebulaControl_CreateRelayRequest,
		InitiatorRelayIndex: idx,
		ChainNext:           netAddrToProtoAddr(next),
		Transits:            transits,
	}
	from, to := e.a.vpnAddrs[0], e.b.vpnAddrs[0]
	e.rm.handleChainRequest(v, e.a, e.f, m, from, to)
}

func (e *r1Env) key() chainKey { return chainKey{from: e.a.vpnAddrs[0], to: e.b.vpnAddrs[0]} }

// untouched fails the test if the request left any record or message.
func (e *r1Env) untouched(t *testing.T) {
	t.Helper()
	assert.Empty(t, e.sent, "nothing may be sent")
	assert.Empty(t, e.a.relayState.CopyAllRelayFor(), "no half toward the source")
	assert.Empty(t, e.r2.relayState.CopyAllRelayFor(), "no link toward the next relay")
	assert.Empty(t, e.hm.Relays)
}

func TestHandleChainRequestBuilds(t *testing.T) {
	e := defaultR1Env(t)
	e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)

	half, ok := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	require.True(t, ok, "half on the tunnel to A, under B")
	link, ok := e.r2.relayState.QueryChainRelay(e.key())
	require.True(t, ok, "link on the tunnel to R2, under (A, B)")

	assert.Equal(t, ForwardingType, half.Type)
	assert.Equal(t, PeerRequested, half.State)
	assert.Equal(t, uint32(4001), half.RemoteIndex)
	assert.Equal(t, e.key(), half.Chain)
	assert.False(t, half.ChainLink)
	assert.Equal(t, Requested, link.State)
	assert.True(t, link.ChainLink)
	assert.Equal(t, e.a.vpnAddrs[0], link.PeerAddr, "R2's answer goes back toward A")
	_, inAddr := e.r2.relayState.QueryForwardingByIp(e.a.vpnAddrs[0])
	assert.False(t, inAddr, "the link must not shadow an address entry")

	assert.True(t, half.HasPair && link.HasPair)
	assert.Equal(t, link.LocalIndex, half.PairIdx)
	assert.Equal(t, half.LocalIndex, link.PairIdx)

	require.Len(t, e.sent, 1)
	got := e.sent[0]
	assert.Equal(t, e.r2.vpnAddrs[0], got.to)
	assert.Equal(t, NebulaControl_CreateRelayRequest, got.msg.Type)
	assert.Equal(t, uint32(1), got.msg.Transits)
	assert.Nil(t, got.msg.ChainNext)
	assert.Equal(t, link.LocalIndex, got.msg.InitiatorRelayIndex)
	assert.Equal(t, e.a.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayFromAddr))
	assert.Equal(t, e.b.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayToAddr))
}

func TestHandleChainRequestV1(t *testing.T) {
	e := defaultR1Env(t)
	e.request(cert.Version1, 4001, e.r2.vpnAddrs[0], 0)
	require.Len(t, e.sent, 1)
	m := e.sent[0].msg
	assert.Nil(t, m.RelayFromAddr, "v1 uses the Old fields only")
	assert.Equal(t, uint32(0x0a000001), m.OldRelayFromAddr)
	assert.Equal(t, uint32(0x0a000003), m.OldRelayToAddr)
	assert.Equal(t, uint32(1), m.Transits)
}

func TestHandleChainRequestRefused(t *testing.T) {
	tests := []struct {
		name string
		prep func(e *r1Env)
		next func(e *r1Env) netip.Addr
		v    cert.Version
	}{
		{"not a relay", func(e *r1Env) { e.rm.amRelay.Store(false) }, nil, cert.Version2},
		{"next is not a chain peer", func(e *r1Env) { e.rm.chainPeers.Store(&map[netip.Addr]struct{}{}) }, nil, cert.Version2},
		{"next is the target", nil, func(e *r1Env) netip.Addr { return e.b.vpnAddrs[0] }, cert.Version2},
		{"next is the source", nil, func(e *r1Env) netip.Addr { return e.a.vpnAddrs[0] }, cert.Version2},
		{"next is me", func(e *r1Env) {
			p := map[netip.Addr]struct{}{e.self: {}}
			e.rm.chainPeers.Store(&p)
		}, func(e *r1Env) netip.Addr { return e.self }, cert.Version2},
		{"next is invalid", nil, func(e *r1Env) netip.Addr { return netip.IPv6Unspecified() }, cert.Version2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := defaultR1Env(t)
			next := e.r2.vpnAddrs[0]
			if tc.next != nil {
				next = tc.next(e)
			}
			if tc.prep != nil {
				tc.prep(e)
			}
			e.request(tc.v, 4001, next, 0)
			e.untouched(t)
			assert.Empty(t, e.handshakes)
		})
	}

	t.Run("source is not the sender", func(t *testing.T) {
		e := defaultR1Env(t)
		m := &NebulaControl{InitiatorRelayIndex: 4001, ChainNext: netAddrToProtoAddr(e.r2.vpnAddrs[0])}
		e.rm.handleChainRequest(cert.Version2, e.a, e.f, m, netip.MustParseAddr("10.0.0.77"), e.b.vpnAddrs[0])
		e.untouched(t)
	})

	t.Run("request that already crossed a transit", func(t *testing.T) {
		e := defaultR1Env(t)
		e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 1)
		e.untouched(t)
	})

	t.Run("v1 with an ipv6 address", func(t *testing.T) {
		e := newR1Env(t, "fd00::1", "fd00::2", "fd00::3", "fd00::9")
		e.request(cert.Version1, 4001, e.r2.vpnAddrs[0], 0)
		e.untouched(t)
	})
}

func TestHandleChainRequestNoTunnelToNext(t *testing.T) {
	tests := []struct {
		name string
		prep func(e *r1Env)
	}{
		{"no hostinfo", func(e *r1Env) {
			delete(e.hm.Hosts, e.r2.vpnAddrs[0])
			delete(e.hm.Indexes, e.r2.localIndexId)
		}},
		{"no direct remote", func(e *r1Env) { e.r2.remote.Store(&remoteVia{}) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := defaultR1Env(t)
			tc.prep(e)
			e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
			assert.Equal(t, []netip.Addr{e.r2.vpnAddrs[0]}, e.handshakes)
			e.untouched(t)
		})
	}
}

func TestHandleChainRequestRepeat(t *testing.T) {
	e := defaultR1Env(t)
	e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
	half, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	link, _ := e.r2.relayState.QueryChainRelay(e.key())
	e.r2.relayState.CompleteRelayByIdx(link.LocalIndex, 555)

	e.request(cert.Version2, 4002, e.r2.vpnAddrs[0], 0)

	half2, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	link2, _ := e.r2.relayState.QueryChainRelay(e.key())
	assert.Equal(t, half.LocalIndex, half2.LocalIndex, "same half")
	assert.Equal(t, link.LocalIndex, link2.LocalIndex, "same link")
	assert.Equal(t, uint32(4002), half2.RemoteIndex, "the index of the repeat wins")
	assert.Equal(t, Requested, link2.State, "the link waits for a new answer")
	assert.Len(t, e.a.relayState.CopyAllRelayFor(), 1)
	assert.Len(t, e.r2.relayState.CopyAllRelayFor(), 1)
	require.Len(t, e.sent, 2, "a new request goes to R2")
	assert.Equal(t, link.LocalIndex, e.sent[1].msg.InitiatorRelayIndex)
}

// addSingleHop files a plain one-hop transit from A to B through me: a half
// on A's tunnel under B and a half on B's tunnel under A, paired.
func (e *r1Env) addSingleHop(state int) (idxA, idxB uint32) {
	e.b.localIndexId = 102
	e.hm.Hosts[e.b.vpnAddrs[0]] = e.b
	e.hm.Indexes[e.b.localIndexId] = e.b
	var err error
	idxA, err = AddRelay(e.rm.l, e.a, e.hm, e.b.vpnAddrs[0], new(uint32), ForwardingType, state)
	if err != nil {
		panic(err)
	}
	idxB, err = AddRelay(e.rm.l, e.b, e.hm, e.a.vpnAddrs[0], nil, ForwardingType, state)
	if err != nil {
		panic(err)
	}
	e.hm.PairRelays(e.a, idxA, e.b, idxB)
	return idxA, idxB
}

func TestHandleChainRequestSingleHopSlot(t *testing.T) {
	t.Run("live single hop refuses the chain", func(t *testing.T) {
		e := defaultR1Env(t)
		idxA, idxB := e.addSingleHop(Established)
		e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
		assert.Empty(t, e.sent)
		_, ok := e.r2.relayState.QueryChainRelay(e.key())
		assert.False(t, ok)
		half, ok := e.a.relayState.QueryRelayForByIdx(idxA)
		require.True(t, ok, "the live relay stays")
		assert.False(t, half.InChain())
		_, ok = e.b.relayState.QueryRelayForByIdx(idxB)
		assert.True(t, ok)
	})

	t.Run("dead single hop is replaced with its pair", func(t *testing.T) {
		e := defaultR1Env(t)
		idxA, idxB := e.addSingleHop(Disestablished)
		e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)

		_, ok := e.b.relayState.QueryRelayForByIdx(idxB)
		assert.False(t, ok, "the other half of the old pair is gone")
		assert.NotContains(t, e.hm.Relays, idxB)
		half, ok := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
		require.True(t, ok)
		assert.NotEqual(t, idxA, half.LocalIndex)
		assert.Equal(t, e.key(), half.Chain)
		require.Len(t, e.sent, 1)
		assert.Equal(t, uint32(1), e.sent[0].msg.Transits)
	})

	t.Run("a slot of another chain is refused", func(t *testing.T) {
		e := defaultR1Env(t)
		idx, err := AddRelay(e.rm.l, e.a, e.hm, e.b.vpnAddrs[0], new(uint32), ForwardingType, PeerRequested)
		require.NoError(t, err)
		e.a.relayState.SetChain(idx, e.key())
		e.request(cert.Version2, 4001, netip.MustParseAddr("10.0.0.4"), 0)
		assert.Empty(t, e.sent)
	})
}

func TestHandleChainRequestTerminalSlot(t *testing.T) {
	tests := []struct {
		name       string
		remote     bool
		wantChain  bool
		wantNoSend bool
	}{
		{"sender reached directly", true, true, false},
		{"sender reached through relays", false, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := defaultR1Env(t)
			idx, err := AddRelay(e.rm.l, e.a, e.hm, e.b.vpnAddrs[0], new(uint32), TerminalType, Established)
			require.NoError(t, err)
			if !tc.remote {
				e.a.remote.Store(&remoteVia{})
			}
			e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)

			term, ok := e.a.relayState.QueryRelayForByIp(e.b.vpnAddrs[0])
			require.True(t, ok, "the terminal relay always stays untouched")
			assert.Equal(t, idx, term.LocalIndex)
			fwd, hasFwd := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
			assert.Equal(t, tc.wantChain, hasFwd && fwd.InChain())
			assert.Equal(t, tc.wantNoSend, len(e.sent) == 0)
		})
	}
}

func TestChainResponseReachesSource(t *testing.T) {
	e := defaultR1Env(t)
	e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
	half, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	link, _ := e.r2.relayState.QueryChainRelay(e.key())

	// R2 answers; it names the endpoints as it knows them, which is not what A asked for.
	resp := &NebulaControl{
		Type:                NebulaControl_CreateRelayResponse,
		InitiatorRelayIndex: link.LocalIndex,
		ResponderRelayIndex: 777,
		RelayFromAddr:       netAddrToProtoAddr(e.self),
		RelayToAddr:         netAddrToProtoAddr(e.b.vpnAddrs[0]),
	}
	e.rm.handleCreateRelayResponse(cert.Version2, e.r2, e.f, resp)

	require.Len(t, e.sent, 2)
	got := e.sent[1]
	assert.Equal(t, e.a.vpnAddrs[0], got.to)
	assert.Equal(t, NebulaControl_CreateRelayResponse, got.msg.Type)
	assert.Equal(t, half.LocalIndex, got.msg.ResponderRelayIndex)
	assert.Equal(t, uint32(4001), got.msg.InitiatorRelayIndex)
	assert.Equal(t, e.a.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayFromAddr))
	assert.Equal(t, e.b.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayToAddr))

	link2, _ := e.r2.relayState.QueryChainRelay(e.key())
	assert.Equal(t, Established, link2.State)
	assert.Equal(t, uint32(777), link2.RemoteIndex)
	half2, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	assert.Equal(t, Established, half2.State)
}

func TestResponseAddrs(t *testing.T) {
	peer := newChainTestHost("10.0.0.1")
	m := &NebulaControl{RelayToAddr: netAddrToProtoAddr(netip.MustParseAddr("10.0.0.5"))}
	tests := []struct {
		name         string
		half         *Relay
		wantF, wantT string
	}{
		{"plain relay", &Relay{}, "10.0.0.1", "10.0.0.5"},
		{"chain half", &Relay{Chain: ck("10.0.0.1", "10.0.0.3")}, "10.0.0.1", "10.0.0.3"},
		{"chain half of another source", &Relay{Chain: ck("10.0.0.7", "10.0.0.3")}, "10.0.0.7", "10.0.0.3"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, to := responseAddrs(peer, tc.half, m)
			assert.Equal(t, tc.wantF, f.String())
			assert.Equal(t, tc.wantT, to.String())
		})
	}
}

func TestChainLogLimiter(t *testing.T) {
	var lim chainLogLimiter
	k1, k2 := ck("10.0.0.1", "10.0.0.2"), ck("10.0.0.1", "10.0.0.3")
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	ok, sk := lim.allow(k1, t0)
	assert.True(t, ok)
	assert.Zero(t, sk)
	for i := range 3 {
		ok, _ = lim.allow(k1, t0.Add(time.Duration(i+1)*10*time.Second))
		assert.False(t, ok, "within a minute")
	}
	ok, _ = lim.allow(k2, t0.Add(time.Second))
	assert.True(t, ok, "another pair has its own budget")
	ok, sk = lim.allow(k1, t0.Add(chainLogEvery))
	assert.True(t, ok)
	assert.Equal(t, 3, sk, "the held-back lines are counted")
	ok, _ = lim.allow(k1, t0.Add(chainLogEvery+time.Second))
	assert.False(t, ok)
}

func TestChainLogLimiterBounded(t *testing.T) {
	var lim chainLogLimiter
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for i := range 3 * chainLogMax {
		k := chainKey{from: netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), to: netip.MustParseAddr("10.0.0.2")}
		lim.allow(k, t0.Add(time.Duration(i)*time.Millisecond))
	}
	assert.LessOrEqual(t, len(lim.m), chainLogMax)
}

func TestHandleChainRequestLogsRefusalOnce(t *testing.T) {
	e := defaultR1Env(t)
	e.rm.amRelay.Store(false)
	for range 5 {
		e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
	}
	assert.Equal(t, 1, strings.Count(e.log.String(), "Refusing a chain request"))
}

// TestHandleChainRequestSharedR1Collision verifies that a second chain (R1, R3)
// cannot hijack an established (R1, R2) chain, while a non-established half
// cleanly drops the old link on R2 before re-pairing with R3.
func TestHandleChainRequestSharedR1Collision(t *testing.T) {
	addR3 := func(e *r1Env) *HostInfo {
		r3 := newChainTestHost("10.0.0.4")
		r3.localIndexId = 103
		r3Remote := netip.MustParseAddrPort("192.0.2.4:4242")
		r3.remote.Store(&remoteVia{addr: r3Remote})
		e.hm.Hosts[r3.vpnAddrs[0]] = r3
		e.hm.Indexes[r3.localIndexId] = r3
		peers := map[netip.Addr]struct{}{e.r2.vpnAddrs[0]: {}, r3.vpnAddrs[0]: {}}
		e.rm.chainPeers.Store(&peers)
		return r3
	}

	t.Run("established chain refuses second next relay", func(t *testing.T) {
		e := defaultR1Env(t)
		r3 := addR3(e)
		e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
		half, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
		linkR2, _ := e.r2.relayState.QueryChainRelay(e.key())
		e.a.relayState.UpdateRelayForByIdxState(half.LocalIndex, Established)
		e.r2.relayState.UpdateRelayForByIdxState(linkR2.LocalIndex, Established)
		e.sent = nil

		e.request(cert.Version2, 4002, r3.vpnAddrs[0], 0)
		assert.Empty(t, e.sent, "established chain must not be hijacked by R3")
		_, hasR3 := r3.relayState.QueryChainRelay(e.key())
		assert.False(t, hasR3)
		gotHalf, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
		assert.Equal(t, linkR2.LocalIndex, gotHalf.PairIdx, "original pair with R2 stays intact")
	})

	t.Run("unestablished chain drops orphan link on old R2 before re-pairing", func(t *testing.T) {
		e := defaultR1Env(t)
		r3 := addR3(e)
		e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
		linkR2, ok := e.r2.relayState.QueryChainRelay(e.key())
		require.True(t, ok)
		e.sent = nil

		e.request(cert.Version2, 4002, r3.vpnAddrs[0], 0)
		require.Len(t, e.sent, 1)
		assert.Equal(t, r3.vpnAddrs[0], e.sent[0].to)
		_, stillOnR2 := e.r2.relayState.QueryChainRelay(e.key())
		assert.False(t, stillOnR2, "old unestablished link on R2 must be removed")
		assert.NotContains(t, e.hm.Relays, linkR2.LocalIndex)
		linkR3, ok := r3.relayState.QueryChainRelay(e.key())
		require.True(t, ok)
		gotHalf, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
		assert.Equal(t, linkR3.LocalIndex, gotHalf.PairIdx)
	})
}

// TestHandleChainRequestOppositeRaceTieBreak verifies R1 uses chainSlotWinner
// identically to R2 when opposite-direction chains race for the same slot.
func TestHandleChainRequestOppositeRaceTieBreak(t *testing.T) {
	e := defaultR1Env(t)
	// Pre-install an unestablished opposite-direction chain (B -> A) on A's slot for B.
	oppKey := chainKey{from: e.b.vpnAddrs[0], to: e.a.vpnAddrs[0]}
	idxOpp, err := AddRelay(e.rm.l, e.a, e.hm, e.b.vpnAddrs[0], new(uint32), ForwardingType, PeerRequested)
	require.NoError(t, err)
	e.a.relayState.SetChain(idxOpp, oppKey)

	// A (10.0.0.1) < B (10.0.0.3), so A -> B wins the tie-break and replaces (B -> A).
	e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
	require.Len(t, e.sent, 1)
	half, ok := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	require.True(t, ok)
	assert.Equal(t, e.key(), half.Chain)
}
