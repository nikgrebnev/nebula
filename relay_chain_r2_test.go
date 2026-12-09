package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// r2Env is the second relay of a chain as R2 sees it: a tunnel to R1 and a
// tunnel to B.
type r2Env struct {
	rm         *relayManager
	f          *Interface
	hm         *HostMap
	r1, b, a   *HostInfo
	self       netip.Addr
	sent       []sentControl
	handshakes []netip.Addr
}

func newR2Env(t *testing.T, r1, b, a, self string) *r2Env {
	t.Helper()
	e := &r2Env{self: netip.MustParseAddr(self)}
	l := test.NewLoggerWithOutputAndLevel(&bytes.Buffer{}, slog.LevelDebug)
	e.hm = newHostMap(l)
	e.r1, e.b, e.a = newChainTestHost(r1), newChainTestHost(b), newChainTestHost(a)
	for i, hi := range []*HostInfo{e.r1, e.b} {
		hi.localIndexId = uint32(200 + i)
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
	peers := map[netip.Addr]struct{}{e.r1.vpnAddrs[0]: {}}
	e.rm.chainPeers.Store(&peers)
	e.rm.sendControl = func(_ *Interface, hi *HostInfo, msg []byte) {
		var m NebulaControl
		require.NoError(t, m.Unmarshal(msg))
		e.sent = append(e.sent, sentControl{to: hi.vpnAddrs[0], msg: m})
	}
	e.rm.startHandshake = func(_ *Interface, addr netip.Addr) { e.handshakes = append(e.handshakes, addr) }
	return e
}

func defaultR2Env(t *testing.T) *r2Env {
	return newR2Env(t, "10.0.0.2", "10.0.0.3", "10.0.0.1", "10.0.0.9")
}

func (e *r2Env) key() chainKey { return chainKey{from: e.a.vpnAddrs[0], to: e.b.vpnAddrs[0]} }

// request delivers R1's request, as handleCreateRelayRequest would.
func (e *r2Env) request(v cert.Version, idx uint32, transits uint32, next *netip.Addr) {
	m := &NebulaControl{Type: NebulaControl_CreateRelayRequest, InitiatorRelayIndex: idx, Transits: transits}
	if next != nil {
		m.ChainNext = netAddrToProtoAddr(*next)
	}
	e.rm.handleChainHop(v, e.r1, e.f, m, e.a.vpnAddrs[0], e.b.vpnAddrs[0])
}

func (e *r2Env) untouched(t *testing.T) {
	t.Helper()
	assert.Empty(t, e.sent, "nothing may be sent")
	assert.Empty(t, e.r1.relayState.CopyAllRelayFor(), "no link toward R1")
	assert.Empty(t, e.r1.relayState.CopyChainRelays(), "no chain link toward R1")
	assert.Empty(t, e.b.relayState.CopyAllRelayFor(), "no half toward B")
	assert.Empty(t, e.hm.Relays)
}

func TestHandleChainHopBuilds(t *testing.T) {
	e := defaultR2Env(t)
	e.request(cert.Version2, 5001, 1, nil)

	link, ok := e.r1.relayState.QueryChainRelay(e.key())
	require.True(t, ok, "link on the tunnel to R1, under (A, B)")
	half, ok := e.b.relayState.QueryRelayForByIp(e.a.vpnAddrs[0])
	require.True(t, ok, "half on the tunnel to B, under A")

	assert.True(t, link.ChainLink)
	assert.Equal(t, PeerRequested, link.State)
	assert.Equal(t, uint32(5001), link.RemoteIndex)
	assert.Equal(t, e.b.vpnAddrs[0], link.PeerAddr)
	_, inAddr := e.r1.relayState.QueryRelayForByIp(e.b.vpnAddrs[0])
	assert.False(t, inAddr, "the link must not shadow an address entry")

	assert.Equal(t, ForwardingType, half.Type)
	assert.Equal(t, Requested, half.State)
	assert.Equal(t, e.key(), half.Chain)
	assert.False(t, half.ChainLink)

	assert.True(t, half.HasPair && link.HasPair)
	assert.Equal(t, link.LocalIndex, half.PairIdx)
	assert.Equal(t, half.LocalIndex, link.PairIdx)

	require.Len(t, e.sent, 1)
	got := e.sent[0]
	assert.Equal(t, e.b.vpnAddrs[0], got.to)
	assert.Equal(t, NebulaControl_CreateRelayRequest, got.msg.Type)
	assert.Equal(t, half.LocalIndex, got.msg.InitiatorRelayIndex)
	assert.Equal(t, e.a.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayFromAddr))
	assert.Equal(t, e.b.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayToAddr))
	assert.Zero(t, got.msg.Transits, "B must see a plain request")
	assert.Nil(t, got.msg.ChainNext)
}

func TestHandleChainHopV1(t *testing.T) {
	e := defaultR2Env(t)
	e.request(cert.Version1, 5001, 1, nil)
	require.Len(t, e.sent, 1)
	m := e.sent[0].msg
	assert.Nil(t, m.RelayFromAddr, "v1 uses the Old fields only")
	assert.Equal(t, uint32(0x0a000001), m.OldRelayFromAddr)
	assert.Equal(t, uint32(0x0a000003), m.OldRelayToAddr)
	assert.Zero(t, m.Transits)
}

func TestHandleChainHopRefused(t *testing.T) {
	selfNext := netip.MustParseAddr("10.0.0.4")
	tests := []struct {
		name     string
		prep     func(e *r2Env)
		transits uint32
		next     *netip.Addr
		v        cert.Version
	}{
		{"two transits", nil, 2, nil, cert.Version2},
		{"chain next set", nil, 1, &selfNext, cert.Version2},
		{"not a relay", func(e *r2Env) { e.rm.amRelay.Store(false) }, 1, nil, cert.Version2},
		{"sender not in chain_peers", func(e *r2Env) { e.rm.chainPeers.Store(&map[netip.Addr]struct{}{}) }, 1, nil, cert.Version2},
		{"target is me", func(e *r2Env) {
			e.b.vpnAddrs[0] = e.self
		}, 1, nil, cert.Version2},
		{"v1 with ipv6", func(e *r2Env) {
			e.a.vpnAddrs[0] = netip.MustParseAddr("fd00::1")
		}, 1, nil, cert.Version1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := defaultR2Env(t)
			if tc.prep != nil {
				tc.prep(e)
			}
			e.request(tc.v, 5001, tc.transits, tc.next)
			e.untouched(t)
			assert.Empty(t, e.handshakes)
		})
	}
}

func TestHandleChainHopNoTunnelToTarget(t *testing.T) {
	t.Run("no hostinfo", func(t *testing.T) {
		e := defaultR2Env(t)
		delete(e.hm.Hosts, e.b.vpnAddrs[0])
		e.request(cert.Version2, 5001, 1, nil)
		e.untouched(t)
		assert.Equal(t, []netip.Addr{e.b.vpnAddrs[0]}, e.handshakes)
	})
	t.Run("no direct remote", func(t *testing.T) {
		e := defaultR2Env(t)
		e.b.remote.Store(&remoteVia{})
		e.request(cert.Version2, 5001, 1, nil)
		e.untouched(t)
		assert.Empty(t, e.handshakes)
	})
}

func TestHandleChainHopRepeat(t *testing.T) {
	e := defaultR2Env(t)
	e.request(cert.Version2, 5001, 1, nil)
	link, _ := e.r1.relayState.QueryChainRelay(e.key())
	half, _ := e.b.relayState.QueryRelayForByIp(e.a.vpnAddrs[0])
	e.b.relayState.UpdateRelayForByIdxState(half.LocalIndex, Established)

	e.request(cert.Version2, 5002, 1, nil)
	link2, ok := e.r1.relayState.QueryChainRelay(e.key())
	require.True(t, ok)
	half2, _ := e.b.relayState.QueryRelayForByIp(e.a.vpnAddrs[0])
	assert.Equal(t, link.LocalIndex, link2.LocalIndex)
	assert.Equal(t, half.LocalIndex, half2.LocalIndex)
	assert.Equal(t, uint32(5002), link2.RemoteIndex, "R1's current index")
	assert.Equal(t, Requested, half2.State)
	assert.Len(t, e.hm.Relays, 2)
	require.Len(t, e.sent, 2, "B is asked again")
	assert.Equal(t, half.LocalIndex, e.sent[1].msg.InitiatorRelayIndex)
}

func TestHandleChainHopSlot(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.1")
	tests := []struct {
		name    string
		prep    func(t *testing.T, e *r2Env)
		refused bool
	}{
		{"live single hop", func(t *testing.T, e *r2Env) { e.singleHop(t, Established) }, true},
		{"dead single hop", func(t *testing.T, e *r2Env) { e.singleHop(t, Requested) }, false},
		{"terminal", func(t *testing.T, e *r2Env) {
			_, err := AddRelay(e.rm.l, e.b, e.hm, a, nil, TerminalType, Established)
			require.NoError(t, err)
		}, true},
		{"opposite chain, live", func(t *testing.T, e *r2Env) { e.opposite(t, Established) }, true},
		{"opposite chain, ours has the smaller From", func(t *testing.T, e *r2Env) { e.opposite(t, Requested) }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := defaultR2Env(t)
			tc.prep(t, e)
			before := len(e.hm.Relays)
			e.request(cert.Version2, 5001, 1, nil)
			_, hasLink := e.r1.relayState.QueryChainRelay(e.key())
			if tc.refused {
				assert.False(t, hasLink, "the link is taken back")
				assert.Empty(t, e.sent)
				assert.Len(t, e.hm.Relays, before)
				return
			}
			assert.True(t, hasLink)
			require.Len(t, e.sent, 1)
			half, _ := e.b.relayState.QueryRelayForByIp(a)
			assert.Equal(t, e.key(), half.Chain)
		})
	}
}

// singleHop files an old single-hop forwarding half for A on the tunnel to B,
// paired with a half on the tunnel to A.
func (e *r2Env) singleHop(t *testing.T, state int) {
	t.Helper()
	e.a.localIndexId = 210
	e.hm.Hosts[e.a.vpnAddrs[0]] = e.a
	e.hm.Indexes[e.a.localIndexId] = e.a
	idxB, err := AddRelay(e.rm.l, e.b, e.hm, e.a.vpnAddrs[0], nil, ForwardingType, state)
	require.NoError(t, err)
	idxA, err := AddRelay(e.rm.l, e.a, e.hm, e.b.vpnAddrs[0], nil, ForwardingType, state)
	require.NoError(t, err)
	require.True(t, e.hm.PairRelays(e.b, idxB, e.a, idxA))
}

// opposite files the half of the chain (B, A) on the tunnel to B under A.
func (e *r2Env) opposite(t *testing.T, state int) {
	t.Helper()
	idx, err := AddRelay(e.rm.l, e.b, e.hm, e.a.vpnAddrs[0], nil, ForwardingType, state)
	require.NoError(t, err)
	e.b.relayState.SetChain(idx, chainKey{from: e.b.vpnAddrs[0], to: e.a.vpnAddrs[0]})
}

func TestChainSlotWinner(t *testing.T) {
	tests := []struct {
		name     string
		state    int
		existing chainKey
		key      chainKey
		want     bool
	}{
		{"established wins", Established, ck("10.0.0.9", "10.0.0.1"), ck("10.0.0.1", "10.0.0.9"), false},
		{"smaller From wins", Requested, ck("10.0.0.9", "10.0.0.1"), ck("10.0.0.1", "10.0.0.9"), true},
		{"larger From loses", PeerRequested, ck("10.0.0.1", "10.0.0.9"), ck("10.0.0.9", "10.0.0.1"), false},
		{"equal From keeps the old", Requested, ck("10.0.0.1", "10.0.0.2"), ck("10.0.0.1", "10.0.0.3"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Relay{State: tc.state, Chain: tc.existing}
			assert.Equal(t, tc.want, chainSlotWinner(r, tc.key))
		})
	}
}

func TestHandleChainHopResponseReachesR1(t *testing.T) {
	e := defaultR2Env(t)
	e.request(cert.Version2, 5001, 1, nil)
	link, _ := e.r1.relayState.QueryChainRelay(e.key())
	half, _ := e.b.relayState.QueryRelayForByIp(e.a.vpnAddrs[0])
	e.sent = nil

	resp := &NebulaControl{
		Type:                NebulaControl_CreateRelayResponse,
		InitiatorRelayIndex: half.LocalIndex,
		ResponderRelayIndex: 7777,
		RelayFromAddr:       netAddrToProtoAddr(e.a.vpnAddrs[0]),
		RelayToAddr:         netAddrToProtoAddr(e.b.vpnAddrs[0]),
	}
	e.rm.handleCreateRelayResponse(cert.Version2, e.b, e.f, resp)

	require.Len(t, e.sent, 1)
	got := e.sent[0]
	assert.Equal(t, e.r1.vpnAddrs[0], got.to)
	assert.Equal(t, NebulaControl_CreateRelayResponse, got.msg.Type)
	assert.Equal(t, link.LocalIndex, got.msg.ResponderRelayIndex)
	assert.Equal(t, uint32(5001), got.msg.InitiatorRelayIndex)
	assert.Equal(t, e.a.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayFromAddr))
	assert.Equal(t, e.b.vpnAddrs[0], protoAddrToNetAddr(got.msg.RelayToAddr))
	link, _ = e.r1.relayState.QueryChainRelay(e.key())
	assert.Equal(t, Established, link.State)
}
