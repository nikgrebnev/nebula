package nebula

import (
	"bytes"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChainMigration(t *testing.T) {
	a, r1, r2, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")
	key := chainKey{from: a, to: b}
	tests := []struct {
		name    string
		r       Relay
		oldHost netip.Addr
		want    migrateAction
	}{
		{"plain forwarding", Relay{Type: ForwardingType, PeerAddr: a}, r1, migrateAsIs},
		{"plain terminal", Relay{Type: TerminalType, PeerAddr: b}, r1, migrateAsIs},
		{"terminal with ChainNext (A)", Relay{Type: TerminalType, PeerAddr: b, ChainNext: r2}, r1, migrateAsIs},
		{"link toward A's side (R1, tunnel to R2)", Relay{Type: ForwardingType, PeerAddr: a, Chain: key, ChainLink: true}, r2, migrateChainLink},
		{"link toward B's side (R2, tunnel to R1)", Relay{Type: ForwardingType, PeerAddr: b, Chain: key, ChainLink: true}, r1, migrateSkip},
		{"half on the tunnel to A (R1)", Relay{Type: ForwardingType, PeerAddr: b, Chain: key}, a, migrateSkip},
		{"half on the tunnel to B (R2)", Relay{Type: ForwardingType, PeerAddr: a, Chain: key}, b, migrateAsIs},
		{"half on a tunnel that is neither end", Relay{Type: ForwardingType, PeerAddr: a, Chain: key}, r2, migrateSkip},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, chainMigration(&tc.r, tc.oldHost))
		})
	}
}

// migrateEnv is R1 after its tunnel to R2 was replaced: the half toward A, the
// link on the old tunnel to R2 and a new HostInfo for R2.
type migrateEnv struct {
	cm        *connectionManager
	hm        *HostMap
	a, oldR2  *HostInfo
	newR2     *HostInfo
	sent      []sentControl
	half, old *Relay
}

func newMigrateEnv(t *testing.T) *migrateEnv {
	t.Helper()
	e := &migrateEnv{}
	l := test.NewLoggerWithOutputAndLevel(&bytes.Buffer{}, slog.LevelDebug)
	e.hm = newHostMap(l)
	e.a, e.oldR2, e.newR2 = newChainTestHost("10.0.0.1"), newChainTestHost("10.0.0.2"), newChainTestHost("10.0.0.2")
	for i, hi := range []*HostInfo{e.a, e.oldR2, e.newR2} {
		hi.localIndexId = uint32(100 + i)
		e.hm.Indexes[hi.localIndexId] = hi
	}
	e.hm.Hosts[e.a.vpnAddrs[0]] = e.a
	e.hm.Hosts[e.newR2.vpnAddrs[0]] = e.newR2
	e.newR2.ConnectionState = &ConnectionState{peerCert: &cert.CachedCertificate{Certificate: verCert{v: cert.Version2}}}

	key := ck("10.0.0.1", "10.0.0.3")
	idxA, err := AddRelay(l, e.a, e.hm, key.to, new(uint32), ForwardingType, Established)
	require.NoError(t, err)
	e.a.relayState.SetChain(idxA, key)
	idxL, err := e.hm.AddChainRelay(l, e.oldR2, key, key.from, new(uint32), Established)
	require.NoError(t, err)
	require.True(t, e.hm.PairRelays(e.a, idxA, e.oldR2, idxL))
	e.half, _ = e.a.relayState.QueryRelayForByIdx(idxA)
	e.old, _ = e.oldR2.relayState.QueryRelayForByIdx(idxL)

	e.cm = &connectionManager{
		l: l, hostMap: e.hm,
		relayUsed: map[uint32]struct{}{}, relayUsedLock: new(sync.RWMutex),
		intf: &Interface{myVpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.9")}},
	}
	e.cm.sendControl = func(hi *HostInfo, msg []byte) {
		var m NebulaControl
		require.NoError(t, m.Unmarshal(msg))
		e.sent = append(e.sent, sentControl{to: hi.vpnAddrs[0], msg: m})
	}
	return e
}

func TestMigrateChainLink(t *testing.T) {
	e := newMigrateEnv(t)
	e.cm.relayUsed[e.half.LocalIndex] = struct{}{} // traffic entered on the half toward A
	e.cm.migrateRelayUsed(e.oldR2, e.newR2)

	link, ok := e.newR2.relayState.QueryChainRelay(e.old.Chain)
	require.True(t, ok, "the link is filed on the new tunnel under the same key")
	assert.Equal(t, Requested, link.State)
	assert.Equal(t, e.old.PeerAddr, link.PeerAddr)
	_, inAddr := e.newR2.relayState.QueryForwardingByIp(e.old.PeerAddr)
	assert.False(t, inAddr, "a link never takes an address slot")

	half, _ := e.a.relayState.QueryRelayForByIdx(e.half.LocalIndex)
	assert.Equal(t, link.LocalIndex, half.PairIdx, "the half toward A follows the new link")
	assert.Equal(t, half.LocalIndex, link.PairIdx)

	require.Len(t, e.sent, 1)
	m := e.sent[0].msg
	assert.Equal(t, uint32(1), m.Transits, "R2 takes it as the second hop")
	assert.Nil(t, m.ChainNext)
	assert.Equal(t, link.LocalIndex, m.InitiatorRelayIndex)
	assert.Equal(t, e.old.Chain.from, protoAddrToNetAddr(m.RelayFromAddr))
	assert.Equal(t, e.old.Chain.to, protoAddrToNetAddr(m.RelayToAddr), "never a one-hop request R1 -> B")
}

func TestMigrateChainLinkIdleOrOrphaned(t *testing.T) {
	t.Run("unused link stays behind", func(t *testing.T) {
		e := newMigrateEnv(t)
		e.cm.migrateRelayUsed(e.oldR2, e.newR2)
		_, ok := e.newR2.relayState.QueryChainRelay(e.old.Chain)
		assert.False(t, ok)
		assert.Empty(t, e.sent)
	})
	t.Run("link without a live pair", func(t *testing.T) {
		e := newMigrateEnv(t)
		e.cm.relayUsed[e.old.LocalIndex] = struct{}{}
		e.a.relayState.RemoveRelayByIdx(e.half.LocalIndex)
		e.cm.migrateRelayUsed(e.oldR2, e.newR2)
		assert.Empty(t, e.sent)
		assert.Empty(t, e.newR2.relayState.CopyChainRelays())
	})
}

func TestMigrateChainSkipsRecordsOfTheEndpointsToRepeat(t *testing.T) {
	e := newMigrateEnv(t)
	e.cm.relayUsed[e.half.LocalIndex] = struct{}{}
	// The tunnel to A is replaced: its half is for A to order again.
	newA := newChainTestHost("10.0.0.1")
	newA.localIndexId = 150
	e.hm.Indexes[150] = newA
	e.cm.migrateRelayUsed(e.a, newA)
	assert.Empty(t, e.sent)
	assert.Empty(t, newA.relayState.CopyAllRelayFor())
}

func TestMigrateChainHalfAtR2(t *testing.T) {
	e := newMigrateEnv(t)
	// R2 as seen from here: the half on the tunnel to B (oldR2 stands for B,
	// 10.0.0.2 -> use B's address) under A, paired with a link toward R1.
	b := newChainTestHost("10.0.0.3")
	newB := newChainTestHost("10.0.0.3")
	b.localIndexId, newB.localIndexId = 160, 161
	e.hm.Indexes[160], e.hm.Indexes[161] = b, newB
	e.hm.Hosts[newB.vpnAddrs[0]] = newB
	newB.ConnectionState = e.newR2.ConnectionState
	key := ck("10.0.0.1", "10.0.0.3")
	idxHalf, err := AddRelay(e.cm.l, b, e.hm, key.from, nil, ForwardingType, Established)
	require.NoError(t, err)
	b.relayState.SetChain(idxHalf, key)
	r1 := newChainTestHost("10.0.0.2")
	r1.localIndexId = 162
	e.hm.Indexes[162] = r1
	idxLink, err := e.hm.AddChainRelay(e.cm.l, r1, key, key.to, new(uint32), Established)
	require.NoError(t, err)
	require.True(t, e.hm.PairRelays(b, idxHalf, r1, idxLink))
	e.cm.relayUsed[idxHalf] = struct{}{}

	e.cm.migrateRelayUsed(b, newB)

	nh, ok := newB.relayState.QueryForwardingByIp(key.from)
	require.True(t, ok)
	assert.Equal(t, key, nh.Chain, "the new half is still part of the chain")
	assert.False(t, nh.ChainLink)
	link, _ := r1.relayState.QueryChainRelay(key)
	assert.Equal(t, nh.LocalIndex, link.PairIdx, "the link follows the new half")
	require.Len(t, e.sent, 1)
	m := e.sent[0].msg
	assert.Equal(t, uint32(0), m.Transits, "B gets a plain single-hop request")
	assert.Nil(t, m.ChainNext)
	assert.Equal(t, key.from, protoAddrToNetAddr(m.RelayFromAddr))
	assert.Equal(t, key.to, protoAddrToNetAddr(m.RelayToAddr))
}

// Single-hop requests on a slot that holds the half of a chain.

func TestSingleHopRequestOnChainSlot(t *testing.T) {
	tests := []struct {
		name     string
		state    int
		wantKept bool
	}{
		{"live chain is kept", Established, true},
		{"chain not up is taken down whole", PeerRequested, false},
		{"chain gone down is taken down whole", Disestablished, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := defaultR1Env(t)
			e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
			half, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
			link, _ := e.r2.relayState.QueryChainRelay(e.key())
			e.a.relayState.UpdateRelayForByIdxState(half.LocalIndex, tc.state)
			e.sent = nil

			now := time.Now()
			ok := e.rm.settleSingleHopSlots(e.a, e.b, e.a.vpnAddrs[0], e.b.vpnAddrs[0], now, e.rm.l)
			assert.Equal(t, !tc.wantKept, ok)

			_, halfThere := e.a.relayState.QueryRelayForByIdx(half.LocalIndex)
			_, linkThere := e.r2.relayState.QueryChainRelay(e.key())
			assert.Equal(t, tc.wantKept, halfThere)
			assert.Equal(t, tc.wantKept, linkThere, "the link goes with its half")
			_, inHm := e.hm.Relays[link.LocalIndex]
			assert.Equal(t, tc.wantKept, inHm, "the index of the link is released")
		})
	}
}

func TestSingleHopRequestOnPlainSlotIsNotMine(t *testing.T) {
	e := defaultR1Env(t)
	e.addSingleHop(Established)
	assert.True(t, e.rm.settleSingleHopSlots(e.a, e.b, e.a.vpnAddrs[0], e.b.vpnAddrs[0], time.Now(), e.rm.l),
		"plain relays use standard single-hop migration")
}

func TestSingleHopRequestOnChainSlotRefusalIsRateLimited(t *testing.T) {
	e := defaultR1Env(t)
	e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
	half, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	e.a.relayState.UpdateRelayForByIdxState(half.LocalIndex, Established)
	e.log.Reset()
	now := time.Now()
	for i := 0; i < 5; i++ {
		assert.False(t, e.rm.settleSingleHopSlots(e.a, e.b, e.a.vpnAddrs[0], e.b.vpnAddrs[0], now.Add(time.Duration(i)*time.Second), e.rm.l))
	}
	assert.Equal(t, 1, bytes.Count(e.log.Bytes(), []byte("Refusing a chain request")))
}

// The tunnel under a chain goes away.

func TestDeleteHostInfoDisestablishesChainPair(t *testing.T) {
	e := defaultR1Env(t)
	e.request(cert.Version2, 4001, e.r2.vpnAddrs[0], 0)
	half, _ := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	link, _ := e.r2.relayState.QueryChainRelay(e.key())
	e.a.relayState.UpdateRelayForByIdxState(half.LocalIndex, Established)
	e.r2.relayState.UpdateRelayForByIdxState(link.LocalIndex, Established)

	// A decoy: a plain relay under A's address on the tunnel to R2. The link
	// carries A as PeerAddr, but it must not be confused with this one.
	decoy, err := AddRelay(e.rm.l, e.r2, e.hm, e.a.vpnAddrs[0], new(uint32), TerminalType, Established)
	require.NoError(t, err)

	e.hm.Lock()
	assert.True(t, e.hm.unlockedDeleteHostInfo(e.r2), "the last tunnel to R2")
	e.hm.Unlock()

	got, ok := e.a.relayState.QueryRelayForByIdx(half.LocalIndex)
	require.True(t, ok, "the pair is marked, not removed")
	assert.Equal(t, Disestablished, got.State)
	_, linkIndexed := e.hm.Relays[link.LocalIndex]
	_, decoyIndexed := e.hm.Relays[decoy]
	assert.False(t, linkIndexed || decoyIndexed, "the indexes of the dead tunnel are released")

	// A orders again: the same half is reused and R2 is asked again.
	e.hm.Hosts[e.r2.vpnAddrs[0]] = e.r2
	e.hm.Indexes[e.r2.localIndexId] = e.r2
	e.sent = nil
	e.request(cert.Version2, 4002, e.r2.vpnAddrs[0], 0)
	again, ok := e.a.relayState.QueryForwardingByIp(e.b.vpnAddrs[0])
	require.True(t, ok)
	assert.Equal(t, half.LocalIndex, again.LocalIndex, "the half is reused")
	assert.Equal(t, e.key(), again.Chain)
	require.Len(t, e.sent, 1, "R2 is asked again")
	assert.Equal(t, uint32(1), e.sent[0].msg.Transits)
	assert.True(t, again.HasPair, "the new link is paired with it")
}

// A's side: the tunnel to R1 is replaced while a chain was ordered through it.
func TestMigrateTerminalWithChainNext(t *testing.T) {
	tests := []struct {
		name     string
		listed   bool
		wantSent bool
	}{
		{"detour still listed: the order is renewed", true, true},
		{"detour gone: nothing is sent", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newChainEnv(t)
			if !tc.listed {
				e.setChains()
			}
			oldR1 := newChainTestHost(caR1.String())
			oldR1.localIndexId = 11
			e.hm.Indexes[11] = oldR1
			e.r1.ConnectionState = &ConnectionState{peerCert: &cert.CachedCertificate{Certificate: verCert{v: cert.Version2}}}
			idx, err := AddRelay(e.rm.l, oldR1, e.hm, caTarget, nil, TerminalType, Established)
			require.NoError(t, err)
			oldR1.relayState.SetChainNext(caTarget, caR2)

			var sent []sentControl
			cm := &connectionManager{
				l: e.rm.l, hostMap: e.hm, intf: e.f,
				relayUsed: map[uint32]struct{}{idx: {}}, relayUsedLock: new(sync.RWMutex),
			}
			cm.sendControl = func(hi *HostInfo, msg []byte) {
				var m NebulaControl
				require.NoError(t, m.Unmarshal(msg))
				sent = append(sent, sentControl{to: hi.vpnAddrs[0], msg: m})
			}
			cm.migrateRelayUsed(oldR1, e.r1)

			rec, found := e.r1.relayState.QueryRelayForByIp(caTarget)
			assert.Equal(t, tc.wantSent, found)
			if !tc.wantSent {
				assert.Empty(t, sent)
				return
			}
			assert.Equal(t, caR2, rec.ChainNext, "the new record keeps the order")
			require.Len(t, sent, 1)
			assert.Equal(t, caR2, protoAddrToNetAddr(sent[0].msg.ChainNext))
			assert.Equal(t, caTarget, protoAddrToNetAddr(sent[0].msg.RelayToAddr))
			assert.Equal(t, caSelf, protoAddrToNetAddr(sent[0].msg.RelayFromAddr))
		})
	}
}

// TestMigrateChainLinkRetransmitAndHUP verifies that migrateChainLink
// retransmits on tick 2 while still Requested (even though tick 1 re-paired
// the half onto the new link) and stops migrating when HUP disables am_relay
// or removes R2 from chain_peers.
func TestMigrateChainLinkRetransmitAndHUP(t *testing.T) {
	t.Run("retransmits on tick 2 while Requested", func(t *testing.T) {
		e := newMigrateEnv(t)
		rm := &relayManager{l: e.cm.l, hostmap: e.hm}
		rm.amRelay.Store(true)
		peers := map[netip.Addr]struct{}{e.newR2.vpnAddrs[0]: {}}
		rm.chainPeers.Store(&peers)
		e.cm.intf.relayManager = rm

		e.cm.relayUsed[e.half.LocalIndex] = struct{}{}
		e.cm.migrateRelayUsed(e.oldR2, e.newR2)
		require.Len(t, e.sent, 1)

		// Tick 2: packet 1 was lost, existing link is still Requested -> must retransmit.
		e.cm.migrateRelayUsed(e.oldR2, e.newR2)
		require.Len(t, e.sent, 2, "must retransmit Requested chain link on tick 2")
		assert.Equal(t, e.sent[0].msg.InitiatorRelayIndex, e.sent[1].msg.InitiatorRelayIndex)
	})

	t.Run("respects HUP disabling am_relay or removing chain_peers", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			amRelay bool
			inPeers bool
		}{
			{"am_relay disabled", false, true},
			{"R2 removed from chain_peers", true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newMigrateEnv(t)
				rm := &relayManager{l: e.cm.l, hostmap: e.hm}
				rm.amRelay.Store(tc.amRelay)
				peers := map[netip.Addr]struct{}{}
				if tc.inPeers {
					peers[e.newR2.vpnAddrs[0]] = struct{}{}
				}
				rm.chainPeers.Store(&peers)
				e.cm.intf.relayManager = rm
				e.cm.relayUsed[e.half.LocalIndex] = struct{}{}

				e.cm.migrateRelayUsed(e.oldR2, e.newR2)
				assert.Empty(t, e.sent)
				assert.Empty(t, e.newR2.relayState.CopyChainRelays())
			})
		}
	})
}
