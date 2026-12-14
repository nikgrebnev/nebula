package nebula

import (
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newChainTestHost(addr string) *HostInfo {
	return &HostInfo{
		vpnAddrs: []netip.Addr{netip.MustParseAddr(addr)},
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
}

func ck(from, to string) chainKey {
	return chainKey{from: netip.MustParseAddr(from), to: netip.MustParseAddr(to)}
}

func TestRelayStateStoreKeepsChainOutOfAddr(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.1")
	key := ck("10.0.0.1", "10.0.0.2")
	tests := []struct {
		name   string
		mutate func(rs *RelayState)
	}{
		{"insert", func(rs *RelayState) {}},
		{"state by idx", func(rs *RelayState) { rs.UpdateRelayForByIdxState(20, Disestablished) }},
		{"complete by idx", func(rs *RelayState) { rs.CompleteRelayByIdx(20, 77) }},
		{"set pair", func(rs *RelayState) { rs.SetPair(20, 99) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rs RelayState
			rs.relayForByAddr = map[netip.Addr]*Relay{}
			rs.relayForByIdx = map[uint32]*Relay{}
			rs.InsertRelay(a, 10, &Relay{Type: ForwardingType, State: Established, LocalIndex: 10, PeerAddr: a})
			rs.InsertChainRelay(&Relay{Type: ForwardingType, State: Requested, LocalIndex: 20, PeerAddr: a, Chain: key, ChainLink: true})
			tc.mutate(&rs)

			plain, ok := rs.QueryForwardingByIp(a)
			require.True(t, ok)
			assert.Equal(t, uint32(10), plain.LocalIndex)
			assert.False(t, plain.ChainLink)
			assert.Equal(t, Established, plain.State)
			link, ok := rs.QueryChainRelay(key)
			require.True(t, ok)
			assert.Equal(t, uint32(20), link.LocalIndex)
			assert.Len(t, rs.forwardingByAddr, 1)
			assert.ElementsMatch(t, []uint32{10, 20}, rs.CopyRelayForIdxs())
		})
	}
}

func TestRelayStateTwoChainsSameRelays(t *testing.T) {
	var rs RelayState
	rs.relayForByAddr = map[netip.Addr]*Relay{}
	rs.relayForByIdx = map[uint32]*Relay{}
	r2 := netip.MustParseAddr("10.0.0.9")
	ab, cb := ck("10.0.0.1", "10.0.0.2"), ck("10.0.0.3", "10.0.0.2")
	rs.InsertChainRelay(&Relay{LocalIndex: 1, PeerAddr: r2, Chain: ab, ChainLink: true})
	rs.InsertChainRelay(&Relay{LocalIndex: 2, PeerAddr: r2, Chain: cb, ChainLink: true})
	// A link without a valid key is refused.
	rs.InsertChainRelay(&Relay{LocalIndex: 3, PeerAddr: r2, ChainLink: true})

	r, ok := rs.QueryChainRelay(ab)
	require.True(t, ok)
	assert.Equal(t, uint32(1), r.LocalIndex)
	r, ok = rs.QueryChainRelay(cb)
	require.True(t, ok)
	assert.Equal(t, uint32(2), r.LocalIndex)
	assert.Empty(t, rs.relayForByAddr)
	assert.Len(t, rs.CopyChainRelays(), 2)

	idx, ok := rs.RemoveChainRelay(ab)
	assert.True(t, ok)
	assert.Equal(t, uint32(1), idx)
	_, ok = rs.QueryChainRelay(cb)
	assert.True(t, ok)
	_, ok = rs.QueryRelayForByIdx(1)
	assert.False(t, ok)
}

func TestRelayStateRemoveOnlyOwnEntry(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.1")
	key := ck("10.0.0.1", "10.0.0.2")
	tests := []struct {
		name   string
		stale  Relay // removed by index while a newer entry owns the slot
		newer  Relay
		remove uint32
		owner  func(rs *RelayState) (*Relay, bool)
	}{
		{"addr", Relay{LocalIndex: 1, PeerAddr: a}, Relay{LocalIndex: 2, PeerAddr: a}, 1,
			func(rs *RelayState) (*Relay, bool) { return rs.QueryRelayForByIp(a) }},
		{"chain key", Relay{LocalIndex: 1, PeerAddr: a, Chain: key, ChainLink: true}, Relay{LocalIndex: 2, PeerAddr: a, Chain: key, ChainLink: true}, 1,
			func(rs *RelayState) (*Relay, bool) { return rs.QueryChainRelay(key) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rs RelayState
			rs.relayForByAddr = map[netip.Addr]*Relay{}
			rs.relayForByIdx = map[uint32]*Relay{}
			stale, newer := tc.stale, tc.newer
			rs.InsertRelay(a, 1, &stale)
			// The newer entry takes over the slot; the stale index stays in relayForByIdx.
			rs.relayForByIdx[stale.LocalIndex] = &stale
			rs.store(&newer)

			_, ok := rs.RemoveRelayByIdx(tc.remove)
			assert.True(t, ok)
			got, ok := tc.owner(&rs)
			require.True(t, ok)
			assert.Equal(t, uint32(2), got.LocalIndex)
			_, ok = rs.QueryRelayForByIdx(2)
			assert.True(t, ok)
			_, ok = rs.QueryRelayForByIdx(1)
			assert.False(t, ok)
		})
	}
}

func TestHostMapPairOfMutual(t *testing.T) {
	hm := newHostMap(test.NewLogger())
	hiA, hiB := newChainTestHost("10.0.0.1"), newChainTestHost("10.0.0.2")
	pa, pb := netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")
	hiA.relayState.InsertRelay(pa, 1, &Relay{Type: ForwardingType, LocalIndex: 1, PeerAddr: pa})
	hiB.relayState.InsertRelay(pb, 2, &Relay{Type: ForwardingType, LocalIndex: 2, PeerAddr: pb})
	hm.Relays[1], hm.Relays[2] = hiA, hiB

	ra, _ := hiA.relayState.QueryRelayForByIdx(1)
	_, _, ok := hm.pairOf(ra)
	assert.False(t, ok, "no pair set yet")

	require.True(t, hm.PairRelays(hiA, 1, hiB, 2))
	ra, _ = hiA.relayState.QueryRelayForByIdx(1)
	hi, rb, ok := hm.pairOf(ra)
	require.True(t, ok)
	assert.Same(t, hiB, hi)
	assert.Equal(t, uint32(2), rb.LocalIndex)

	// Index 2 goes away and comes back as an unrelated relay.
	hiB.relayState.RemoveRelayByIdx(2)
	hiB.relayState.InsertRelay(pb, 2, &Relay{Type: ForwardingType, LocalIndex: 2, PeerAddr: pb})
	_, _, ok = hm.pairOf(ra)
	assert.False(t, ok, "reused index is not our pair")

	// Index 2 gone from the hostmap.
	delete(hm.Relays, 2)
	_, _, ok = hm.pairOf(ra)
	assert.False(t, ok)

	hiA.relayState.ClearPair(1)
	ra, _ = hiA.relayState.QueryRelayForByIdx(1)
	assert.False(t, ra.HasPair)
}

func TestHostMapAddChainRelay(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	hi := newChainTestHost("10.0.0.9")
	hm.unlockedAddHostInfo(hi, &Interface{})
	key := ck("10.0.0.1", "10.0.0.2")

	_, err := hm.AddChainRelay(l, hi, chainKey{}, hi.vpnAddrs[0], nil, Requested)
	assert.Error(t, err)

	idx, err := hm.AddChainRelay(l, hi, key, key.from, nil, Requested)
	require.NoError(t, err)
	assert.Same(t, hi, hm.QueryRelayIndex(idx))
	r, ok := hi.relayState.QueryChainRelay(key)
	require.True(t, ok)
	assert.True(t, r.ChainLink && r.InChain())
	_, ok = hi.relayState.QueryRelayForByIp(key.from)
	assert.False(t, ok)
}
