package nebula

import (
	"net/netip"
	"testing"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPairedRelays builds the middle of a one-hop transit: a half on the tunnel
// to the sender (index 1, PeerAddr = target) and a half on the tunnel to the
// target (index 2, PeerAddr = sender).
func newPairedRelays(t *testing.T) (hm *HostMap, sender, target *HostInfo) {
	hm = newHostMap(test.NewLogger())
	sender, target = newChainTestHost("10.0.0.1"), newChainTestHost("10.0.0.2")
	hm.Hosts[sender.vpnAddrs[0]] = sender
	hm.Hosts[target.vpnAddrs[0]] = target
	sender.relayState.InsertRelay(target.vpnAddrs[0], 1, &Relay{Type: ForwardingType, State: Established, LocalIndex: 1, PeerAddr: target.vpnAddrs[0]})
	target.relayState.InsertRelay(sender.vpnAddrs[0], 2, &Relay{Type: ForwardingType, State: Established, LocalIndex: 2, PeerAddr: sender.vpnAddrs[0]})
	hm.Relays[1], hm.Relays[2] = sender, target
	return hm, sender, target
}

func TestForwardTargetByPair(t *testing.T) {
	tests := []struct {
		name      string
		pair      bool
		chain     bool
		wantErr   error
		wantFound bool
	}{
		{"pair leads where the address leads", true, false, nil, true},
		{"no pair falls back to the address", false, false, nil, true},
		{"chain without a pair is refused", false, true, errChainNoPair, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hm, sender, target := newPairedRelays(t)
			if tc.pair {
				require.True(t, hm.PairRelays(sender, 1, target, 2))
			}
			f := &Interface{hostMap: hm, l: test.NewLogger()}
			relay, _ := sender.relayState.QueryRelayForByIdx(1)
			if tc.chain {
				c := *relay
				c.Chain, c.ChainLink = ck("10.0.0.5", "10.0.0.2"), true
				relay = &c
			}

			hi, r, err := f.forwardTarget(sender, relay)
			if !tc.wantFound {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Same(t, target, hi)
			assert.Equal(t, uint32(2), r.LocalIndex)
			// The address lookup gives the same answer as the pair.
			ahi, ar, err := hm.QueryVpnAddrsForwardingFor(sender.vpnAddrs, relay.PeerAddr)
			require.NoError(t, err)
			assert.Same(t, ahi, hi)
			assert.Equal(t, ar.LocalIndex, r.LocalIndex)
		})
	}
}

func TestDisestablishMarksPairedHalf(t *testing.T) {
	hm, sender, target := newPairedRelays(t)
	require.True(t, hm.PairRelays(sender, 1, target, 2))
	// A decoy hostinfo is what the address lookup finds for the target, and it
	// holds a relay under the sender's address. The pair, not the address,
	// picks the victim.
	decoy := newChainTestHost("10.0.0.2")
	decoy.relayState.InsertRelay(sender.vpnAddrs[0], 3, &Relay{Type: ForwardingType, State: Established, LocalIndex: 3, PeerAddr: sender.vpnAddrs[0]})
	hm.Hosts[decoy.vpnAddrs[0]] = decoy
	hm.Relays[3] = decoy

	// The sender tunnel goes down: only the half at index 2 is marked.
	hm.Lock()
	hm.unlockedDisestablishVpnAddrRelayFor(sender)
	hm.Unlock()

	r2, _ := target.relayState.QueryRelayForByIdx(2)
	assert.Equal(t, Disestablished, r2.State)
	r3, _ := decoy.relayState.QueryRelayForByIdx(3)
	assert.Equal(t, Established, r3.State)
	r1, _ := sender.relayState.QueryRelayForByIdx(1)
	assert.Equal(t, Established, r1.State, "the half on the downed tunnel is not touched here")
}

func TestDisestablishWithoutPairUsesAddress(t *testing.T) {
	hm, sender, target := newPairedRelays(t)
	hm.Lock()
	hm.unlockedDisestablishVpnAddrRelayFor(sender)
	hm.Unlock()
	r2, _ := target.relayState.QueryRelayForByIdx(2)
	assert.Equal(t, Disestablished, r2.State)
}

func TestMigrateRelayUsedRepairs(t *testing.T) {
	hm, sender, target := newPairedRelays(t)
	require.True(t, hm.PairRelays(sender, 1, target, 2))
	cm := &connectionManager{hostMap: hm}

	// The tunnel to the target is replaced by a new HostInfo with a new half.
	newTarget := newChainTestHost("10.0.0.2")
	newTarget.relayState.InsertRelay(netip.MustParseAddr("10.0.0.1"), 4, &Relay{Type: ForwardingType, State: Requested, LocalIndex: 4, PeerAddr: netip.MustParseAddr("10.0.0.1")})
	hm.Relays[4] = newTarget
	old, _ := target.relayState.QueryRelayForByIdx(2)

	cm.repairForwardingPair(old, newTarget, 4)

	nr, _ := newTarget.relayState.QueryRelayForByIdx(4)
	sr, _ := sender.relayState.QueryRelayForByIdx(1)
	assert.True(t, nr.HasPair && sr.HasPair)
	assert.Equal(t, uint32(1), nr.PairIdx)
	assert.Equal(t, uint32(4), sr.PairIdx)
	_, _, ok := hm.pairOf(nr)
	assert.True(t, ok, "new half resolves its pair")
	_, _, ok = hm.pairOf(sr)
	assert.True(t, ok, "other half resolves the new half")

	// A second call changes nothing.
	cm.repairForwardingPair(old, newTarget, 4)
	sr2, _ := sender.relayState.QueryRelayForByIdx(1)
	assert.Equal(t, uint32(4), sr2.PairIdx)

	// A terminal half has no pair to repair.
	cm.repairForwardingPair(&Relay{Type: TerminalType, LocalIndex: 9}, newTarget, 4)
}

func TestClearPairedHalfOnRemove(t *testing.T) {
	hm, sender, target := newPairedRelays(t)
	require.True(t, hm.PairRelays(sender, 1, target, 2))
	rm := &relayManager{hostmap: hm}
	rm.l = test.NewLogger()

	rm.removeHalf(sender, 1)

	r2, _ := target.relayState.QueryRelayForByIdx(2)
	assert.False(t, r2.HasPair)
	_, _, ok := hm.pairOf(r2)
	assert.False(t, ok)
	assert.Nil(t, hm.QueryRelayIndex(1))
}

func TestForwardTargetPairNotEstablishedFallsBack(t *testing.T) {
	hm, sender, target := newPairedRelays(t)
	// The paired half is a fresh one, still PeerRequested, on a new tunnel;
	// the Established half on the old tunnel is what the address finds.
	fresh := newChainTestHost("10.0.0.2")
	fresh.relayState.InsertRelay(sender.vpnAddrs[0], 5, &Relay{Type: ForwardingType, State: PeerRequested, LocalIndex: 5, PeerAddr: sender.vpnAddrs[0]})
	hm.Relays[5] = fresh
	hm.Hosts[fresh.vpnAddrs[0]] = fresh
	hm.moreHosts[fresh.vpnAddrs[0]] = []*HostInfo{fresh, target}
	require.True(t, hm.PairRelays(sender, 1, fresh, 5))

	f := &Interface{hostMap: hm, l: test.NewLogger()}
	relay, _ := sender.relayState.QueryRelayForByIdx(1)
	hi, r, err := f.forwardTarget(sender, relay)
	require.NoError(t, err)
	assert.Same(t, target, hi)
	assert.Equal(t, uint32(2), r.LocalIndex)
}

// TestLivePairOfSurvivesRehandshake verifies that livePairOf keeps forwarding
// active chain traffic over the still-alive old tunnel after a rehandshake
// swaps hm.Hosts, switches to the new tunnel once an Established replacement
// exists, and stops once the old tunnel is pending deletion or removed.
func TestLivePairOfSurvivesRehandshake(t *testing.T) {
	hm := newHostMap(test.NewLogger())
	a := newChainTestHost("10.0.0.1")
	oldR2 := newChainTestHost("10.0.0.2")
	newR2 := newChainTestHost("10.0.0.2")
	a.localIndexId, oldR2.localIndexId, newR2.localIndexId = 10, 20, 21
	hm.Indexes[10], hm.Indexes[20], hm.Indexes[21] = a, oldR2, newR2
	hm.Hosts[a.vpnAddrs[0]] = a
	hm.Hosts[newR2.vpnAddrs[0]] = newR2 // rehandshake already promoted newR2

	key := ck("10.0.0.1", "10.0.0.3")
	a.relayState.InsertRelay(key.to, 1, &Relay{Type: ForwardingType, State: Established, LocalIndex: 1, PeerAddr: key.to, Chain: key})
	oldR2.relayState.InsertChainRelay(&Relay{Type: ForwardingType, State: Established, LocalIndex: 2, PeerAddr: key.from, Chain: key, ChainLink: true})
	hm.Relays[1], hm.Relays[2] = a, oldR2
	require.True(t, hm.PairRelays(a, 1, oldR2, 2))
	rA, _ := a.relayState.QueryRelayForByIdx(1)

	// Before migration finishes: oldR2 is alive in Indexes -> traffic keeps flowing on oldR2.
	hi, pr, ok := hm.livePairOf(rA)
	require.True(t, ok, "live old tunnel must keep forwarding chain until migrated")
	assert.Same(t, oldR2, hi)
	assert.Equal(t, uint32(2), pr.LocalIndex)

	// Once newR2 has an Established link for the chain, livePairOf switches to newR2.
	newR2.relayState.InsertChainRelay(&Relay{Type: ForwardingType, State: Established, LocalIndex: 3, PeerAddr: key.from, Chain: key, ChainLink: true})
	hm.Relays[3] = newR2
	hi, pr, ok = hm.livePairOf(rA)
	require.True(t, ok)
	assert.Same(t, newR2, hi)
	assert.Equal(t, uint32(3), pr.LocalIndex)

	// Without an Established replacement, pendingDeletion stops using oldR2.
	newR2.relayState.RemoveRelayByIdx(3)
	oldR2.setPendingDeletion(true)
	_, _, ok = hm.livePairOf(rA)
	assert.False(t, ok, "old tunnel pending deletion must not be used")
}
