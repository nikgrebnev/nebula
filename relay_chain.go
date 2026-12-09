package nebula

import (
	"errors"
	"log/slog"
	"net/netip"
)

// chainKey names one chain by its endpoints. A relay in the middle of a
// chain has no address of its own to file the entry under: the next hop is
// another relay, and many chains can cross the same pair of relays.
type chainKey struct{ from, to netip.Addr }

func (k chainKey) valid() bool { return k.from.IsValid() && k.to.IsValid() }

// store files a relay copy in every index it belongs to. All mutators go
// through it, so a chain link never lands in relayForByAddr. The caller holds
// the RelayState lock.
func (rs *RelayState) store(r *Relay) {
	rs.relayForByIdx[r.LocalIndex] = r
	if r.ChainLink {
		if rs.chain == nil {
			rs.chain = map[chainKey]*Relay{}
		}
		rs.chain[r.Chain] = r
		return
	}
	rs.relayForByAddr[r.PeerAddr] = r
}

// InsertChainRelay files a chain link. It must carry a valid chain key.
func (rs *RelayState) InsertChainRelay(r *Relay) {
	if !r.ChainLink || !r.Chain.valid() {
		return
	}
	rs.Lock()
	defer rs.Unlock()
	rs.store(r)
}

func (rs *RelayState) QueryChainRelay(k chainKey) (*Relay, bool) {
	rs.RLock()
	defer rs.RUnlock()
	r, ok := rs.chain[k]
	return r, ok
}

// RemoveChainRelay drops the link for k and returns its local index, so the
// caller can release it from HostMap.Relays as well.
func (rs *RelayState) RemoveChainRelay(k chainKey) (uint32, bool) {
	rs.Lock()
	defer rs.Unlock()
	r, ok := rs.chain[k]
	if !ok {
		return 0, false
	}
	rs.unlockedRemove(r)
	return r.LocalIndex, true
}

// CopyChainRelays returns copies of the chain links, for status and teardown.
func (rs *RelayState) CopyChainRelays() []*Relay {
	rs.RLock()
	defer rs.RUnlock()
	out := make([]*Relay, 0, len(rs.chain))
	for _, r := range rs.chain {
		c := *r
		out = append(out, &c)
	}
	return out
}

// SetPair records pairIdx as the other half of the relay at localIdx.
func (rs *RelayState) SetPair(localIdx, pairIdx uint32) bool {
	rs.Lock()
	defer rs.Unlock()
	r, ok := rs.relayForByIdx[localIdx]
	if !ok {
		return false
	}
	c := *r
	c.PairIdx, c.HasPair = pairIdx, true
	rs.store(&c)
	return true
}

func (rs *RelayState) ClearPair(localIdx uint32) {
	rs.Lock()
	defer rs.Unlock()
	if r, ok := rs.relayForByIdx[localIdx]; ok {
		c := *r
		c.PairIdx, c.HasPair = 0, false
		rs.store(&c)
	}
}

// SetChainNext marks the relay kept for peer as asked to hand the request on
// to next.
func (rs *RelayState) SetChainNext(peer netip.Addr, next netip.Addr) bool {
	rs.Lock()
	defer rs.Unlock()
	r, ok := rs.relayForByAddr[peer]
	if !ok {
		return false
	}
	c := *r
	c.ChainNext = next
	rs.store(&c)
	return true
}

// unlockedNewRelayIndex picks a free relay index and claims it for hi. The
// caller holds hm.Lock.
func (hm *HostMap) unlockedNewRelayIndex(l *slog.Logger, hi *HostInfo) (uint32, error) {
	for range 32 {
		index, err := generateIndex(l)
		if err != nil {
			return 0, err
		}
		if _, taken := hm.Relays[index]; taken {
			continue
		}
		// Only the primary hostinfo is pointed to by the relay logic, so a
		// relay on an unlinked one could never carry traffic and its Relays
		// entry could never be reclaimed.
		if !hm.unlockedMakePrimary(hi) {
			return 0, errors.New("relay hostinfo is no longer in the hostmap")
		}
		hm.Relays[index] = hi
		return index, nil
	}
	return 0, errors.New("failed to generate unique localIndexId")
}

// AddChainRelay is AddRelay for the link of a chain: a forwarding relay on hi
// filed under key, not under the peer address.
func (hm *HostMap) AddChainRelay(l *slog.Logger, hi *HostInfo, key chainKey, peer netip.Addr, remoteIdx *uint32, state int) (uint32, error) {
	if !key.valid() {
		return 0, errors.New("invalid chain key")
	}
	hm.Lock()
	defer hm.Unlock()
	index, err := hm.unlockedNewRelayIndex(l, hi)
	if err != nil {
		return 0, err
	}
	r := Relay{
		Type:       ForwardingType,
		State:      state,
		LocalIndex: index,
		PeerAddr:   peer,
		Chain:      key,
		ChainLink:  true,
	}
	if remoteIdx != nil {
		r.RemoteIndex = *remoteIdx
	}
	hi.relayState.InsertChainRelay(&r)
	return index, nil
}

// PairRelays makes two relay halves point at each other. It reports whether
// both halves were found.
func (hm *HostMap) PairRelays(hiA *HostInfo, idxA uint32, hiB *HostInfo, idxB uint32) bool {
	okA := hiA.relayState.SetPair(idxA, idxB)
	okB := hiB.relayState.SetPair(idxB, idxA)
	return okA && okB
}

// pairOf finds the other half of a forwarding relay.
func (hm *HostMap) pairOf(r *Relay) (*HostInfo, *Relay, bool) {
	hm.RLock()
	defer hm.RUnlock()
	return hm.unlockedPairOf(r)
}

// unlockedPairOf checks that the pair points back at r. An index can leave
// and come back as a different relay, and such a pair is dead, not ours.
func (hm *HostMap) unlockedPairOf(r *Relay) (*HostInfo, *Relay, bool) {
	if !r.HasPair {
		return nil, nil, false
	}
	hi, ok := hm.Relays[r.PairIdx]
	if !ok {
		return nil, nil, false
	}
	pr, ok := hi.relayState.QueryRelayForByIdx(r.PairIdx)
	if !ok || !pr.HasPair || pr.PairIdx != r.LocalIndex {
		return nil, nil, false
	}
	return hi, pr, true
}
