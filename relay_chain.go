package nebula

import (
	"errors"
	"log/slog"
	"net/netip"
)

// chainKey identifies a 2-hop relay chain by its endpoint pair (from, to).
// Inter-relay chain links cannot be keyed by a single peer address because
// multiple unrelated chains may share the same pair of transit relays.
type chainKey struct{ from, to netip.Addr }

func (k chainKey) valid() bool { return k.from.IsValid() && k.to.IsValid() }

// InsertChainRelay stores an inter-relay chain link keyed by r.Chain.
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

// RemoveChainRelay removes the chain link for k and returns its local index.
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

// CopyChainRelays returns copies of live chain links (skipping Disestablished
// links so dead entries do not inflate control counts).
func (rs *RelayState) CopyChainRelays() []*Relay {
	rs.RLock()
	defer rs.RUnlock()
	out := make([]*Relay, 0, len(rs.chain))
	for _, r := range rs.chain {
		if r.State == Disestablished {
			continue
		}
		c := *r
		out = append(out, &c)
	}
	return out
}

// SetPair links localIdx to partner relay index pairIdx.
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

// SetChainNext records the requested second relay hop on a terminal relay entry.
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

// unlockedNewRelayIndex allocates a free relay index for hi. Caller holds hm.Lock.
func (hm *HostMap) unlockedNewRelayIndex(l *slog.Logger, hi *HostInfo) (uint32, error) {
	for range 32 {
		index, err := generateIndex(l)
		if err != nil {
			return 0, err
		}
		if _, taken := hm.Relays[index]; taken {
			continue
		}
		if !hm.unlockedMakePrimary(hi) {
			return 0, errors.New("relay hostinfo is no longer in the hostmap")
		}
		hm.Relays[index] = hi
		return index, nil
	}
	return 0, errors.New("failed to generate unique localIndexId")
}

// AddChainRelay allocates a forwarding chain link on hi keyed by (from, to).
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

// PairRelays links two forwarding relay halves symmetrically.
func (hm *HostMap) PairRelays(hiA *HostInfo, idxA uint32, hiB *HostInfo, idxB uint32) bool {
	okA := hiA.relayState.SetPair(idxA, idxB)
	okB := hiB.relayState.SetPair(idxB, idxA)
	return okA && okB
}

func (hm *HostMap) pairOf(r *Relay) (*HostInfo, *Relay, bool) {
	hm.RLock()
	defer hm.RUnlock()
	return hm.unlockedPairOf(r)
}

// unlockedPairOf verifies that the partner half still points back at r,
// guarding against recycled relay indices.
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
