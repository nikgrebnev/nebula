package nebula

import (
	"net/netip"
)

// migrateAction says what happens to one relay record when its tunnel is
// replaced by a new one to the same host.
type migrateAction int

const (
	// migrateAsIs is the lm8 rule, also for the terminal record of an
	// endpoint that ordered a chain and for the far half of a chain at R2.
	migrateAsIs migrateAction = iota
	// migrateSkip leaves the record to the node that owns the chain: it
	// repeats the order over the new tunnel.
	migrateSkip
	// migrateChainLink moves the link R1 keeps on its tunnel to R2.
	migrateChainLink
)

// chainMigration is the table of README Р16 for a tunnel change. oldHost is the
// host the replaced tunnel leads to. A one-hop request for a chain record would
// make the other end build a plain relay with the wrong ends (R2 would file
// A -> R1), so the records of a chain are either moved with a request of their
// own or left for the endpoint to order again.
//
//	record                          where we are                 action
//	link, PeerAddr == Chain.from    R1, tunnel to R2 changed     move, ask R2 with Transits 1
//	link, PeerAddr == Chain.to      R2, tunnel to R1 changed     skip: R1 repeats
//	half, host == Chain.from        R1, tunnel to A changed      skip: A repeats
//	half, host == Chain.to          R2, tunnel to B changed      as lm8 (From A, To B)
//	terminal with ChainNext         A, tunnel to R1 changed      as lm8, with ChainNext
func chainMigration(r *Relay, oldHost netip.Addr) migrateAction {
	if !r.InChain() {
		return migrateAsIs
	}
	if r.ChainLink {
		if r.PeerAddr == r.Chain.from {
			return migrateChainLink
		}
		return migrateSkip
	}
	if oldHost == r.Chain.to {
		return migrateAsIs
	}
	return migrateSkip
}

// migrateChainLink moves the link of a chain from the old tunnel to R2 to the
// new one: a new link filed under the same key, paired with the half toward A,
// and a request to R2 like the one that built the chain.
func (cm *connectionManager) migrateChainLink(r *Relay, newhostinfo *HostInfo) {
	if _, _, ok := cm.hostMap.pairOf(r); !ok {
		// The half toward A is gone, so there is no chain to carry on.
		return
	}
	existing, found := newhostinfo.relayState.QueryChainRelay(r.Chain)
	var index uint32
	if found {
		index = existing.LocalIndex
		cm.repairForwardingPair(r, newhostinfo, index)
		if existing.State != Requested {
			return
		}
	} else {
		var ok bool
		if index, ok = cm.addMigratedLink(r, newhostinfo); !ok {
			return
		}
	}
	cm.sendMigrationRequest(newhostinfo, index, r.Chain.from, r.Chain.to, netip.Addr{}, 1)
}

// addMigratedLink files the link on the new tunnel, pairs it with the half
// toward A and reports whether the request has to go out.
func (cm *connectionManager) addMigratedLink(r *Relay, newhostinfo *HostInfo) (uint32, bool) {
	if !cm.relayWasUsed(r) {
		return 0, false
	}
	index, err := cm.hostMap.AddChainRelay(cm.l, newhostinfo, r.Chain, r.PeerAddr, nil, Requested)
	if err != nil {
		cm.l.Error("failed to migrate a chain link to the new hostinfo", "error", err)
		return 0, false
	}
	cm.repairForwardingPair(r, newhostinfo, index)
	return index, true
}
