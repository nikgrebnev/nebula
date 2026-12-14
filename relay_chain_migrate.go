package nebula

import (
	"net/netip"
)

// migrateAction describes how a relay entry behaves when its underlying tunnel
// is replaced by a new tunnel to the same peer.
type migrateAction int

const (
	// migrateAsIs uses standard single-hop migration (also used for an
	// initiator's terminal chain record and R2's forwarding half facing B).
	migrateAsIs migrateAction = iota
	// migrateSkip leaves the entry for the upstream owner to re-request on the new tunnel.
	migrateSkip
	// migrateChainLink migrates R1's inter-relay chain link onto the new tunnel to R2.
	migrateChainLink
)

// chainMigration selects the migration policy for relay record r on oldHost:
//
//	record                          role                         action
//	link, PeerAddr == Chain.from    R1, tunnel to R2 replaced    migrateChainLink (Transits=1)
//	link, PeerAddr == Chain.to      R2, tunnel to R1 replaced    migrateSkip (R1 re-requests)
//	half, host == Chain.from        R1, tunnel to A replaced     migrateSkip (A re-requests)
//	half, host == Chain.to          R2, tunnel to B replaced     migrateAsIs (plain From=A, To=B)
//	terminal with ChainNext         A, tunnel to R1 replaced     migrateAsIs (carrying ChainNext)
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

// migrateChainLink moves R1's chain link from the old tunnel to R2 onto
// newhostinfo, re-pairs it with the half facing A, and re-sends the Transits=1
// request to R2.
func (cm *connectionManager) migrateChainLink(r *Relay, newhostinfo *HostInfo) {
	if rm := cm.intf.relayManager; rm != nil && (!rm.GetAmRelay() || !rm.isChainPeer(newhostinfo.vpnAddrs[0])) {
		return
	}
	existing, found := newhostinfo.relayState.QueryChainRelay(r.Chain)
	var index uint32
	if found {
		index = existing.LocalIndex
		if _, _, ok := cm.hostMap.pairOf(existing); !ok {
			if _, _, ok := cm.hostMap.pairOf(r); !ok {
				return
			}
			cm.repairForwardingPair(r, newhostinfo, index)
		}
		if existing.State != Requested {
			return
		}
	} else {
		if _, _, ok := cm.hostMap.pairOf(r); !ok {
			return
		}
		var ok bool
		if index, ok = cm.addMigratedLink(r, newhostinfo); !ok {
			return
		}
	}
	cm.sendMigrationRequest(newhostinfo, index, r.Chain.from, r.Chain.to, netip.Addr{}, 1)
}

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
