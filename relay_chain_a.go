package nebula

import (
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

// chainAfterAttempts is the handshake retry threshold before requesting a
// 2-hop chain, giving direct remotes and single-hop relays first priority.
const chainAfterAttempts = 5

// chainDue reports whether the handshake has waited long enough (or has no
// direct remotes or single-hop relays to try) to request a 2-hop chain.
func chainDue(hh *HandshakeHostInfo, relays []netip.Addr) bool {
	return hh.counter >= chainAfterAttempts || (len(hh.lastRemotes) == 0 && len(relays) == 0)
}

// chainUsable checks that neither relay of d is self, target, or already a
// single-hop relay for this peer.
func (rm *relayManager) chainUsable(f *Interface, hostinfo *HostInfo, target netip.Addr, d detour) bool {
	for _, r := range [2]netip.Addr{d.Relay, d.Chain} {
		if r == target || f.myVpnAddrsTable.Contains(r) {
			return false
		}
	}
	used := hostinfo.relayState.CopyRelayIps()
	return !slices.Contains(used, d.Relay) && !slices.Contains(used, d.Chain)
}

// startChains requests 2-hop chains for vpnIp from local chain detours once
// direct and single-hop attempts have had their chance (or none exist).
func (rm *relayManager) startChains(f *Interface, vpnIp netip.Addr, hh *HandshakeHostInfo, relays []netip.Addr, now, later [][]byte) {
	if !rm.GetUseChains() || !rm.GetUseRelays() || !chainDue(hh, relays) {
		return
	}
	hostinfo := hh.hostinfo
	hl := hostinfo.logger(rm.l)
	for _, d := range f.lightHouse.chainDetours(vpnIp, time.Now(), maxChainsPerTarget) {
		if !rm.chainUsable(f, hostinfo, vpnIp, d) {
			continue
		}
		rm.startChain(f, hl, vpnIp, hh, d, relays, now, later)
	}
}

func (rm *relayManager) startChain(f *Interface, hl *slog.Logger, vpnIp netip.Addr, hh *HandshakeHostInfo, d detour, relays []netip.Addr, now, later [][]byte) {
	hiR1 := rm.hostmap.QueryVpnAddr(d.Relay)
	if hiR1 == nil || !hiR1.GetRemote().IsValid() {
		rm.handshakeWith(f, d.Relay)
		return
	}
	rec, ok := hiR1.relayState.QueryRelayForByIp(vpnIp)
	if ok && rec.State == Established && rec.ChainNext == d.Chain {
		// Relays already in the single-hop list transmit handshake packets in StartRelays.
		if !slices.Contains(relays, d.Relay) {
			if f.handshakeManager != nil {
				_ = f.handshakeManager.sendFragmented(now, later, func(p []byte) error {
					f.sendHandshakeVia(hiR1, rec, p)
					return nil
				}, hh.repairOwner())
			} else if len(now) > 0 {
				f.SendVia(hiR1, rec, now[0], make([]byte, 12), make([]byte, mtu), false, 0)
			}
		}
		return
	}
	rm.requestChainRelay(f, hl, slog.LevelDebug, hiR1, vpnIp, d.Chain)
}
