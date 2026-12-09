package nebula

import (
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

// chainAfterAttempts is how many handshake attempts pass before a chain is
// ordered. Five attempts are about 1.5 s at the usual try_interval of 100 ms:
// by then the direct path and the one-hop relays have had their chance to
// answer, and a chain (README Р18) is the last resort.
const chainAfterAttempts = 5

// chainDue says whether the handshake has gone on long enough, or has nothing
// else left to try, so that a chain may be ordered.
func chainDue(hh *HandshakeHostInfo, relays []netip.Addr) bool {
	return hh.counter >= chainAfterAttempts || (len(hh.lastRemotes) == 0 && len(relays) == 0)
}

// chainUsable applies the rules of Р18 to one detour: neither relay may be the
// target or ourselves, and neither may already carry a one-hop relay for this
// peer, since the chain has to be a different path.
func (rm *relayManager) chainUsable(f *Interface, hostinfo *HostInfo, target netip.Addr, d detour) bool {
	for _, r := range [2]netip.Addr{d.Relay, d.Chain} {
		if r == target || f.myVpnAddrsTable.Contains(r) {
			return false
		}
	}
	used := hostinfo.relayState.CopyRelayIps()
	return !slices.Contains(used, d.Relay) && !slices.Contains(used, d.Chain)
}

// startChains orders chains to vpnIp from our own two-relay detours once the
// handshake has tried everything else. It must run before StartRelays'
// early return: a chain is needed exactly when there is no one-hop relay.
func (rm *relayManager) startChains(f *Interface, vpnIp netip.Addr, hh *HandshakeHostInfo, relays []netip.Addr, stage0 []byte) {
	if !rm.GetUseChains() || !rm.GetUseRelays() || !chainDue(hh, relays) {
		return
	}
	hostinfo := hh.hostinfo
	hl := hostinfo.logger(rm.l)
	for _, d := range f.lightHouse.chainDetours(vpnIp, time.Now(), maxChainsPerTarget) {
		if !rm.chainUsable(f, hostinfo, vpnIp, d) {
			continue
		}
		rm.startChain(f, hl, vpnIp, d, relays, stage0)
	}
}

// startChain moves one chain a step further: tunnel to R1, then the order, then
// the stage 0 packet once the chain is established.
func (rm *relayManager) startChain(f *Interface, hl *slog.Logger, vpnIp netip.Addr, d detour, relays []netip.Addr, stage0 []byte) {
	hiR1 := rm.hostmap.QueryVpnAddr(d.Relay)
	if hiR1 == nil || !hiR1.GetRemote().IsValid() {
		rm.handshakeWith(f, d.Relay)
		return
	}
	rec, ok := hiR1.relayState.QueryRelayForByIp(vpnIp)
	if ok && rec.State == Established && rec.ChainNext == d.Chain {
		// A relay in the one-hop list sends stage 0 in StartRelays' own loop.
		if !slices.Contains(relays, d.Relay) {
			f.SendVia(hiR1, rec, stage0, make([]byte, 12), make([]byte, mtu), false, 0)
		}
		return
	}
	rm.requestChainRelay(f, hl, slog.LevelDebug, hiR1, vpnIp, d.Chain)
}
