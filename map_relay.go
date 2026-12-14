package nebula

import (
	"net/netip"
	"slices"
	"time"
)

// detoursForAttempt returns how many map-discovered relays join a handshake
// attempt. Attempts 0..2 give direct paths and announced relays first priority;
// subsequent attempts add one map relay at a time so multiple relays do not
// deliver competing handshake responses simultaneously.
func detoursForAttempt(attempt int64) int {
	return int(min(max(attempt-2, 0), maxMapRelays))
}

// withDetours appends up to n distinct map relays after base without mutating base.
func withDetours(base, fromMap []netip.Addr, n int) []netip.Addr {
	if n <= 0 || len(fromMap) == 0 {
		return base
	}
	out := slices.Clone(base)
	added := 0
	for _, r := range fromMap {
		if added == n {
			break
		}
		if slices.Contains(base, r) {
			continue
		}
		out = append(out, r)
		added++
	}
	return out
}

// addMapRelays extends a handshake's candidate relays with detours from the
// local link map when relay.use_map is enabled. Announced relays remain first,
// and up to one additional distinct map relay is added per retry starting at
// attempt 3.
func (rm *relayManager) addMapRelays(f *Interface, vpnIp netip.Addr, base []netip.Addr, attempt int64, now time.Time) []netip.Addr {
	if !rm.GetUseMap() || f.lightHouse == nil {
		return base
	}
	n := detoursForAttempt(attempt)
	if n == 0 {
		return base
	}
	return withDetours(base, f.lightHouse.detourRelays(vpnIp, now, maxMapRelays), n)
}
