package nebula

import (
	"net/netip"
	"slices"
	"time"
)

// detoursForAttempt is how many map relays join a handshake attempt.
// None before the third: announced relays and the direct path get their
// chance first. Then one more per attempt, so we never fire several new
// relays at once (24.08.2026: four relays delivered one handshake within
// a millisecond and each answer killed the session the previous one made).
func detoursForAttempt(attempt int64) int {
	return int(min(max(attempt-2, 0), maxMapRelays))
}

// withDetours appends map relays after the announced ones. base belongs
// to the remote list and must not be modified.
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

// addMapRelays extends the relays a handshake tries with transits from our
// copy of the map (relay.use_map). Announced relays stay first. The list
// grows by one per attempt from the third, so the "Attempt to relay through
// hosts" Info line (deduplicated through hh.lastRelays) fires at most three
// extra times per handshake.
func (rm *relayManager) addMapRelays(f *Interface, vpnIp netip.Addr, base []netip.Addr, attempt int64, now time.Time) []netip.Addr {
	if !rm.GetUseMap() || f.lightHouse == nil {
		return base
	}
	n := detoursForAttempt(attempt)
	if n == 0 {
		return base
	}
	return withDetours(base, f.lightHouse.detourRelays(vpnIp, now, n), n)
}
