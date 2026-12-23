package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"time"
)

// mapPushWarnEvery rate-limits debug log lines for MapPush from non-lighthouses.
const mapPushWarnEvery = time.Minute

// routeMap returns the linkMap this host computes detours from: linkMap on a
// lighthouse, or the lighthouse-pushed nodeMap on a regular node.
func (lh *LightHouse) routeMap() *linkMap {
	if lh == nil {
		return nil
	}
	if lh.linkMap != nil {
		return lh.linkMap
	}
	return lh.nodeMap
}

// handleMapPush applies a row pushed by one of our configured lighthouses.
// Messages from non-lighthouses are dropped so arbitrary peers cannot steer
// local detour selection.
func (lhh *LightHouseHandler) handleMapPush(n *NebulaMeta, fromVpnAddrs []netip.Addr, now time.Time) {
	lh := lhh.lh
	if lh.nodeMap == nil || len(fromVpnAddrs) == 0 || n.Details == nil {
		return
	}
	if !lh.IsAnyLighthouseAddr(fromVpnAddrs) {
		lh.warnMapPushStranger(lhh.l, fromVpnAddrs[0], now)
		return
	}
	origin := protoAddrOrZero(n.Details.Origin)
	if !origin.IsValid() || origin.IsUnspecified() {
		return
	}
	// Our own row is populated locally by linkReporter; ignore older copies from lighthouses.
	if lh.isMyVpnAddr(origin) {
		return
	}
	flags := n.Details.Flags
	if lh.isIsolatedExitAddr(origin) {
		flags &^= linkFlagExitNat | linkFlagAmRelay | linkFlagChainReady
	}
	lh.nodeMap.apply(origin, n.Details.Seq, flags, n.Details.Links, now)
	if n.Details.OriginName != "" {
		lh.nodeMap.setOriginName(origin, n.Details.OriginName)
	}
}

func (lh *LightHouse) warnMapPushStranger(l *slog.Logger, from netip.Addr, now time.Time) {
	if !l.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	last := lh.lastMapPushWarn.Load()
	if now.UnixNano()-last < int64(mapPushWarnEvery) || !lh.lastMapPushWarn.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	l.Debug("Ignoring MapPush from a host that is not a lighthouse", "from", from)
}

// detourRecompute bounds how often a process recomputes its detour table.
const detourRecompute = 5 * time.Second

type detourSnap struct {
	at time.Time
	by map[netip.Addr][]detour
}

// selfAddr returns this host's primary VPN address, or an invalid Addr if none.
func (lh *LightHouse) selfAddr() netip.Addr {
	if lh == nil || len(lh.myVpnNetworks) == 0 {
		return netip.Addr{}
	}
	return lh.myVpnNetworks[0].Addr()
}

// detourSnapshot returns the cached detour snapshot or recomputes it from an
// immutable copy of routeMap. Because computeDetours is pure, concurrent
// recomputations are safe and lock-free.
func (lh *LightHouse) detourSnapshot(now time.Time) *detourSnap {
	if lh == nil {
		return nil
	}
	if s := lh.detours.Load(); s != nil && now.Sub(s.at) < detourRecompute {
		return s
	}
	rm := lh.routeMap()
	rm.expireIfDue(now)
	rows := rm.snapshot(now)
	s := &detourSnap{at: now, by: computeDetours(rows, lh.selfAddr(), now)}
	lh.detours.Store(s)
	return s
}

// detourRelays returns up to max cheapest single-relay detours to target
// (skipping 2-hop chains, which are queried explicitly via chainDetours).
func (lh *LightHouse) detourRelays(target netip.Addr, now time.Time, max int) []netip.Addr {
	if lh == nil || max <= 0 {
		return nil
	}
	var out []netip.Addr
	for _, d := range lh.detourSnapshot(now).by[target] {
		if d.Chain.IsValid() {
			continue
		}
		if out = append(out, d.Relay); len(out) == max {
			break
		}
	}
	return out
}

// detourCost reports what local single-relay detours currently say about
// reaching target through relay.
func (lh *LightHouse) detourCost(target, relay netip.Addr, now time.Time) (cost uint32, listed, any bool) {
	if lh == nil {
		return 0, false, false
	}
	snap := lh.detourSnapshot(now)
	if snap == nil {
		return 0, false, false
	}
	for _, d := range snap.by[target] {
		if d.Chain.IsValid() {
			continue
		}
		any = true
		if d.Relay == relay && !listed {
			cost, listed = d.CostUs, true
		}
	}
	return cost, listed, any
}

// maxChainsPerTarget caps how many 2-hop chains one handshake attempt or probe
// round may request for a single target.
const maxChainsPerTarget = 2

// chainDetours returns up to max two-relay detours to target, cheapest first.
func (lh *LightHouse) chainDetours(target netip.Addr, now time.Time, max int) []detour {
	if lh == nil || max <= 0 {
		return nil
	}
	var out []detour
	if snap := lh.detourSnapshot(now); snap != nil {
		for _, d := range snap.by[target] {
			if d.Chain.IsValid() {
				out = appendChain(out, d)
			}
		}
	}
	if p := lh.pinnedChains.Load(); p != nil {
		for _, d := range (*p)[target] {
			if d.Chain.IsValid() {
				out = appendChain(out, d)
			}
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// appendChain appends d unless a chain with the same first relay already exists
// in out (an endpoint holds one terminal slot per (R1, target)).
func appendChain(out []detour, d detour) []detour {
	for _, o := range out {
		if o.Relay == d.Relay {
			return out
		}
	}
	return append(out, d)
}

// chainListed reports whether local detours for target still list relay -> next.
func (lh *LightHouse) chainListed(target, relay, next netip.Addr, now time.Time) bool {
	for _, d := range lh.chainDetours(target, now, maxChainsPerTarget) {
		if d.Relay == relay && d.Chain == next {
			return true
		}
	}
	return false
}

// exitNatMapNode describes a live mesh node advertising linkFlagExitNat in the
// local linkMap or nodeMap.
type exitNatMapNode struct {
	VPNAddr netip.Addr
	Name    string
	LowMTU  bool
	AmRelay bool
	AgeS    int
}

// exitNatNodes returns live rows whose Flags include linkFlagExitNat, sorted by
// VPN address.
func (m *linkMap) exitNatNodes(now time.Time) []exitNatMapNode {
	if m == nil {
		return nil
	}
	rows := m.snapshot(now)
	var out []exitNatMapNode
	for _, r := range rows {
		if r.Flags&linkFlagExitNat == 0 {
			continue
		}
		out = append(out, exitNatMapNode{
			VPNAddr: r.Origin,
			Name:    r.Name,
			LowMTU:  r.Flags&linkFlagLowMTU != 0,
			AmRelay: r.Flags&linkFlagAmRelay != 0,
			AgeS:    int(max(now.Sub(r.Updated), 0) / time.Second),
		})
	}
	return out
}

// exitNatMapNodes returns discovered live nodes advertising linkFlagExitNat from
// this host's route map (linkMap on a lighthouse, nodeMap on a regular node).
func (lh *LightHouse) exitNatMapNodes(now time.Time) []exitNatMapNode {
	if lh == nil {
		return nil
	}
	rm := lh.routeMap()
	if rm == nil {
		return nil
	}
	rm.expireIfDue(now)
	return rm.exitNatNodes(now)
}
