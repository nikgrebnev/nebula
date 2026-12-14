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
	lh.nodeMap.apply(origin, n.Details.Seq, n.Details.Flags, n.Details.Links, now)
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

// detourRelays returns up to max cheapest single-relay detours to target.
func (lh *LightHouse) detourRelays(target netip.Addr, now time.Time, max int) []netip.Addr {
	if lh == nil || max <= 0 {
		return nil
	}
	var out []netip.Addr
	for _, d := range lh.detourSnapshot(now).by[target] {
		if out = append(out, d.Relay); len(out) == max {
			break
		}
	}
	return out
}

// detourCost reports what local detours currently say about reaching target
// through relay: its estimated cost, whether relay is listed, and whether any
// detours exist to target.
func (lh *LightHouse) detourCost(target, relay netip.Addr, now time.Time) (cost uint32, listed, any bool) {
	if lh == nil {
		return 0, false, false
	}
	snap := lh.detourSnapshot(now)
	if snap == nil {
		return 0, false, false
	}
	for _, d := range snap.by[target] {
		any = true
		if d.Relay == relay && !listed {
			cost, listed = d.CostUs, true
		}
	}
	return cost, listed, any
}
