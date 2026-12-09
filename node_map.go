package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"time"
)

// mapPushWarnEvery limits the log line about MapPush from a stranger.
const mapPushWarnEvery = time.Minute

// routeMap is the map this process computes its detours from: its own
// on a lighthouse, the copy the lighthouses push on a node.
func (lh *LightHouse) routeMap() *linkMap {
	if lh == nil {
		return nil
	}
	if lh.linkMap != nil {
		return lh.linkMap
	}
	return lh.nodeMap
}

// handleMapPush stores a map row a lighthouse handed us. Only our own
// lighthouses may feed the map: anyone else could steer our detours
// through a host of their choosing.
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
	// Our own row is put in by the reporter; a lighthouse's version of it
	// would only be older and worse.
	if lh.isMyVpnAddr(origin) {
		return
	}
	lh.nodeMap.apply(origin, n.Details.Seq, n.Details.Flags, n.Details.Links, now)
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

// detourRecompute bounds how often a process recomputes its detours.
// The map changes at most once a second (048), and the probe and the
// handshake ask per peer, so a short cache saves the work without
// making the numbers noticeably older.
const detourRecompute = 5 * time.Second

type detourSnap struct {
	at time.Time
	by map[netip.Addr][]detour
}

// selfAddr is this host's first vpn address, the same one the lighthouse
// code uses as "ourselves"; it is invalid when the host has no networks.
func (lh *LightHouse) selfAddr() netip.Addr {
	if lh == nil || len(lh.myVpnNetworks) == 0 {
		return netip.Addr{}
	}
	return lh.myVpnNetworks[0].Addr()
}

// detourSnapshot returns the cached detours or recomputes them from a copy
// of the map. There is no lock on purpose: two concurrent callers may both
// compute, which is cheap and safe because computeDetours is pure, and the
// last Store wins.
func (lh *LightHouse) detourSnapshot(now time.Time) *detourSnap {
	if lh == nil {
		return nil
	}
	if s := lh.detours.Load(); s != nil && now.Sub(s.at) < detourRecompute {
		return s
	}
	rows := lh.routeMap().snapshot(now)
	s := &detourSnap{at: now, by: computeDetours(rows, lh.selfAddr(), now)}
	lh.detours.Store(s)
	return s
}

// detourRelays lists up to max single-relay transits to target, cheapest
// first. Detours with a chain are skipped: nodes cannot use them before
// block 4.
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

// detourCost reports what our own detours say about reaching target
// through relay: its cost, whether relay is among them, and whether
// there are any detours to target at all. Detours with a chain are not
// counted, as in detourRelays.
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
