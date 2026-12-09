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
