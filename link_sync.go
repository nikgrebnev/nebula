package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/util"
)

// parseSyncWith reads lighthouse.sync_with: the other lighthouses this one
// exchanges link reports with (plan-mesh Р11). mknet may hand every
// lighthouse the same list, so our own address and repeats are dropped
// silently. An address without a static_host_map entry is kept: the other
// side may be the one that brings the tunnel up.
func (lh *LightHouse) parseSyncWith(c *config.C) ([]netip.Addr, error) {
	raw := c.GetStringSlice("lighthouse.sync_with", nil)
	out := make([]netip.Addr, 0, len(raw))
	seen := make(map[netip.Addr]struct{}, len(raw))
	staticList := lh.GetStaticHostList()

	for i, s := range raw {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, util.NewContextualError("Unable to parse lighthouse.sync_with entry", m{"host": s, "entry": i + 1}, err)
		}
		if lh.isMyVpnAddr(addr) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if _, ok := staticList[addr]; !ok {
			lh.l.Warn("lighthouse.sync_with entry has no static_host_map entry", "vpnAddr", addr)
		}
		out = append(out, addr)
	}
	return out, nil
}

// reloadSyncWith applies lighthouse.sync_with. A typo in a HUP must not cut
// the lighthouses off from each other, so on reload a bad list only logs and
// the old one stays; at start it is a fatal error.
func (lh *LightHouse) reloadSyncWith(c *config.C, initial bool) error {
	list, err := lh.parseSyncWith(c)
	if err != nil {
		if initial {
			return err
		}
		lh.l.Error("failed to reload lighthouse.sync_with, keeping the old list", "error", err)
		return nil
	}
	if !lh.amLighthouse && len(list) != 0 {
		lh.l.Warn("lighthouse.sync_with is ignored on a non-lighthouse")
		list = []netip.Addr{}
	}
	lh.syncWith.Store(&list)
	lh.l.Info("lighthouse.sync_with", "hosts", list)
	return nil
}

func (lh *LightHouse) GetSyncWith() []netip.Addr {
	if p := lh.syncWith.Load(); p != nil {
		return *p
	}
	return nil
}

func (lh *LightHouse) inSyncWith(a netip.Addr) bool {
	for _, s := range lh.GetSyncWith() {
		if s == a {
			return true
		}
	}
	return false
}

// forwardLinkReport passes a report chunk on to the other lighthouses
// as a LinkReportForward carrying its origin. Buffers belong to the
// caller: the handler and the reporter run on different goroutines.
// n is rewritten in place (no copy): nobody needs the message afterwards.
func (lh *LightHouse) forwardLinkReport(w EncWriter, n *NebulaMeta, origin, except netip.Addr, pb, nb, out []byte) {
	targets := lh.GetSyncWith()
	if len(targets) == 0 {
		return
	}
	n.Type = NebulaMeta_LinkReportForward
	n.Details.Origin = protoAddrOrNil(origin)
	size, err := n.MarshalTo(pb)
	if err != nil {
		lh.l.Error("Failed to marshal LinkReportForward", "error", err)
		return
	}
	sent := 0
	for _, addr := range targets {
		if addr == except {
			continue
		}
		w.SendMessageToVpnAddr(header.LightHouse, 0, addr, pb[:size], nb, out)
		sent++
	}
	lh.metricTx(NebulaMeta_LinkReportForward, int64(sent))
}

// handleLinkReportForward stores a report another lighthouse received
// directly. It is accepted only from lighthouse.sync_with and never
// forwarded again, so reports cannot loop (README Р11).
func (lhh *LightHouseHandler) handleLinkReportForward(n *NebulaMeta, fromVpnAddrs []netip.Addr, now time.Time) bool {
	if lhh.lh.linkMap == nil || len(fromVpnAddrs) == 0 {
		return false
	}
	if !lhh.lh.inSyncWith(fromVpnAddrs[0]) {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("Dropping LinkReportForward from a lighthouse outside sync_with", "from", fromVpnAddrs[0])
		}
		return false
	}
	origin := protoAddrOrZero(n.Details.Origin)
	if !origin.IsValid() || origin.IsUnspecified() || lhh.lh.isMyVpnAddr(origin) {
		return false
	}
	return lhh.lh.linkMap.apply(origin, n.Details.Seq, n.Details.Flags, n.Details.Links, now)
}
