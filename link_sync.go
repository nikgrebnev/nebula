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

// parseSyncWith reads lighthouse.sync_with: peer lighthouses to exchange
// received LinkReport rows with. Our own VPN address and duplicates are
// silently ignored so all lighthouses can share one list in config.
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

// reloadSyncWith updates lighthouse.sync_with. On startup invalid entries fail;
// on reload the previous list is kept and r.Failed() is marked.
func (lh *LightHouse) reloadSyncWith(c *config.C, initial bool, r *config.Reload) error {
	list, err := lh.parseSyncWith(c)
	if err != nil {
		if initial {
			return err
		}
		lh.l.Error("failed to reload lighthouse.sync_with, keeping the old list", "error", err)
		r.Failed()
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

func (lh *LightHouse) firstSyncWithAddr(addrs []netip.Addr) (netip.Addr, bool) {
	for _, a := range addrs {
		if lh.inSyncWith(a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// forwardLinkReport forwards a sanitized LinkReport chunk to sync_with peer
// lighthouses as LinkReportForward. Rebuilding the message strips unrelated
// NebulaMetaDetails fields and enforces the chunk size cap so a peer cannot
// reflect oversized packets onto sync_with tunnels.
func (lh *LightHouse) forwardLinkReport(w EncWriter, n *NebulaMeta, origin, except netip.Addr, pb, nb, out []byte) {
	targets := lh.GetSyncWith()
	if len(targets) == 0 || n == nil || n.Details == nil {
		return
	}
	links := n.Details.Links
	if len(links) > linkReportMaxEntries {
		links = links[:linkReportMaxEntries]
	}
	fwd := NebulaMeta{
		Type: NebulaMeta_LinkReportForward,
		Details: &NebulaMetaDetails{
			Origin:     protoAddrOrNil(origin),
			OriginName: trimOriginName(n.Details.OriginName),
			Seq:        n.Details.Seq,
			Flags:      n.Details.Flags,
			Links:      links,
		},
	}
	// Cap well below udp.MTU so a relayed sync_with tunnel can never overflow out.
	maxForwardBytes := linkReportMaxBytes + linkReportMaxHeader + 256
	if fwd.Size() > maxForwardBytes || fwd.Size() > len(pb) {
		lh.l.Warn("Dropping oversized LinkReportForward", "origin", origin, "size", fwd.Size())
		return
	}
	size, err := fwd.MarshalTo(pb)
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

// handleLinkReportForward stores a report forwarded by a peer lighthouse.
// Accepted only from addresses listed in lighthouse.sync_with and never
// re-forwarded, preventing forwarding loops.
func (lhh *LightHouseHandler) handleLinkReportForward(n *NebulaMeta, fromVpnAddrs []netip.Addr, now time.Time) bool {
	if lhh.lh.linkMap == nil || len(fromVpnAddrs) == 0 || n.Details == nil {
		return false
	}
	if _, ok := lhh.lh.firstSyncWithAddr(fromVpnAddrs); !ok {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("Dropping LinkReportForward from a lighthouse outside sync_with", "from", fromVpnAddrs[0])
		}
		return false
	}
	origin := protoAddrOrZero(n.Details.Origin)
	if !origin.IsValid() || origin.IsUnspecified() || lhh.lh.isMyVpnAddr(origin) {
		return false
	}
	links := n.Details.Links
	if len(links) > linkReportMaxEntries {
		links = links[:linkReportMaxEntries]
	}
	flags := n.Details.Flags
	if lhh.lh.isIsolatedExitAddr(origin) {
		flags &^= linkFlagExitNat | linkFlagAmRelay | linkFlagChainReady
	}
	ok := lhh.lh.linkMap.apply(origin, n.Details.Seq, flags, links, now)
	if n.Details.OriginName != "" {
		lhh.lh.linkMap.setOriginName(origin, n.Details.OriginName)
	}
	return ok
}
