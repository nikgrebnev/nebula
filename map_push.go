package nebula

import (
	"context"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/slackhq/nebula/header"
)

// mapPushTick controls how often the push worker checks for updated rows.
// Running at 1s lets changed rows reach nodes promptly while supporting live
// reloads of lighthouse.map_push_interval without recreating the ticker.
const mapPushTick = time.Second

type sentMark struct {
	seq     uint64
	updated time.Time
	at      time.Time
}

// mapPushWorker tracks what each reporting node has already received. Only
// StartMapPushWorker accesses it, so no lock is required.
type mapPushWorker struct {
	sent        map[netip.Addr]map[netip.Addr]sentMark // target -> origin -> mark
	nb, out, pb []byte
}

func newMapPushWorker() *mapPushWorker {
	return &mapPushWorker{
		sent: make(map[netip.Addr]map[netip.Addr]sentMark),
		nb:   make([]byte, 12),
		out:  make([]byte, mtu),
		pb:   make([]byte, mtu),
	}
}

// reloadMapPushInterval applies lighthouse.map_push_interval. Only lighthouses
// distribute the link map, so non-lighthouses keep 0 regardless of config.
func (lh *LightHouse) reloadMapPushInterval(d time.Duration) {
	if d < 0 {
		lh.l.Warn("lighthouse.map_push_interval is negative, using 0", "interval", d)
		d = 0
	}
	if !lh.amLighthouse && d != 0 {
		lh.l.Warn("lighthouse.map_push_interval is ignored on a non-lighthouse")
		d = 0
	}
	lh.mapPushInterval.Store(int64(d))
	lh.l.Info("Map push interval", "interval", d)
}

// StartMapPushWorker periodically pushes link-map rows to reporting nodes on a
// lighthouse.
func (lh *LightHouse) StartMapPushWorker(ctx context.Context) {
	if !lh.amLighthouse {
		return
	}
	w := newMapPushWorker()
	t := time.NewTicker(mapPushTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			lh.mapPushTick(w, now)
		}
	}
}

func (lh *LightHouse) mapPushTick(w *mapPushWorker, now time.Time) {
	if lh.linkMap != nil {
		lh.linkMap.expireIfDue(now)
	}
	interval := time.Duration(lh.mapPushInterval.Load())
	if interval <= 0 || lh.linkMap == nil {
		clear(w.sent)
		return
	}
	lh.pushRows(w, lh.linkMap.snapshot(now), interval, now)
}

// mapPushTargets returns every reporting node eligible to receive map pushes,
// excluding the lighthouse itself and sync_with peer lighthouses (which already
// sync via LinkReportForward).
func mapPushTargets(rows []linkRowView, isSelf, inSync func(netip.Addr) bool) []netip.Addr {
	var out []netip.Addr
	for _, r := range rows {
		if isSelf(r.Origin) || inSync(r.Origin) {
			continue
		}
		out = append(out, r.Origin)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// rowDue reports whether a row should be pushed to a target node now. Both seq
// and Updated are compared because follow-up chunks of a multi-chunk report
// update Updated without changing seq.
func rowDue(m sentMark, ok bool, r linkRowView, interval time.Duration, now time.Time) bool {
	if !ok || r.Seq != m.seq || !r.Updated.Equal(m.updated) {
		return true
	}
	return now.Sub(m.at) >= interval
}

func (lh *LightHouse) pushRows(w *mapPushWorker, rows []linkRowView, interval time.Duration, now time.Time) {
	targets := mapPushTargets(rows, lh.isMyVpnAddr, lh.inSyncWith)
	for t := range w.sent {
		if !slices.Contains(targets, t) {
			delete(w.sent, t)
		}
	}
	total := 0
	for _, t := range targets {
		total += lh.pushRowsTo(w, t, rows, interval, now)
	}
	if total > 0 {
		lh.metricTx(NebulaMeta_MapPush, int64(total))
	}
}

// pushRowsTo sends due rows to one reporting node if an established tunnel to
// it already exists (avoiding waking idle peers just to push map updates).
func (lh *LightHouse) pushRowsTo(w *mapPushWorker, t netip.Addr, rows []linkRowView, interval time.Duration, now time.Time) int {
	hi := lh.ifce.GetHostInfo(t)
	if hi == nil {
		return 0
	}
	marks := w.sent[t]
	if marks == nil {
		marks = make(map[netip.Addr]sentMark)
		w.sent[t] = marks
	}
	isolated := lh.isIsolatedExitAddr(t) || lh.isAnyIsolatedExitAddr(hi.vpnAddrs)
	var allowed func(netip.Addr) bool
	if isolated {
		var exitNatInSnapshot map[netip.Addr]struct{}
		if !lh.hasExplicitIsolatedAllowedTargets() {
			exitNatInSnapshot = make(map[netip.Addr]struct{})
			for _, r := range rows {
				if r.Flags&linkFlagExitNat != 0 && !lh.isIsolatedExitAddr(r.Origin) {
					exitNatInSnapshot[r.Origin.Unmap()] = struct{}{}
				}
			}
		}
		allowed = func(addr netip.Addr) bool {
			addr = addr.Unmap()
			if lh.isIsolatedExitAddr(addr) {
				return false
			}
			if _, ok := exitNatInSnapshot[addr]; ok {
				return true
			}
			return lh.isAllowedIsolatedTargetAt(addr, now)
		}
	}
	sent, due := 0, 0
	for _, r := range rows {
		if r.Origin == t {
			continue // the node inserts its own row locally when reporting
		}
		if isolated && !allowed(r.Origin) {
			delete(marks, r.Origin)
			continue
		}
		m, ok := marks[r.Origin]
		if rowDue(m, ok, r, interval, now) {
			toSend := r
			if isolated {
				toSend = filterRowForIsolatedTarget(r, t, allowed)
			}
			sent += lh.sendRow(w, hi, toSend, now)
			marks[r.Origin] = sentMark{seq: r.Seq, updated: r.Updated, at: now}
			due++
		}
	}
	pruneMarks(marks, rows)
	if sent > 0 && lh.l.Enabled(context.Background(), slog.LevelDebug) {
		lh.l.Debug("Map pushed", "target", t, "rows", due, "messages", sent)
	}
	return sent
}

// filterRowForIsolatedTarget returns a shallow copy of r whose Entries retain
// only direct links to target itself or to allowed isolated targets so internal
// server overlay addresses are never leaked in a lighthouse or exit row.
func filterRowForIsolatedTarget(r linkRowView, target netip.Addr, allowed func(netip.Addr) bool) linkRowView {
	var kept []linkEntryView
	for _, e := range r.Entries {
		if e.Peer == target || allowed(e.Peer) {
			kept = append(kept, e)
		}
	}
	r.Entries = kept
	return r
}

// pruneMarks drops marks for origins that have expired from the link map so
// per-target state stays bounded.
func pruneMarks(marks map[netip.Addr]sentMark, rows []linkRowView) {
	live := make(map[netip.Addr]struct{}, len(rows))
	for _, r := range rows {
		live[r.Origin] = struct{}{}
	}
	for o := range marks {
		if _, ok := live[o]; !ok {
			delete(marks, o)
		}
	}
}

// mapPushEntries extracts direct link entries only (detours are computed from
// direct links, so relayed entries would be wasted bytes). AgeS is incremented
// by the time the entry sat on the lighthouse so nodes see accurate age.
func mapPushEntries(r linkRowView, now time.Time) []*LinkEntry {
	var out []*LinkEntry
	for _, e := range r.Entries {
		if e.Via.IsValid() || e.ChainNext.IsValid() {
			continue
		}
		held := max(int64(now.Sub(e.At)/time.Second), 0)
		out = append(out, &LinkEntry{
			Peer:         protoAddrOrNil(e.Peer),
			RttUs:        e.RttUs,
			LossPermille: e.LossPermille,
			AgeS:         uint32(min(int64(e.AgeS)+held, math.MaxUint32)),
			Uplink:       e.Uplink,
			Active:       e.Active,
			BulkState:    e.BulkState,
		})
	}
	return out
}

// sendRow sends one row as MTU-safe MapPush chunks sharing r.Seq. A row with
// no direct entries still sends one empty chunk so nodes observe flag updates
// (e.g., am_relay / low_mtu) and clear vanished direct links.
func (lh *LightHouse) sendRow(w *mapPushWorker, hi *HostInfo, r linkRowView, now time.Time) int {
	chunks := chunkBySize(mapPushEntries(r, now), linkReportMaxEntries, linkReportMaxBytes)
	if len(chunks) == 0 {
		chunks = [][]*LinkEntry{nil}
	}
	sent := 0
	for _, chunk := range chunks {
		msg := NebulaMeta{Type: NebulaMeta_MapPush, Details: &NebulaMetaDetails{
			Origin:     netAddrToProtoAddr(r.Origin),
			OriginName: r.Name,
			Seq:        r.Seq,
			Flags:      r.Flags,
			Links:      chunk,
		}}
		n, err := msg.MarshalTo(w.pb)
		if err != nil {
			lh.l.Error("Failed to marshal MapPush", "error", err)
			continue
		}
		lh.ifce.SendMessageToHostInfo(header.LightHouse, 0, hi, w.pb[:n], w.nb, w.out)
		sent++
	}
	return sent
}
