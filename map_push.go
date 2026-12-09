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

// mapPushTick is how often the worker looks for rows to send. It is a second
// and not the push interval, so that a row that changed reaches the nodes
// within a second, and a HUP with a new interval needs no new ticker.
const mapPushTick = time.Second

type sentMark struct {
	seq     uint64
	updated time.Time
	at      time.Time
}

// mapPushWorker remembers what each node got. Only the worker goroutine
// touches it, so it needs no lock.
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

// reloadMapPushInterval applies lighthouse.map_push_interval. Only a
// lighthouse hands the map out, so a node keeps 0 whatever the file says.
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

// StartMapPushWorker hands map rows to nodes on a lighthouse. It runs
// apart from StartUpdateWorker, which a lighthouse never starts.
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
	interval := time.Duration(lh.mapPushInterval.Load())
	if interval <= 0 || lh.linkMap == nil {
		clear(w.sent)
		return
	}
	lh.pushRows(w, lh.linkMap.snapshot(now), interval, now)
}

// mapPushTargets lists the nodes that get the map: every origin in the map
// reports, so it is a node that wants the map (Р9). The lighthouse itself and
// the lighthouses in sync_with are left out: those already have the rows.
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

// rowDue says whether a row must go to a node now. Updated is compared as
// well as seq: a later chunk of the same report appends to the row without
// changing seq (042).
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

// pushRowsTo sends one node the rows that are due. A node without a tunnel
// is skipped: a lighthouse must not wake the whole fleet for the map, and a
// node with no tunnel to it is not reporting anyway.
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
	sent, due := 0, 0
	for _, r := range rows {
		if r.Origin == t {
			continue // the node keeps its own row itself (049)
		}
		m, ok := marks[r.Origin]
		if rowDue(m, ok, r, interval, now) {
			sent += lh.sendRow(w, hi, r, now)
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

// pruneMarks drops the marks of rows that left the map, so memory does not
// grow with the history of the fleet.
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

// mapPushEntries keeps the direct entries only: a node builds detours from
// direct links (047), and entries through a transit are extra bytes. AgeS
// grows by the time the row lay on the lighthouse, otherwise a minute-old
// number would reach the node as fresh.
func mapPushEntries(r linkRowView, now time.Time) []*LinkEntry {
	var out []*LinkEntry
	for _, e := range r.Entries {
		if e.Via.IsValid() || e.ChainNext.IsValid() {
			continue
		}
		held := max(int64(now.Sub(e.At)/time.Second), 0)
		out = append(out, &LinkEntry{
			Peer:         protoAddrOrNil(e.Peer),
			Uplink:       e.Uplink,
			RttUs:        e.RttUs,
			LossPermille: e.LossPermille,
			AgeS:         uint32(min(int64(e.AgeS)+held, math.MaxUint32)),
		})
	}
	return out
}

// sendRow sends one row as MapPush chunks that share the row's seq: the node
// appends chunks with an equal seq to the same row (042). It returns the
// number of messages. A row with no direct entries sends nothing.
func (lh *LightHouse) sendRow(w *mapPushWorker, hi *HostInfo, r linkRowView, now time.Time) int {
	chunks := chunkBySize(mapPushEntries(r, now), linkReportMaxEntries, linkReportMaxBytes)
	sent := 0
	for _, chunk := range chunks {
		msg := NebulaMeta{Type: NebulaMeta_MapPush, Details: &NebulaMetaDetails{
			Origin: netAddrToProtoAddr(r.Origin), Seq: r.Seq, Flags: r.Flags, Links: chunk,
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
