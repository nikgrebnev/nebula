package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/rcrowley/go-metrics"
)

// linkMapTTL is how long a measurement stays usable after it arrived.
// Reports come every 30s (mknet), so 2m survives three lost reports
// and still drops a node that went silent (README Р10).
const linkMapTTL = 2 * time.Minute

// linkRowMaxEntries caps one origin's row. A node reports a few dozen
// paths; the cap only stops a broken or hostile sender that keeps one
// seq and appends forever.
const linkRowMaxEntries = 1024

// linkKey names one measured path from the row's origin.
type linkKey struct {
	peer, via, chainNext netip.Addr // invalid via = direct
	uplink               uint32
}

type linkSample struct {
	rttUs, lossPermille, ageS uint32
	at                        time.Time // when the lighthouse got it
}

type linkRow struct {
	seq     uint64
	updated time.Time
	flags   uint32
	entries map[linkKey]linkSample
}

// linkMap is what one lighthouse knows about everybody's paths.
// mu is a leaf in the lock order, like probeMu: nothing else is locked
// while holding it.
type linkMap struct {
	mu         sync.RWMutex
	rows       map[netip.Addr]*linkRow
	lastExpire time.Time

	rowsGauge metrics.Gauge   // lighthouse.link_map.rows
	stale     metrics.Counter // lighthouse.link_report.stale
}

func newLinkMap() *linkMap {
	return newLinkMapWith(
		metrics.GetOrRegisterGauge("lighthouse.link_map.rows", nil),
		metrics.GetOrRegisterCounter("lighthouse.link_report.stale", nil),
	)
}

// newNodeLinkMap makes the copy a node keeps of the lighthouses' map (049).
// It has its own metrics so a process never mixes the two kinds of map.
func newNodeLinkMap() *linkMap {
	return newLinkMapWith(
		metrics.GetOrRegisterGauge("node.map.rows", nil),
		metrics.GetOrRegisterCounter("node.map.stale", nil),
	)
}

func newLinkMapWith(rows metrics.Gauge, stale metrics.Counter) *linkMap {
	return &linkMap{
		rows:      make(map[netip.Addr]*linkRow),
		rowsGauge: rows,
		stale:     stale,
	}
}

// apply merges one report chunk into origin's row. It returns false for a
// chunk older than what the row already holds; the caller must not
// forward such a chunk (043).
func (m *linkMap) apply(origin netip.Addr, seq uint64, flags uint32, entries []*LinkEntry, now time.Time) bool {
	if !origin.IsValid() || origin.IsUnspecified() {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if now.Sub(m.lastExpire) >= linkMapTTL/4 {
		m.expireLocked(now)
	}
	row := m.rowForSeq(origin, seq, now)
	if row == nil {
		return false
	}
	row.updated = now
	row.flags = flags
	for _, e := range entries {
		row.addEntry(origin, e, now)
	}
	m.rowsGauge.Update(int64(len(m.rows)))
	return true
}

// rowForSeq picks the row a chunk with this seq belongs to, creating or
// resetting it as needed. nil means the chunk is stale.
func (m *linkMap) rowForSeq(origin netip.Addr, seq uint64, now time.Time) *linkRow {
	row := m.rows[origin]
	// A row older than the TTL accepts any seq: after a restart with the
	// clock set back, the node's seq is lower than what we stored (041b
	// seeds seq with the time).
	if row == nil || now.Sub(row.updated) > linkMapTTL {
		row = &linkRow{seq: seq, entries: make(map[linkKey]linkSample)}
		m.rows[origin] = row
		return row
	}
	switch {
	case seq < row.seq:
		m.stale.Inc(1)
		return nil
	case seq > row.seq:
		// A new report describes the node as a whole.
		row.seq = seq
		row.entries = make(map[linkKey]linkSample)
	}
	return row
}

// addEntry stores one entry by value: the slice belongs to the
// LightHouseHandler and is reused, so nothing may point into it.
func (r *linkRow) addEntry(origin netip.Addr, e *LinkEntry, now time.Time) {
	peer := protoAddrOrZero(e.Peer)
	if !peer.IsValid() || peer.IsUnspecified() || peer == origin {
		return
	}
	k := linkKey{peer, optionalLinkAddr(e.Via), optionalLinkAddr(e.ChainNext), e.Uplink}
	if _, ok := r.entries[k]; !ok && len(r.entries) >= linkRowMaxEntries {
		return
	}
	loss := e.LossPermille
	if loss > 1000 {
		loss = 1000
	}
	r.entries[k] = linkSample{rttUs: e.RttUs, lossPermille: loss, ageS: e.AgeS, at: now}
}

// optionalLinkAddr reads Via/ChainNext: "::" means the same as absent.
func optionalLinkAddr(a *Addr) netip.Addr {
	v := protoAddrOrZero(a)
	if v.IsUnspecified() {
		return netip.Addr{}
	}
	return v
}

func (m *linkMap) expire(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(now)
}

func (m *linkMap) expireLocked(now time.Time) {
	for origin, row := range m.rows {
		if now.Sub(row.updated) > linkMapTTL {
			delete(m.rows, origin)
			continue
		}
		for k, s := range row.entries {
			if now.Sub(s.at) > linkMapTTL {
				delete(row.entries, k)
			}
		}
	}
	m.lastExpire = now
	m.rowsGauge.Update(int64(len(m.rows)))
}

type linkEntryView struct {
	Peer, Via, ChainNext      netip.Addr
	Uplink                    uint32
	RttUs, LossPermille, AgeS uint32
	At                        time.Time
}

type linkRowView struct {
	Origin  netip.Addr
	Seq     uint64
	Updated time.Time
	Flags   uint32
	Entries []linkEntryView
}

// snapshot copies the fresh part of the map for readers that must not
// hold the lock: the status page (044), the map push (048) and the
// node's own detour computation (049).
func (m *linkMap) snapshot(now time.Time) []linkRowView {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]linkRowView, 0, len(m.rows))
	for origin, row := range m.rows {
		if now.Sub(row.updated) > linkMapTTL {
			continue
		}
		out = append(out, row.view(origin, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Origin.Compare(out[j].Origin) < 0 })
	return out
}

func (r *linkRow) view(origin netip.Addr, now time.Time) linkRowView {
	v := linkRowView{Origin: origin, Seq: r.seq, Updated: r.updated, Flags: r.flags}
	for k, s := range r.entries {
		if now.Sub(s.at) > linkMapTTL {
			continue
		}
		v.Entries = append(v.Entries, linkEntryView{
			Peer: k.peer, Via: k.via, ChainNext: k.chainNext, Uplink: k.uplink,
			RttUs: s.rttUs, LossPermille: s.lossPermille, AgeS: s.ageS, At: s.at,
		})
	}
	sort.Slice(v.Entries, func(i, j int) bool { return linkEntryLess(v.Entries[i], v.Entries[j]) })
	return v
}

func linkEntryLess(a, b linkEntryView) bool {
	if c := a.Peer.Compare(b.Peer); c != 0 {
		return c < 0
	}
	if c := a.Via.Compare(b.Via); c != 0 {
		return c < 0
	}
	if c := a.ChainNext.Compare(b.ChainNext); c != 0 {
		return c < 0
	}
	return a.Uplink < b.Uplink
}

// handleLinkReport stores what a node measured. The origin is the
// tunnel's peer, never a field of the message: a node speaks only for
// itself.
func (lhh *LightHouseHandler) handleLinkReport(n *NebulaMeta, fromVpnAddrs []netip.Addr, now time.Time) bool {
	if lhh.lh.linkMap == nil {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("I don't keep a link map, but received a LinkReport")
		}
		return false
	}
	if len(fromVpnAddrs) == 0 {
		return false
	}
	return lhh.lh.linkMap.apply(fromVpnAddrs[0], n.Details.Seq, n.Details.Flags, n.Details.Links, now)
}
