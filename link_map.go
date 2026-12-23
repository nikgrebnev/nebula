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

// linkMapTTL is how long a reported link measurement remains usable.
// With a typical 30s report interval, 2m tolerates three dropped reports while
// still expiring nodes that go silent.
const linkMapTTL = 2 * time.Minute

// linkRowMaxEntries caps the number of stored path entries per origin so a
// misbehaving sender repeating one sequence number cannot grow memory unboundedly.
const linkRowMaxEntries = 1024

// linkKey identifies one measured path from a row's origin.
type linkKey struct {
	peer, via, chainNext netip.Addr // invalid via = direct path; valid chainNext = 2-hop chain
	uplink               uint32     // local uplink index for direct paths; 0 = default
}

type linkSample struct {
	seq                       uint64
	rttUs, lossPermille, ageS uint32
	active                    bool
	bulkState                 uint32
	at                        time.Time // local arrival time
}

type linkRow struct {
	seq     uint64
	updated time.Time
	flags   uint32
	name    string
	entries map[linkKey]linkSample
}

// linkMap stores the latest measured paths reported by each mesh node.
// mu is a leaf lock: no other lock is taken while holding mu.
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

// isFullLinkChunk reports whether entries could be a non-final chunk of a
// multi-chunk report (at the entry count or byte budget boundary).
func isFullLinkChunk(entries []*LinkEntry) bool {
	if len(entries) == 0 {
		return false
	}
	if len(entries) >= linkReportMaxEntries {
		return true
	}
	bytes := 0
	for _, e := range entries {
		if e != nil {
			bytes += e.Size() + 3
		}
	}
	return bytes >= linkReportMaxBytes-linkReportMaxHeader
}

// apply merges one report chunk into origin's row. Returns false for stale or
// exact-duplicate chunks so callers skip redundant forwarding and equal-seq
// duplicates do not extend row TTL.
func (m *linkMap) apply(origin netip.Addr, seq uint64, flags uint32, entries []*LinkEntry, now time.Time) bool {
	if !origin.IsValid() || origin.IsUnspecified() {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if now.Sub(m.lastExpire) >= linkMapTTL/4 {
		m.expireLocked(now)
	}
	row, isNewSeq := m.rowForSeq(origin, seq, entries, now)
	if row == nil {
		return false
	}
	changed := isNewSeq || row.flags != flags
	capped := false
	sameSeq := !isNewSeq
	for _, e := range entries {
		added, hitCap := row.addEntry(origin, seq, sameSeq, e, now)
		if added {
			changed = true
		}
		if hitCap {
			capped = true
		}
	}
	if !changed {
		return capped
	}
	row.updated = now
	row.flags = flags
	m.rowsGauge.Update(int64(len(m.rows)))
	return true
}

func (m *linkMap) rowForSeq(origin netip.Addr, seq uint64, entries []*LinkEntry, now time.Time) (*linkRow, bool) {
	row := m.rows[origin]
	// An expired row accepts any seq so a node whose wall clock stepped back
	// recovers after TTL without manual intervention.
	if row == nil || now.Sub(row.updated) > linkMapTTL {
		row = &linkRow{seq: seq, entries: make(map[linkKey]linkSample)}
		m.rows[origin] = row
		return row, true
	}
	switch {
	case seq < row.seq:
		m.stale.Inc(1)
		return nil, false
	case seq > row.seq:
		row.seq = seq
		// Single-chunk reports carry the entire row, so vanished paths drop out
		// immediately. Full chunks may have sibling chunks in flight: preserve
		// prior entries until overwritten or expired so dropping chunk 2 never
		// tears the topology.
		if !isFullLinkChunk(entries) {
			row.entries = make(map[linkKey]linkSample)
		}
		return row, true
	}
	return row, false
}

// addEntry stores one LinkEntry by value so nothing aliases LightHouseHandler's
// reused protobuf scratch buffers. Equal-seq duplicates are ignored so
// duplicate forwards do not refresh entry timestamps.
func (r *linkRow) addEntry(origin netip.Addr, seq uint64, sameSeq bool, e *LinkEntry, now time.Time) (changed, hitCap bool) {
	if e == nil {
		return false, false
	}
	peer := protoAddrOrZero(e.Peer)
	if !peer.IsValid() || peer.IsUnspecified() || peer == origin {
		return false, false
	}
	k := linkKey{peer: peer, via: optionalLinkAddr(e.Via), chainNext: optionalLinkAddr(e.ChainNext), uplink: e.Uplink}
	if old, ok := r.entries[k]; ok {
		if sameSeq && old.seq == seq {
			return false, false
		}
	} else if len(r.entries) >= linkRowMaxEntries {
		return false, true
	}
	loss := e.LossPermille
	if loss > 1000 {
		loss = 1000
	}
	r.entries[k] = linkSample{seq: seq, rttUs: e.RttUs, lossPermille: loss, ageS: e.AgeS, active: e.Active, bulkState: e.BulkState, at: now}
	return true, false
}

// setOriginName records the certificate name for origin's row if present.
func (m *linkMap) setOriginName(origin netip.Addr, name string) {
	name = trimOriginName(name)
	if m == nil || !origin.IsValid() || name == "" {
		return
	}
	m.mu.Lock()
	if row := m.rows[origin]; row != nil {
		row.name = name
	}
	m.mu.Unlock()
}

func trimOriginName(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// optionalLinkAddr reads an optional protobuf Addr where "::" means absent.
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

func (m *linkMap) expireIfDue(now time.Time) {
	if m == nil {
		return
	}
	m.mu.RLock()
	due := now.Sub(m.lastExpire) >= linkMapTTL/4
	m.mu.RUnlock()
	if due {
		m.expire(now)
	}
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
	Active                    bool
	BulkState                 uint32
	At                        time.Time
}

type linkRowView struct {
	Origin  netip.Addr
	Name    string
	Seq     uint64
	Updated time.Time
	Flags   uint32
	Entries []linkEntryView
}

// snapshot returns a lock-free sorted copy of all fresh rows in the map.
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

// hasExitNatFlag reports whether addr has a non-expired row advertising
// linkFlagExitNat. Safe for concurrent use from packet and control paths.
func (m *linkMap) hasExitNatFlag(addr netip.Addr) bool {
	return m.hasExitNatFlagAt(addr, time.Now())
}

func (m *linkMap) hasExitNatFlagAt(addr netip.Addr, now time.Time) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	m.mu.RLock()
	row := m.rows[addr]
	ok := row != nil && now.Sub(row.updated) <= linkMapTTL && row.flags&linkFlagExitNat != 0
	m.mu.RUnlock()
	return ok
}

func (r *linkRow) view(origin netip.Addr, now time.Time) linkRowView {
	v := linkRowView{Origin: origin, Name: r.name, Seq: r.seq, Updated: r.updated, Flags: r.flags}
	for k, s := range r.entries {
		if now.Sub(s.at) > linkMapTTL {
			continue
		}
		v.Entries = append(v.Entries, linkEntryView{
			Peer: k.peer, Via: k.via, ChainNext: k.chainNext, Uplink: k.uplink,
			RttUs: s.rttUs, LossPermille: s.lossPermille, AgeS: s.ageS, Active: s.active, BulkState: s.bulkState, At: s.at,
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

// handleLinkReport stores a node's measured link report. Origin is always
// derived from the authenticated tunnel peer (fromVpnAddrs[0]), never from the
// wire payload.
func (lhh *LightHouseHandler) handleLinkReport(n *NebulaMeta, fromVpnAddrs []netip.Addr, now time.Time) bool {
	if lhh.lh.linkMap == nil {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("I don't keep a link map, but received a LinkReport")
		}
		return false
	}
	if len(fromVpnAddrs) == 0 || n.Details == nil {
		return false
	}
	links := n.Details.Links
	if len(links) > linkReportMaxEntries {
		links = links[:linkReportMaxEntries]
	}
	flags := n.Details.Flags
	if lhh.lh.isAnyIsolatedExitAddr(fromVpnAddrs) {
		flags &^= linkFlagExitNat | linkFlagAmRelay | linkFlagChainReady
		n.Details.Flags = flags
	}
	ok := lhh.lh.linkMap.apply(fromVpnAddrs[0], n.Details.Seq, flags, links, now)
	if n.Details.OriginName != "" {
		lhh.lh.linkMap.setOriginName(fromVpnAddrs[0], n.Details.OriginName)
	}
	lhh.lh.touchPhoneLastSeen(fromVpnAddrs, now)
	return ok
}
