package nebula

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/util"
)

const (
	rosterTick             = 5 * time.Second
	rosterRetryGap         = 30 * time.Second // between handshake attempts to one candidate
	rosterRejectedRetryGap = 10 * time.Minute // slow re-probe so recert recovers without restart
)

// A roster rides in every HostUpdateNotificationAck, so it must stay small:
// well under one underlay packet even on constrained-MTU paths.
const (
	rosterMaxEntries = 16
	rosterMaxAddrs   = 4    // per lighthouse, v4 and v6 together
	rosterMaxBytes   = 1000 // encoded Roster field, all entries
)

// parseRoster reads lighthouse.roster: every lighthouse of the network
// with the underlay addresses nodes should try. Only a lighthouse sends it.
func parseRoster(l *slog.Logger, raw any, myNets *bart.Lite) ([]*LighthouseEntry, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("lighthouse.roster must be a list, got %T", raw)
	}
	if len(items) > rosterMaxEntries {
		return nil, fmt.Errorf("lighthouse.roster has %d entries, at most %d allowed", len(items), rosterMaxEntries)
	}

	out := make([]*LighthouseEntry, 0, len(items))
	seen := make(map[netip.Addr]struct{}, len(items))
	size := 0
	for i, item := range items {
		vpn, e, err := parseRosterEntry(item)
		if err != nil {
			return nil, util.NewContextualError("Unable to parse lighthouse.roster entry", m{"entry": i + 1}, err)
		}
		if _, dup := seen[vpn]; dup {
			return nil, util.NewContextualError("Duplicate vpn in lighthouse.roster", m{"entry": i + 1, "vpn": vpn}, nil)
		}
		seen[vpn] = struct{}{}
		if !myNets.Contains(vpn) {
			// A node drops such an entry anyway (phase 032).
			l.Warn("lighthouse.roster entry is not within our networks, skipping", "entry", i+1, "vpn", vpn)
			continue
		}
		size += e.Size() + 3
		out = append(out, e)
	}
	if size > rosterMaxBytes {
		return nil, fmt.Errorf("lighthouse.roster encodes to %d bytes, at most %d allowed", size, rosterMaxBytes)
	}
	return out, nil
}

func parseRosterEntry(item any) (netip.Addr, *LighthouseEntry, error) {
	var vpn netip.Addr
	em, ok := item.(map[string]any)
	if !ok {
		return vpn, nil, fmt.Errorf("entry is not a map")
	}
	vs, ok := em["vpn"].(string)
	if !ok {
		return vpn, nil, fmt.Errorf("missing vpn")
	}
	vpn, err := netip.ParseAddr(vs)
	if err != nil {
		return vpn, nil, fmt.Errorf("bad vpn %q: %w", vs, err)
	}
	e := &LighthouseEntry{Vpn: netAddrToProtoAddr(vpn)}
	if err := parseRosterAddrs(e, em["addrs"]); err != nil {
		return vpn, nil, err
	}
	return vpn, e, nil
}

// parseRosterAddrs accepts ip:port literals only, avoiding DNS lookups on the
// lighthouse control path.
func parseRosterAddrs(e *LighthouseEntry, raw any) error {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return fmt.Errorf("addrs must be a non-empty list")
	}
	if len(list) > rosterMaxAddrs {
		return fmt.Errorf("%d addrs, at most %d allowed", len(list), rosterMaxAddrs)
	}
	for _, a := range list {
		s, ok := a.(string)
		if !ok {
			return fmt.Errorf("addr %v is not a string", a)
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return fmt.Errorf("bad addr %q (ip:port, no names): %w", s, err)
		}
		if ap.Addr().Is4() {
			e.V4AddrPorts = append(e.V4AddrPorts, netAddrToProtoV4AddrPort(ap.Addr(), ap.Port()))
		} else {
			e.V6AddrPorts = append(e.V6AddrPorts, netAddrToProtoV6AddrPort(ap.Addr(), ap.Port()))
		}
	}
	return nil
}

// reloadRoster applies lighthouse.roster. On a node the key is ignored; on a
// lighthouse a bad list is an error and the previous list stays in place.
func (lh *LightHouse) reloadRoster(raw any, initial bool) error {
	if !lh.amLighthouse {
		if raw != nil {
			lh.l.Warn("lighthouse.roster is only used by lighthouses")
		}
		return nil
	}
	list, err := parseRoster(lh.l, raw, lh.myVpnNetworksTable)
	if err != nil {
		return err
	}
	lh.rosterOut.Store(&list)
	if !initial {
		lh.l.Info("lighthouse.roster has changed", "entries", len(list))
	}
	return nil
}

type rosterSource uint8

const (
	rosterFromConfig rosterSource = iota
	rosterFromRoster
	rosterFromCache
)

type rosterState uint8

const (
	rosterCandidate rosterState = iota
	rosterActive
	rosterRejected
)

type rosterEntry struct {
	vpn             netip.Addr
	source          rosterSource
	state           rosterState
	bySender        map[netip.Addr][]netip.AddrPort // last list from each lighthouse
	applied         []netip.AddrPort                // union last written to the RemoteList
	lastSeen        time.Time
	lastSeenByOther time.Time // last time a lighthouse other than vpn itself listed it
	logged          bool      // rejection already logged once
	nextTry         time.Time // earliest next handshake attempt
}

// lhRoster is what this node learned from lighthouse rosters.
// mu is a leaf lock: never take lh's lock, a RemoteList lock or call into
// the interface while holding it.
type lhRoster struct {
	// applyMu keeps two acks from writing their unions to the RemoteLists in
	// the opposite order of the one they were computed in. It is taken before
	// mu and before lh's lock, and nothing takes it while holding either.
	applyMu sync.Mutex

	mu                 sync.Mutex
	group              string
	entries            map[netip.Addr]*rosterEntry
	lastRosterAt       time.Time
	lastRosterBySender map[netip.Addr]time.Time
	dirty              bool // the cache file is out of date

	cachePath    string    // lighthouse.roster_cache, empty: no cache
	cacheNextTry time.Time // after a failed write, not before this
	cacheFailing bool      // the last write failed; the next success is logged
	// cacheMu keeps two flushes from landing on disk in the opposite order of
	// the snapshots they took. It is taken before mu and never while holding it.
	cacheMu sync.Mutex

	met rosterMetrics
}

// rosterMetrics are registered once with the roster, not on every tick. They
// are summaries: go-metrics has no labels, so nothing is kept per lighthouse.
type rosterMetrics struct {
	candidates metrics.Gauge
	learned    metrics.Gauge
	promoted   metrics.Counter
	rejected   metrics.Counter
	expired    metrics.Counter
	received   metrics.Counter
}

func newRosterMetrics() rosterMetrics {
	return rosterMetrics{
		candidates: metrics.GetOrRegisterGauge("lighthouse.roster.candidates", nil),
		learned:    metrics.GetOrRegisterGauge("lighthouse.roster.learned", nil),
		promoted:   metrics.GetOrRegisterCounter("lighthouse.roster.promoted", nil),
		rejected:   metrics.GetOrRegisterCounter("lighthouse.roster.rejected", nil),
		expired:    metrics.GetOrRegisterCounter("lighthouse.roster.expired", nil),
		received:   metrics.GetOrRegisterCounter("lighthouse.roster.received", nil),
	}
}

func newLhRoster() *lhRoster {
	return &lhRoster{
		entries:            make(map[netip.Addr]*rosterEntry),
		lastRosterBySender: make(map[netip.Addr]time.Time),
		met:                newRosterMetrics(),
	}
}

// rosterRecord is one lighthouse of a received roster, copied out of the
// message: the message arrays are reused once the handler returns.
type rosterRecord struct {
	vpn   netip.Addr
	addrs []netip.AddrPort
}

// rosterApply is the address list to write for one lighthouse.
type rosterApply struct {
	vpn   netip.Addr
	addrs []netip.AddrPort
}

// keeps reports whether any of addrs is a lighthouse we learned from a roster
// and still trust (not rejected). See DeleteVpnAddrs.
func (r *lhRoster) keeps(addrs []netip.Addr) bool {
	if r == nil { // a LightHouse built by hand in a test
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range addrs {
		if e, ok := r.entries[a]; ok && e.state != rosterRejected {
			return true
		}
	}
	return false
}

// union is every address the senders gave, senders in a fixed order so the
// result is stable and comparable between acks.
func (e *rosterEntry) union() []netip.AddrPort {
	senders := make([]netip.Addr, 0, len(e.bySender))
	for s := range e.bySender {
		senders = append(senders, s)
	}
	slices.SortFunc(senders, func(a, b netip.Addr) int { return a.Compare(b) })
	var out []netip.AddrPort
	for _, s := range senders {
		for _, ap := range e.bySender[s] {
			if !slices.Contains(out, ap) {
				out = append(out, ap)
			}
		}
	}
	return out
}

// merge records a roster from sender and returns the lists that changed and
// must be written to the RemoteLists. Rejected lighthouses are remembered but
// never written.
func (r *lhRoster) merge(l *slog.Logger, sender netip.Addr, recs []rosterRecord, cfg []netip.Addr, now time.Time) ([]rosterApply, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.group == "" {
		return nil, false
	}
	r.lastRosterAt = now
	if r.lastRosterBySender == nil {
		r.lastRosterBySender = make(map[netip.Addr]time.Time)
	}
	r.lastRosterBySender[sender] = now
	listed := make(map[netip.Addr]struct{}, len(recs))
	for _, rec := range recs {
		listed[rec.vpn] = struct{}{}
		e := r.entryFor(l, rec.vpn, cfg)
		if e == nil {
			continue
		}
		if prev, ok := e.bySender[sender]; !ok || !slices.Equal(prev, rec.addrs) {
			r.dirty = true
		}
		if _, ok := e.bySender[rosterCacheSender]; ok {
			// A fresh answer from a lighthouse beats what the cache remembered.
			delete(e.bySender, rosterCacheSender)
			r.dirty = true
		}
		e.bySender[sender] = rec.addrs
		e.lastSeen = now
		if sender != rec.vpn {
			e.lastSeenByOther = now
		}
	}
	for vpn, e := range r.entries {
		if _, ok := listed[vpn]; ok {
			continue
		}
		if _, had := e.bySender[sender]; had {
			delete(e.bySender, sender)
			r.dirty = true
		}
	}
	return r.changedUnions(), true
}

func (r *lhRoster) entryFor(l *slog.Logger, vpn netip.Addr, cfg []netip.Addr) *rosterEntry {
	if e, ok := r.entries[vpn]; ok {
		return e
	}
	if len(r.entries) >= rosterCacheMaxItems {
		return nil
	}
	e := &rosterEntry{vpn: vpn, bySender: make(map[netip.Addr][]netip.AddrPort)}
	if slices.Contains(cfg, vpn) {
		e.source, e.state = rosterFromConfig, rosterActive
	} else {
		e.source, e.state = rosterFromRoster, rosterCandidate
		l.Info("lighthouse roster: new candidate", "vpnAddr", vpn)
	}
	r.entries[vpn] = e
	r.dirty = true
	return e
}

func (r *lhRoster) changedUnions() []rosterApply {
	var out []rosterApply
	for vpn, e := range r.entries {
		if e.state == rosterRejected {
			continue
		}
		u := e.union()
		if slices.Equal(u, e.applied) {
			continue
		}
		e.applied = u
		out = append(out, rosterApply{vpn: vpn, addrs: u})
	}
	return out
}

// parseRosterRecords copies a received roster out of the message, dropping
// what a node cannot use. A record without addresses stays: it still tells us
// the lighthouse is alive (phase 034).
func (lh *LightHouse) parseRosterRecords(in []*LighthouseEntry) []rosterRecord {
	if len(in) > rosterMaxEntries {
		in = in[:rosterMaxEntries]
	}
	out := make([]rosterRecord, 0, len(in))
	seen := make(map[netip.Addr]struct{}, len(in))
	for _, e := range in {
		if e == nil || e.Vpn == nil {
			continue
		}
		vpn := protoAddrToNetAddr(e.Vpn)
		if !lh.myVpnNetworksTable.Contains(vpn) || lh.isMyVpnAddr(vpn) {
			continue
		}
		if _, dup := seen[vpn]; dup {
			continue
		}
		seen[vpn] = struct{}{}
		out = append(out, rosterRecord{vpn: vpn, addrs: rosterEntryAddrs(e)})
	}
	return out
}

func (lh *LightHouse) isMyVpnAddr(a netip.Addr) bool {
	for _, p := range lh.myVpnNetworks {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

func rosterEntryAddrs(e *LighthouseEntry) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range e.V4AddrPorts {
		if a == nil || a.Port == 0 || a.Port > 65535 || len(out) >= rosterMaxAddrs {
			continue
		}
		if ap := protoV4AddrPortToNetAddrPort(a); ap.IsValid() && !ap.Addr().IsUnspecified() {
			out = append(out, ap)
		}
	}
	for _, a := range e.V6AddrPorts {
		if a == nil || a.Port == 0 || a.Port > 65535 || len(out) >= rosterMaxAddrs {
			continue
		}
		if ap := protoV6AddrPortToNetAddrPort(a); ap.IsValid() && !ap.Addr().IsUnspecified() {
			out = append(out, ap)
		}
	}
	return out
}

// firstLighthouseAddr returns the first address from addrs that belongs to
// the node's effective lighthouse list.
func (lh *LightHouse) firstLighthouseAddr(addrs []netip.Addr) (netip.Addr, bool) {
	lhs := lh.GetLighthouses()
	for _, a := range addrs {
		if slices.Contains(lhs, a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// handleHostUpdateNotificationAck takes a roster from a lighthouse we already
// trust. It only stores and writes addresses; making a candidate a lighthouse
// is phase 033.
func (lhh *LightHouseHandler) handleHostUpdateNotificationAck(n *NebulaMeta, fromVpnAddrs []netip.Addr) {
	lh := lhh.lh
	if lh.amLighthouse || lh.roster == nil || len(n.Details.Roster) == 0 {
		return
	}
	sender, ok := lh.firstLighthouseAddr(fromVpnAddrs)
	if !ok {
		if lhh.l.Enabled(context.Background(), slog.LevelDebug) {
			lhh.l.Debug("ignoring roster from a host that is not a lighthouse", "vpnAddrs", fromVpnAddrs)
		}
		return
	}
	recs := lh.parseRosterRecords(n.Details.Roster)
	lh.acceptRoster(sender, recs, time.Now())
}

func (lh *LightHouse) acceptRoster(sender netip.Addr, recs []rosterRecord, now time.Time) {
	r := lh.roster
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	var cfg []netip.Addr
	if p := lh.configLighthouses.Load(); p != nil {
		cfg = *p
	}
	applied, accepted := r.merge(lh.l, sender, recs, cfg, now)
	if !accepted {
		return
	}
	r.met.received.Inc(1)
	for _, a := range applied {
		lh.setRosterAddrs(a.vpn, a.addrs)
	}
}

// setRosterAddrs puts the addresses of a roster lighthouse where the handshake
// looks for them. The owner is the lighthouse itself, not the sender: a
// HostQueryReply from the sender about this lighthouse resets only the
// sender's own slot and so cannot wipe these (phase 032).
func (lh *LightHouse) setRosterAddrs(vpn netip.Addr, addrs []netip.AddrPort) {
	var v4 []*V4AddrPort
	var v6 []*V6AddrPort
	for _, ap := range addrs {
		if ap.Addr().Is4() {
			v4 = append(v4, netAddrToProtoV4AddrPort(ap.Addr(), ap.Port()))
		} else {
			v6 = append(v6, netAddrToProtoV6AddrPort(ap.Addr(), ap.Port()))
		}
	}
	lh.Lock()
	am := lh.unlockedGetRemoteList([]netip.Addr{vpn})
	am.Lock()
	lh.Unlock()
	am.unlockedSetV4(vpn, vpn, v4, lh.unlockedShouldAddV4)
	am.unlockedSetV6(vpn, vpn, v6, lh.unlockedShouldAddV6)
	am.Unlock()
}

// clearRosterAddrs takes back what setRosterAddrs wrote.
func (lh *LightHouse) clearRosterAddrs(vpn netip.Addr) {
	lh.Lock()
	am, ok := lh.addrMap[vpn]
	if !ok {
		lh.Unlock()
		return
	}
	am.Lock()
	lh.Unlock()
	am.unlockedSetV4(vpn, vpn, nil, nil)
	am.unlockedSetV6(vpn, vpn, nil, nil)
	am.Unlock()
}

// reloadRosterGroup applies lighthouse.roster_group. Emptying it on a HUP is
// the emergency switch: everything learned is forgotten without a restart.
// Any change forgets every entry, config ones included; the next ack brings
// the config ones back within one update interval.
func (lh *LightHouse) reloadRosterGroup(group string, initial bool) {
	r := lh.roster
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	old := r.group
	r.group = group
	var forgotten []netip.Addr
	if group != old {
		for vpn := range r.entries {
			forgotten = append(forgotten, vpn)
		}
		r.entries = make(map[netip.Addr]*rosterEntry)
		if !initial {
			r.dirty = true
		}
	}
	r.mu.Unlock()

	for _, vpn := range forgotten {
		lh.clearRosterAddrs(vpn)
	}
	if len(forgotten) > 0 {
		lh.applyEffectiveLighthouses(false)
		r.updateGauges()
	}
	if !initial && group != old {
		lh.l.Info("lighthouse.roster_group has changed", "group", group, "forgotten", len(forgotten))
	}
}

// applyEffectiveLighthouses is the only writer of lh.lighthouses: the
// lighthouses of the config in config order, then the verified ones learned
// from rosters by ascending address. It reports whether the list changed.
// held says the caller already owns roster.mu; storing under it keeps two
// callers from publishing their lists in the opposite order of computing them.
func (lh *LightHouse) applyEffectiveLighthouses(held bool) bool {
	var list []netip.Addr
	if r := lh.roster; r == nil { // a LightHouse built by hand in a test
		list = lh.configList()
	} else {
		if !held {
			r.mu.Lock()
			defer r.mu.Unlock()
		}
		list = lh.effectiveListLocked()
	}
	var old []netip.Addr
	if p := lh.lighthouses.Load(); p != nil {
		old = *p
	}
	lh.lighthouses.Store(&list)
	return !slices.Equal(old, list)
}

// configList is a copy of the lighthouses named in the config.
func (lh *LightHouse) configList() []netip.Addr {
	if p := lh.configLighthouses.Load(); p != nil {
		return slices.Clone(*p)
	}
	return []netip.Addr{}
}

// effectiveListLocked needs roster.mu: config lighthouses, then learned ones.
func (lh *LightHouse) effectiveListLocked() []netip.Addr {
	cfg := lh.configList()
	var learned []netip.Addr
	for vpn, e := range lh.roster.entries {
		if e.state == rosterActive && !slices.Contains(cfg, vpn) {
			learned = append(learned, vpn)
		}
	}
	slices.SortFunc(learned, func(a, b netip.Addr) int { return a.Compare(b) })
	return append(cfg, learned...)
}

// reloadRosterSources runs after lighthouse.hosts changed: an entry now in
// the config is trusted as such, one that left it must prove itself again.
func (lh *LightHouse) reloadRosterSources(cfg []netip.Addr, initial bool) {
	r := lh.roster
	if r == nil {
		lh.applyEffectiveLighthouses(false)
		return
	}
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	r.mu.Lock()
	for vpn, e := range r.entries {
		inCfg := slices.Contains(cfg, vpn)
		switch {
		case inCfg && e.source != rosterFromConfig:
			e.source, e.state, e.applied = rosterFromConfig, rosterActive, nil
		case !inCfg && e.source == rosterFromConfig:
			e.source, e.state = rosterFromRoster, rosterCandidate
		}
	}
	if !initial {
		r.dirty = true
	}
	lh.applyEffectiveLighthouses(true)
	r.mu.Unlock()
	lh.writeRosterUnions()
}

// writeRosterUnions writes the addresses that are due. Needs applyMu.
func (lh *LightHouse) writeRosterUnions() {
	r := lh.roster
	r.mu.Lock()
	due := r.changedUnions()
	r.mu.Unlock()
	for _, a := range due {
		lh.setRosterAddrs(a.vpn, a.addrs)
	}
}

// startRosterWorker is started once from StartUpdateWorker.
func (lh *LightHouse) startRosterWorker() {
	// The cache is read before the first tick, which then runs at once: a node
	// whose configured lighthouse is dead cannot afford to wait one more tick.
	lh.roster.mu.Lock()
	path := lh.roster.cachePath
	lh.roster.mu.Unlock()
	lh.loadRosterCache(path, time.Now())
	go func() {
		lh.rosterTick(time.Now())
		t := time.NewTicker(rosterTick)
		defer t.Stop()
		for {
			select {
			case <-lh.ctx.Done():
				lh.flushRosterCache(time.Now())
				return
			case now := <-t.C:
				lh.rosterTick(now)
			}
		}
	}()
}

type rosterSnap struct {
	vpn     netip.Addr
	state   rosterState
	nextTry time.Time
}

// rosterVerdict is what one tick decided about one entry.
type rosterVerdict struct {
	snap    rosterSnap
	promote bool
	reject  bool
	name    string
	retry   bool // a handshake was started
}

// rosterTick is one pass over the candidates: start a tunnel to each, and once
// a tunnel exists, trust the host as a lighthouse only if its certificate
// carries roster_group. Only our CA can sign such a certificate, so a wrong or
// forged roster cannot make a stranger a lighthouse.
func (lh *LightHouse) rosterTick(now time.Time) {
	w := lh.ifce
	r := lh.roster
	if w == nil || r == nil || lh.amLighthouse {
		return
	}
	if !lh.sweepRoster(now) {
		return
	}
	group, snaps := r.snapshot()
	if group == "" {
		return
	}
	var verdicts []rosterVerdict
	for _, s := range snaps {
		if v, ok := lh.judge(w, s, group, now); ok {
			verdicts = append(verdicts, v)
		}
	}
	if len(verdicts) > 0 {
		lh.finishRosterTick(verdicts, group)
	}
	r.updateGauges()
	lh.flushRosterCache(now)
}

// rosterExpire is how long a learned lighthouse may be missing from fresh
// rosters before we forget it.
const rosterExpire = 24 * time.Hour

// sweepRoster forgets learned lighthouses that fresh rosters no longer list
// and drops addresses given by senders that are no longer lighthouses. It
// reports whether the roster is switched on.
//
// An entry is forgotten only if some roster arrived after we last saw it
// listed: a node cut off from every lighthouse has nothing to judge by and
// forgets nothing. Lighthouses of the config never expire.
func (lh *LightHouse) sweepRoster(now time.Time) bool {
	r := lh.roster
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.Lock()
	if r.group == "" {
		r.mu.Unlock()
		return false
	}
	forgotten := r.forgetExpired(now)
	changed := false
	if len(forgotten) > 0 {
		changed = lh.applyEffectiveLighthouses(true)
	}
	r.dropGoneSenders(lh.GetLighthouses())
	r.mu.Unlock()

	r.met.expired.Inc(int64(len(forgotten)))
	for _, f := range forgotten {
		lh.clearRosterAddrs(f.vpn)
		lh.l.Info("forgot lighthouse", "vpnAddr", f.vpn, "lastSeenAgo", now.Sub(f.lastSeen).Round(time.Second))
	}
	lh.writeRosterUnions()
	if changed {
		lh.TriggerUpdate()
	}
	return true
}

type rosterForgotten struct {
	vpn      netip.Addr
	lastSeen time.Time
}

// maxOtherRosterAt returns the latest time any lighthouse other than vpn
// delivered a roster. Needs mu.
func (r *lhRoster) maxOtherRosterAt(vpn netip.Addr) time.Time {
	var best time.Time
	for s, t := range r.lastRosterBySender {
		if s != vpn && t.After(best) {
			best = t
		}
	}
	return best
}

// forgetExpired removes the expired entries. Needs mu.
// A learned lighthouse is forgotten only when fresh rosters from OTHER
// lighthouses keep arriving for more than rosterExpire after another
// lighthouse last listed it: self-attestation cannot keep a decommissioned
// lighthouse alive, and a node cut off from all lighthouses forgets nothing.
func (r *lhRoster) forgetExpired(now time.Time) []rosterForgotten {
	var out []rosterForgotten
	for vpn, e := range r.entries {
		if e.source == rosterFromConfig {
			continue
		}
		otherAt := r.maxOtherRosterAt(vpn)
		ref := e.lastSeenByOther
		if ref.IsZero() {
			ref = e.lastSeen
		}
		if otherAt.IsZero() || otherAt.Sub(ref) <= rosterExpire {
			continue
		}
		delete(r.entries, vpn)
		r.dirty = true
		out = append(out, rosterForgotten{vpn: vpn, lastSeen: e.lastSeen})
	}
	slices.SortFunc(out, func(a, b rosterForgotten) int { return a.vpn.Compare(b.vpn) })
	return out
}

// dropGoneSenders forgets what a node told us once it stopped being a
// lighthouse. The cache is not a sender. Needs mu.
func (r *lhRoster) dropGoneSenders(lighthouses []netip.Addr) {
	for _, e := range r.entries {
		for s := range e.bySender {
			if s != rosterCacheSender && !slices.Contains(lighthouses, s) {
				delete(e.bySender, s)
				r.dirty = true
			}
		}
	}
	for s := range r.lastRosterBySender {
		if !slices.Contains(lighthouses, s) {
			delete(r.lastRosterBySender, s)
		}
	}
}

func (r *lhRoster) snapshot() (string, []rosterSnap) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []rosterSnap
	for vpn, e := range r.entries {
		// Re-verify learned active lighthouses too so a demoted or blocklisted
		// certificate loses lighthouse trust without waiting for a restart.
		if e.state != rosterActive || e.source != rosterFromConfig {
			out = append(out, rosterSnap{vpn: vpn, state: e.state, nextTry: e.nextTry})
		}
	}
	slices.SortFunc(out, func(a, b rosterSnap) int { return a.vpn.Compare(b.vpn) })
	return r.group, out
}

type certVerifier interface {
	verifyCachedCert(now time.Time, c *cert.CachedCertificate) bool
}

func (lh *LightHouse) judge(w EncWriter, s rosterSnap, group string, now time.Time) (rosterVerdict, bool) {
	v := rosterVerdict{snap: s}
	hi := w.GetHostInfo(s.vpn)
	if hi == nil {
		var gap time.Duration
		switch s.state {
		case rosterCandidate:
			gap = rosterRetryGap
		case rosterRejected:
			if s.nextTry.IsZero() {
				return v, false
			}
			gap = rosterRejectedRetryGap
		default:
			return v, false
		}
		if now.Before(s.nextTry) {
			return v, false
		}
		w.Handshake(s.vpn)
		v.retry = true
		v.snap.nextTry = now.Add(gap)
		return v, true
	}
	c := hi.GetCert()
	if c == nil {
		return v, false
	}
	v.name = c.Certificate.Name()
	certOK := true
	if cv, ok := w.(certVerifier); ok {
		certOK = cv.verifyCachedCert(now, c)
	}
	_, hasGroup := c.InvertedGroups[group]
	if certOK && hasGroup {
		if s.state == rosterActive {
			return v, false
		}
		v.promote = true
		return v, true
	}
	if s.state != rosterRejected {
		v.reject = true
		v.snap.nextTry = now.Add(rosterRejectedRetryGap)
		return v, true
	}
	return v, false
}

func (lh *LightHouse) finishRosterTick(verdicts []rosterVerdict, group string) {
	r := lh.roster
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	var promoted, rejected []rosterVerdict
	senders := map[netip.Addr][]netip.Addr{}
	warn := map[netip.Addr]bool{}
	demoted := false
	r.mu.Lock()
	for _, v := range verdicts {
		e := r.entries[v.snap.vpn]
		if e == nil || e.state != v.snap.state {
			continue
		}
		switch {
		case v.retry:
			e.nextTry = v.snap.nextTry
		case v.promote:
			e.state, e.applied, e.logged, r.dirty = rosterActive, nil, false, true
			promoted = append(promoted, v)
			senders[e.vpn] = sortedSenders(e)
		case v.reject:
			if e.state == rosterActive {
				demoted = true
			}
			e.state, e.applied, e.nextTry, r.dirty = rosterRejected, nil, v.snap.nextTry, true
			rejected = append(rejected, v)
			senders[e.vpn] = sortedSenders(e)
			warn[e.vpn], e.logged = !e.logged, true
			if warn[e.vpn] {
				r.met.rejected.Inc(1)
			}
		}
	}
	changed := false
	if len(promoted) > 0 || demoted {
		changed = lh.applyEffectiveLighthouses(true)
	}
	r.mu.Unlock()

	r.met.promoted.Inc(int64(len(promoted)))
	for _, v := range rejected {
		lh.clearRosterAddrs(v.snap.vpn)
		if warn[v.snap.vpn] {
			lh.l.Warn(fmt.Sprintf("roster lists %s as a lighthouse, but its certificate lacks group %q; ignoring it", v.snap.vpn, group),
				"name", v.name, "senders", senders[v.snap.vpn])
		}
	}
	if len(promoted) > 0 {
		lh.writeRosterUnions()
	}
	for _, v := range promoted {
		lh.l.Info("learned lighthouse", "vpnAddr", v.snap.vpn, "name", v.name, "senders", senders[v.snap.vpn])
	}
	if changed {
		lh.TriggerUpdate()
	}
}

func sortedSenders(e *rosterEntry) []netip.Addr {
	out := make([]netip.Addr, 0, len(e.bySender))
	for s := range e.bySender {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// updateGauges publishes how many lighthouses wait for a verdict and how many
// were learned from rosters.
func (r *lhRoster) updateGauges() {
	var cand, learned int64
	r.mu.Lock()
	for _, e := range r.entries {
		switch {
		case e.state == rosterCandidate:
			cand++
		case e.state == rosterActive && e.source != rosterFromConfig:
			learned++
		}
	}
	r.mu.Unlock()
	r.met.candidates.Update(cand)
	r.met.learned.Update(learned)
}

// ControlLighthouse is one lighthouse as status.json shows it.
type ControlLighthouse struct {
	VpnAddr   netip.Addr       `json:"vpn"`
	Source    string           `json:"source"` // config | roster | cache
	State     string           `json:"state"`  // candidate | active | rejected
	Addrs     []netip.AddrPort `json:"addrs,omitempty"`
	From      []netip.Addr     `json:"from,omitempty"` // lighthouses that listed it
	LastSeenS int64            `json:"lastSeenS"`      // seconds since a roster or the cache mentioned it; -1 never
}

var rosterSourceNames = [...]string{"config", "roster", "cache"}
var rosterStateNames = [...]string{"candidate", "active", "rejected"}

// rosterView is the owner's picture of every lighthouse this node knows: the
// effective list first, in the order GetLighthouses gives, then candidates
// and rejected ones by address. nil on a lighthouse or with the block off.
func (lh *LightHouse) rosterView(now time.Time) []ControlLighthouse {
	r := lh.roster
	if lh.amLighthouse || r == nil {
		return nil
	}
	// Read before roster.mu: an atomic, and it must not nest under it.
	effective := lh.GetLighthouses()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.group == "" {
		return nil
	}
	out := make([]ControlLighthouse, 0, len(effective)+len(r.entries))
	for _, vpn := range effective {
		if e := r.entries[vpn]; e != nil {
			out = append(out, e.view(now))
		} else {
			out = append(out, ControlLighthouse{VpnAddr: vpn, Source: "config", State: "active", LastSeenS: -1})
		}
	}
	rest := make([]ControlLighthouse, 0, len(r.entries))
	for vpn, e := range r.entries {
		if !slices.Contains(effective, vpn) {
			rest = append(rest, e.view(now))
		}
	}
	slices.SortFunc(rest, func(a, b ControlLighthouse) int { return a.VpnAddr.Compare(b.VpnAddr) })
	return append(out, rest...)
}

// view copies an entry for status. Needs roster.mu.
func (e *rosterEntry) view(now time.Time) ControlLighthouse {
	v := ControlLighthouse{
		VpnAddr:   e.vpn,
		Source:    rosterSourceNames[e.source],
		State:     rosterStateNames[e.state],
		Addrs:     e.union(),
		LastSeenS: -1,
	}
	for _, s := range sortedSenders(e) {
		if s != rosterCacheSender {
			v.From = append(v.From, s)
		}
	}
	if !e.lastSeen.IsZero() {
		v.LastSeenS = int64(max(now.Sub(e.lastSeen), 0) / time.Second)
	}
	return v
}
