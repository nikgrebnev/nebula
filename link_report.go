package nebula

import (
	"context"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
)

// buildLinkEntries turns rolling path-probe statistics into LinkReport entries.
// Unanswered paths and measurements older than maxAge are omitted.
func buildLinkEntries(hosts []*HostInfo, now time.Time, maxAge time.Duration) []*LinkEntry {
	return buildLinkEntriesGated(hosts, now, maxAge, false)
}

func buildLinkEntriesGated(hosts []*HostInfo, now time.Time, maxAge time.Duration, bulkGate bool) []*LinkEntry {
	if maxAge <= 0 {
		return nil
	}
	sorted := slices.Clone(hosts)
	slices.SortFunc(sorted, func(a, b *HostInfo) int {
		return a.vpnAddrs[0].Compare(b.vpnAddrs[0])
	})
	var out []*LinkEntry
	for _, h := range sorted {
		snaps := h.pathSnapshots(now)
		cur, haveCur := h.currentPathKey()
		exact := false
		if haveCur {
			for _, s := range snaps {
				if s.key == cur {
					exact = true
					break
				}
			}
		}
		matchedFallback := false
		for _, s := range snaps {
			if !s.haveTypical || s.age > maxAge {
				continue
			}
			isCur := false
			if haveCur {
				if exact {
					isCur = s.key == cur
				} else if !matchedFallback && cur.relay.IsValid() && !cur.chainNext.IsValid() && s.key.relay == cur.relay {
					// Mirror statFor: an unpinned chain tunnel's currentPathKey
					// knows only the first relay, not chainNext.
					isCur = true
					matchedFallback = true
				}
			}
			e := linkEntryFor(h, s)
			e.Active = isCur
			if br, bok := h.bulkResultFor(s.key); bok && now.Sub(br.At) <= bulkProbeBlockTTL {
				e.BulkState = bulkStateCode(br.State)
			}
			if bulkGate && h.bulkBlocked(s.key, now) {
				e.LossPermille = 1000
			}
			out = append(out, e)
		}
	}
	return out
}

// linkEntryFor builds one LinkEntry for a snapshot with a measured RTT.
func linkEntryFor(h *HostInfo, s pathSnapshot) *LinkEntry {
	rttUs := s.typical.Microseconds()
	if rttUs < 1 {
		rttUs = 1 // sub-microsecond RTT must not encode as 0 ("unmeasured")
	}
	return &LinkEntry{
		Peer:         protoAddrOrNil(h.vpnAddrs[0]),
		Via:          protoAddrOrNil(s.key.relay),
		ChainNext:    protoAddrOrNil(s.key.chainNext),
		Uplink:       uint32(s.key.uplink),
		RttUs:        uint32(min(rttUs, math.MaxUint32)),
		LossPermille: uint32(math.Round(s.loss * 1000)),
		AgeS:         uint32(min(int64(s.age/time.Second), math.MaxUint32)),
	}
}

// linkReportMinGap rate-limits unscheduled reports triggered by path changes
// so a flapping link cannot flood lighthouses.
const linkReportMinGap = 5 * time.Second

// linkReportGate tracks rate-limiting for unscheduled reports. Only touched by
// the linkReporter.Start goroutine.
type linkReportGate struct {
	last time.Time
}

func (g *linkReportGate) allow(now time.Time) (ok bool, wait time.Duration) {
	if g.last.IsZero() || now.Sub(g.last) >= linkReportMinGap {
		return true, 0
	}
	return false, linkReportMinGap - now.Sub(g.last)
}

func (g *linkReportGate) sent(now time.Time) {
	g.last = now
}

// linkReporter periodically sends this node's measured link telemetry to
// lighthouses so they can maintain a mesh-wide reachability map.
type linkReporter struct {
	l       *slog.Logger
	hostMap *HostMap
	lh      *LightHouse
	w       EncWriter
	self    netip.Addr // first VPN address of this node
	amRelay func() bool
	// chainReady, lowMTU, exitNat, bulkGate, and selfName are optional hooks set before Start.
	chainReady    func() bool
	lowMTU        func() bool
	exitNat       func() bool
	bulkGate      func() bool
	selfName      func() string
	probeInterval func() time.Duration

	interval atomic.Int64 // time.Duration; 0 = disabled
	// seq is seeded from UnixNano so a restarted node starts above its
	// previous sequence numbers and does not get dropped as stale.
	seq      atomic.Uint64
	trigger  chan struct{} // capacity 1, see Nudge
	reloaded chan struct{} // capacity 1, interval changed
	gate     linkReportGate

	nb, out, pb []byte // owned by the Start goroutine
}

func newLinkReporterFromConfig(l *slog.Logger, c *config.C, hm *HostMap, lh *LightHouse, w EncWriter,
	self netip.Addr, amRelay func() bool, probeInterval func() time.Duration) *linkReporter {
	r := &linkReporter{
		l:             l,
		hostMap:       hm,
		lh:            lh,
		w:             w,
		self:          self,
		amRelay:       amRelay,
		probeInterval: probeInterval,
		trigger:       make(chan struct{}, 1),
		reloaded:      make(chan struct{}, 1),
		nb:            make([]byte, 12),
		out:           make([]byte, mtu),
		pb:            make([]byte, mtu),
	}
	r.seq.Store(uint64(time.Now().UnixNano()))
	r.reload(c, true)
	c.RegisterReloadCallback(func(c *config.C, _ *config.Reload) { r.reload(c, false) })
	return r
}

func (r *linkReporter) reload(c *config.C, initial bool) {
	if !initial && !c.HasChanged("lighthouse.link_report_interval") {
		return
	}
	d := max(c.GetDuration("lighthouse.link_report_interval", 0), 0)
	r.interval.Store(int64(d))
	r.l.Info("Link report interval", "interval", d)
	select {
	case r.reloaded <- struct{}{}:
	default:
	}
}

// report sends one LinkReport (split into MTU-safe chunks sharing one seq) to
// every configured lighthouse, or applies it locally and forwards to sync_with
// peers when running on a lighthouse.
func (r *linkReporter) report(now time.Time) {
	bulkGate := r.bulkGate != nil && r.bulkGate()
	entries := buildLinkEntriesGated(r.hostMap.uniqueHosts(), now, 3*r.probeInterval(), bulkGate)
	seq := r.seq.Add(1)
	chunks := chunkBySize(entries, linkReportMaxEntries, linkReportMaxBytes)
	if len(chunks) == 0 {
		// An empty report still advertises origin flags and certificate name so
		// lighthouses learn relay capability before measurements arrive.
		chunks = [][]*LinkEntry{nil}
	}
	flags := r.flags()
	originName := ""
	if r.selfName != nil {
		originName = trimOriginName(r.selfName())
	}
	for _, chunk := range chunks {
		r.deliver(&NebulaMeta{
			Type:    NebulaMeta_LinkReport,
			Details: &NebulaMetaDetails{Links: chunk, Seq: seq, Flags: flags, OriginName: originName},
		}, now)
	}
	if r.l.Enabled(context.Background(), slog.LevelDebug) {
		r.l.Debug("Link report sent", "seq", seq, "entries", len(entries), "messages", len(chunks))
	}
}

func (r *linkReporter) flags() uint32 {
	var f uint32
	if r.amRelay() {
		f |= linkFlagAmRelay
	}
	if r.chainReady != nil && r.chainReady() {
		f |= linkFlagChainReady
	}
	if r.lowMTU != nil && r.lowMTU() {
		f |= linkFlagLowMTU
	}
	if r.exitNat != nil && r.exitNat() {
		f |= linkFlagExitNat
	}
	return f
}

func (r *linkReporter) deliver(meta *NebulaMeta, now time.Time) {
	if r.lh.linkMap != nil {
		r.deliverOwn(meta, now)
		return
	}
	// Lighthouses do not push a node its own row back; record our own
	// observations directly in nodeMap so local detour calculation uses them.
	d := meta.Details
	if r.lh.nodeMap != nil {
		r.lh.nodeMap.apply(r.self, d.Seq, d.Flags, d.Links, now)
		if d.OriginName != "" {
			r.lh.nodeMap.setOriginName(r.self, d.OriginName)
		}
	}
	n, err := meta.MarshalTo(r.pb)
	if err != nil {
		r.l.Error("Failed to marshal link report", "error", err)
		return
	}
	lighthouses := r.lh.GetLighthouses()
	for _, addr := range lighthouses {
		r.w.SendMessageToVpnAddr(header.LightHouse, 0, addr, r.pb[:n], r.nb, r.out)
	}
	r.lh.metricTx(NebulaMeta_LinkReport, int64(len(lighthouses)))
}

// deliverOwn stores a lighthouse's own report in its local linkMap and forwards
// it to sync_with peers.
func (r *linkReporter) deliverOwn(meta *NebulaMeta, now time.Time) {
	d := meta.Details
	r.lh.linkMap.apply(r.self, d.Seq, d.Flags, d.Links, now)
	if d.OriginName != "" {
		r.lh.linkMap.setOriginName(r.self, d.OriginName)
	}
	r.lh.forwardLinkReport(r.w, meta, r.self, netip.Addr{}, r.pb, r.nb, r.out)
}

// Nudge requests an unscheduled report (rate-limited by linkReportMinGap).
// Safe to call on a nil reporter and never blocks.
func (r *linkReporter) Nudge() {
	if r == nil {
		return
	}
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

type reportTimers struct {
	ticker  *time.Ticker
	tick    <-chan time.Time
	delayed *time.Timer
	late    <-chan time.Time
}

func (t *reportTimers) stopDelayed() {
	if t.delayed != nil {
		t.delayed.Stop()
		t.delayed, t.late = nil, nil
	}
}

func (t *reportTimers) resetTicker(interval time.Duration) {
	if t.ticker != nil {
		t.ticker.Stop()
		t.ticker, t.tick = nil, nil
	}
	if interval > 0 {
		t.ticker = time.NewTicker(interval)
		t.tick = t.ticker.C
	}
}

func (t *reportTimers) stopAll() {
	t.stopDelayed()
	if t.ticker != nil {
		t.ticker.Stop()
	}
}

// Start runs the periodic and event-driven reporting loop until ctx is canceled.
func (r *linkReporter) Start(ctx context.Context) {
	var t reportTimers
	defer t.stopAll()
	t.resetTicker(time.Duration(r.interval.Load()))

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.reloaded:
			t.resetTicker(time.Duration(r.interval.Load()))
			if t.tick == nil {
				t.stopDelayed()
			}
		case now := <-t.tick:
			t.stopDelayed()
			r.sendNow(now)
		case <-t.late:
			t.delayed, t.late = nil, nil
			r.sendNow(time.Now())
		case <-r.trigger:
			if t.tick == nil || t.delayed != nil {
				continue
			}
			t.delayed, t.late = r.onNudge(time.Now())
		}
	}
}

func (r *linkReporter) sendNow(now time.Time) {
	r.report(now)
	r.gate.sent(now)
}

func (r *linkReporter) onNudge(now time.Time) (*time.Timer, <-chan time.Time) {
	ok, wait := r.gate.allow(now)
	if ok {
		r.sendNow(now)
		return nil, nil
	}
	tm := time.NewTimer(wait)
	return tm, tm.C
}
