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

// buildLinkEntries turns path statistics into report entries. Paths that
// never answered have no RTT to report and are left out; so are numbers
// older than maxAge, which describe a path that is no longer probed.
func buildLinkEntries(hosts []*HostInfo, now time.Time, maxAge time.Duration) []*LinkEntry {
	if maxAge <= 0 {
		return nil
	}
	sorted := slices.Clone(hosts)
	slices.SortFunc(sorted, func(a, b *HostInfo) int {
		return a.vpnAddrs[0].Compare(b.vpnAddrs[0])
	})
	var out []*LinkEntry
	for _, h := range sorted {
		for _, s := range h.pathSnapshots(now) {
			if !s.haveTypical || s.age > maxAge {
				continue
			}
			out = append(out, linkEntryFor(h, s))
		}
	}
	return out
}

// linkEntryFor builds one report entry; the caller has already checked that
// the snapshot has a measured RTT.
func linkEntryFor(h *HostInfo, s pathSnapshot) *LinkEntry {
	return &LinkEntry{
		Peer:         protoAddrOrNil(h.vpnAddrs[0]),
		Via:          protoAddrOrNil(s.key.relay),
		ChainNext:    protoAddrOrNil(s.key.chainNext),
		Uplink:       uint32(s.key.uplink),
		RttUs:        uint32(min(s.typical.Microseconds(), math.MaxUint32)),
		LossPermille: uint32(math.Round(s.loss * 1000)),
		AgeS:         uint32(min(int64(s.age/time.Second), math.MaxUint32)),
	}
}

// linkReportMinGap keeps a flapping path from turning the report into a
// flood: at most one unscheduled report per 5 seconds (README Р9).
const linkReportMinGap = 5 * time.Second

// linkReportGate decides whether an unscheduled report may go now. It has no
// lock: only the report loop goroutine touches it.
type linkReportGate struct {
	last time.Time
}

// allow says whether a report may go now, and if not, how long to wait.
func (g *linkReportGate) allow(now time.Time) (ok bool, wait time.Duration) {
	if g.last.IsZero() || now.Sub(g.last) >= linkReportMinGap {
		return true, 0
	}
	return false, linkReportMinGap - now.Sub(g.last)
}

// sent records that a report went out, scheduled or not.
func (g *linkReportGate) sent(now time.Time) {
	g.last = now
}

// linkReporter tells the lighthouses what this node has measured, so that
// they can build the link map and suggest detours (README Р9).
type linkReporter struct {
	l       *slog.Logger
	hostMap *HostMap
	lh      *LightHouse
	w       EncWriter
	self    netip.Addr // first vpn address of this node
	amRelay func() bool
	// chainReady is optional (nil: never ready); set before Start.
	chainReady    func() bool
	probeInterval func() time.Duration

	interval atomic.Int64 // time.Duration; 0 = off
	// seq is seeded with the clock so that a restarted node starts above its
	// previous numbers: the lighthouse drops a report whose seq is lower than
	// the stored one until the row expires (README Р10).
	seq      atomic.Uint64 // one value per report
	trigger  chan struct{} // capacity 1, see Nudge
	reloaded chan struct{} // capacity 1, interval changed
	// gate is touched only by the Start goroutine, so it needs no lock.
	gate linkReportGate

	nb, out, pb []byte // own buffers: sends happen on the Start goroutine only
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
	c.RegisterReloadCallback(func(c *config.C) { r.reload(c, false) })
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

// report sends one report to every lighthouse. A report that does not fit in
// one message goes out as several with the same seq (README Р8).
func (r *linkReporter) report(now time.Time) {
	entries := buildLinkEntries(r.hostMap.uniqueHosts(), now, 3*r.probeInterval())
	seq := r.seq.Add(1)
	chunks := chunkBySize(entries, linkReportMaxEntries, linkReportMaxBytes)
	if len(chunks) == 0 {
		// An empty report still carries the flags: the lighthouse needs to
		// know who may act as a transit even before it has measured anything.
		chunks = [][]*LinkEntry{nil}
	}
	flags := r.flags()
	for _, chunk := range chunks {
		r.deliver(&NebulaMeta{
			Type:    NebulaMeta_LinkReport,
			Details: &NebulaMetaDetails{Links: chunk, Seq: seq, Flags: flags},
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
	return f
}

// deliver sends one message to each lighthouse. A lighthouse has no
// lighthouse.hosts, so it stores its own report itself and tells the other
// lighthouses about it as a forward from itself (README Р11).
func (r *linkReporter) deliver(meta *NebulaMeta, now time.Time) {
	if r.lh.linkMap != nil {
		r.deliverOwn(meta, now)
		return
	}
	// A lighthouse does not push a node its own row (048); without this
	// the links "I am X" would have to come from X's row only.
	d := meta.Details
	if r.lh.nodeMap != nil {
		r.lh.nodeMap.apply(r.self, d.Seq, d.Flags, d.Links, now)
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

// deliverOwn applies the report to the local map and then forwards it. The
// order matters: forwardLinkReport rewrites Type and Origin of meta in place.
func (r *linkReporter) deliverOwn(meta *NebulaMeta, now time.Time) {
	d := meta.Details
	r.lh.linkMap.apply(r.self, d.Seq, d.Flags, d.Links, now)
	r.lh.forwardLinkReport(r.w, meta, r.self, netip.Addr{}, r.pb, r.nb, r.out)
}

// Nudge asks for an unscheduled report. Safe on a nil reporter and never
// blocks: the path probe calls it from the connection manager's tick.
func (r *linkReporter) Nudge() {
	if r == nil {
		return
	}
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

// reportTimers holds the loop's two timers: the periodic ticker and the
// one-shot timer for a nudged report the gate deferred.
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

// resetTicker (re)creates the ticker from the current interval; zero leaves
// it off.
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

// Start runs the report loop until ctx ends.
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

// sendNow sends a report and records it in the gate, scheduled or not: a
// report that just went out has already told the lighthouses everything.
func (r *linkReporter) sendNow(now time.Time) {
	r.report(now)
	r.gate.sent(now)
}

// onNudge reports at once if the gate allows, otherwise returns a timer for
// the earliest moment it does.
func (r *linkReporter) onNudge(now time.Time) (*time.Timer, <-chan time.Time) {
	ok, wait := r.gate.allow(now)
	if ok {
		r.sendNow(now)
		return nil, nil
	}
	t := time.NewTimer(wait)
	return t, t.C
}
