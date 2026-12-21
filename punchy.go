package nebula

import (
	"context"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/udp"
)

// holepunchQueueSize buffers the channel that pending holepunchJobs land on after their delay timer fires.
const holepunchQueueSize = 64

// holepunchJob is one scheduled item delivered to the worker goroutine.
//   - target valid -> send a UDP punch to target. vpnAddr, if set, is the peer's vpn addr carried for log context.
//   - target invalid, vpnAddr valid -> send an encrypted test packet to vpnAddr (a "punchback").
type holepunchJob struct {
	target  netip.AddrPort
	vpnAddr netip.Addr
}

// lighthouseChecker is the slice of LightHouse that Punchy actually needs.
// Defined here so Punchy doesn't take a *LightHouse dependency (LightHouse
// already holds a *Punchy, and the bidirectional pointer reference is awkward
// even within the same package). Tests can also substitute a fake.
type lighthouseChecker interface {
	IsAnyLighthouseAddr(vpnAddrs []netip.Addr) bool
}

type Punchy struct {
	punch           atomic.Bool
	respond         atomic.Bool
	delay           atomic.Int64
	respondDelay    atomic.Int64
	punchEverything atomic.Bool

	sched     *Scheduler[holepunchJob]
	punchConn udp.Conn
	// punchConns are the listen.uplinks sockets in config order, nil when
	// listen.uplinks is unset. Set once before Start and read-only afterward.
	punchConns        []udp.Conn
	metricHolepunchTx metrics.Counter
	metricPunchyTx    metrics.Counter

	ctx  context.Context
	ifce EncWriter
	hm   *HostMap
	lh   lighthouseChecker

	l *slog.Logger
}

func NewPunchyFromConfig(l *slog.Logger, c *config.C, punchConn udp.Conn) *Punchy {
	p := &Punchy{
		l:              l,
		punchConn:      punchConn,
		sched:          NewScheduler[holepunchJob](holepunchQueueSize),
		metricPunchyTx: metrics.GetOrRegisterCounter("messages.tx.punchy", nil),
	}

	if c.GetBool("stats.lighthouse_metrics", false) {
		p.metricHolepunchTx = metrics.GetOrRegisterCounter("messages.tx.holepunch", nil)
	} else {
		p.metricHolepunchTx = metrics.NilCounter{}
	}

	p.reload(c, true)
	c.RegisterReloadCallback(func(c *config.C, r *config.Reload) {
		r.RestartRequiredIfChanged("stats.lighthouse_metrics")
		p.reload(c, false)
	})

	return p
}

func (p *Punchy) reload(c *config.C, initial bool) {
	if initial || c.HasChanged("punchy.punch") || c.HasChanged("punchy") {
		var yes bool
		if c.IsSet("punchy.punch") {
			yes = c.GetBool("punchy.punch", false)
		} else {
			// Deprecated fallback
			yes = c.GetBool("punchy", false)
		}

		old := p.punch.Swap(yes)
		switch {
		case initial && yes:
			p.l.Info("punchy enabled")
		case initial:
			p.l.Info("punchy disabled")
		case old != yes:
			p.l.Info("punchy.punch changed", "punch", yes)
		}
	}

	if initial || c.HasChanged("punchy.respond") || c.HasChanged("punch_back") {
		var yes bool
		if c.IsSet("punchy.respond") {
			yes = c.GetBool("punchy.respond", false)
		} else {
			// Deprecated fallback
			yes = c.GetBool("punch_back", false)
		}

		old := p.respond.Swap(yes)
		if !initial && old != yes {
			p.l.Info("punchy.respond changed", "respond", yes)
		}
	}

	//NOTE: this will not apply to any in progress operations, only the next one
	if initial || c.HasChanged("punchy.delay") {
		newDelay := int64(c.GetDuration("punchy.delay", time.Second))
		old := p.delay.Swap(newDelay)
		if !initial && old != newDelay {
			p.l.Info("punchy.delay changed", "delay", time.Duration(newDelay))
		}
	}

	if initial || c.HasChanged("punchy.target_all_remotes") {
		yes := c.GetBool("punchy.target_all_remotes", false)
		old := p.punchEverything.Swap(yes)
		if !initial && old != yes {
			p.l.Info("punchy.target_all_remotes changed", "target_all_remotes", yes)
		}
	}

	if initial || c.HasChanged("punchy.respond_delay") {
		newDelay := int64(c.GetDuration("punchy.respond_delay", 5*time.Second))
		old := p.respondDelay.Swap(newDelay)
		if !initial && old != newDelay {
			p.l.Info("punchy.respond_delay changed", "respond_delay", time.Duration(newDelay))
		}
	}
}

// Schedule queues a punch packet to target, to be sent after the configured delay.
// vpnAddr is the peer's vpn addr, used for log context when the packet actually fires.
// No-op if target is not a valid AddrPort or if Start has not yet been called. Safe to call from any goroutine.
func (p *Punchy) Schedule(target netip.AddrPort, vpnAddr netip.Addr) {
	if !target.IsValid() || p.ctx == nil {
		return
	}
	p.scheduleJob(holepunchJob{target: target, vpnAddr: vpnAddr}, time.Duration(p.delay.Load()))
}

// ScheduleRespond queues a punchback test packet to vpnAddr after the configured respond delay,
// gated on punchy.respond. No-op when respond is disabled or before Start has been called.
func (p *Punchy) ScheduleRespond(vpnAddr netip.Addr) {
	if !p.respond.Load() || p.ctx == nil {
		return
	}
	p.scheduleJob(holepunchJob{vpnAddr: vpnAddr}, time.Duration(p.respondDelay.Load()))
}

// scheduleJob delegates to the pooled Scheduler.
// The callback observes p.ctx so a job that becomes due after Stop is dropped instead of queued.
func (p *Punchy) scheduleJob(job holepunchJob, delay time.Duration) {
	p.sched.Schedule(p.ctx, job, delay)
}

// SetUplinkConns makes every punch leave from all uplink sockets (conns[0]
// being punchConn) so each provider NAT holds an open pinhole for per-uplink
// probes and failover. Call before Start.
func (p *Punchy) SetUplinkConns(conns []udp.Conn) {
	p.punchConns = conns
}

// conns returns every configured uplink socket, or punchConn alone.
func (p *Punchy) conns() []udp.Conn {
	if len(p.punchConns) == 0 {
		return []udp.Conn{p.punchConn}
	}
	return p.punchConns
}

// punchFromAll writes b to addr from every uplink socket and increments metric
// for each successful write.
func (p *Punchy) punchFromAll(b []byte, addr netip.AddrPort, metric metrics.Counter) {
	for _, c := range p.conns() {
		if c == nil {
			continue
		}
		if c.WriteTo(b, addr) == nil {
			metric.Inc(1)
		}
	}
}

type remoteAllowListGetter interface {
	GetRemoteAllowList() *RemoteAllowList
}

func (p *Punchy) allowRemote(vpnAddrs []netip.Addr, addr netip.Addr) bool {
	g, ok := p.lh.(remoteAllowListGetter)
	if !ok {
		return true
	}
	ral := g.GetRemoteAllowList()
	if ral == nil {
		return true
	}
	if len(vpnAddrs) == 0 {
		return ral.AllowUnknownVpnAddr(addr)
	}
	return ral.AllowAll(vpnAddrs, addr)
}

// SendPunch sends an immediate keepalive punch for an idle hostinfo.
// The configured punchy.target_all_remotes mode picks the targets. Gated on punchy.punch and the lighthouse-skip rule
// (lighthouses don't get keepalive punches because the regular update interval keeps their NAT state warm).
func (p *Punchy) SendPunch(hostinfo *HostInfo) {
	if !p.punch.Load() {
		return
	}
	if p.lh.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		return
	}

	if p.punchEverything.Load() {
		p.sendPunchToAllRemotes(hostinfo)
	} else if hr := hostinfo.GetRemote(); hr.IsValid() && p.allowRemote(hostinfo.vpnAddrs, hr.Addr()) {
		p.punchFromAll([]byte{1}, hr, p.metricPunchyTx)
	}
}

// SendPunchToAll punches every known remote for hostinfo, but only when punchy.target_all_remotes is enabled.
// The connection manager calls this during outbound-only traffic: the outbound traffic itself keeps the primary's
// NAT state warm, but non-primary remotes need separate refresh, so we fan out to all of them (the redundant
// primary punch is harmless). Gated on punchy.punch and the lighthouse-skip rule.
func (p *Punchy) SendPunchToAll(hostinfo *HostInfo) {
	if !p.punchEverything.Load() {
		return
	}
	if !p.punch.Load() {
		return
	}
	if p.lh.IsAnyLighthouseAddr(hostinfo.vpnAddrs) {
		return
	}
	p.sendPunchToAllRemotes(hostinfo)
}

func (p *Punchy) sendPunchToAllRemotes(hostinfo *HostInfo) {
	if r := hostinfo.GetRemotes(); r != nil {
		r.ForEach(p.hm.GetPreferredRanges(), func(addr netip.AddrPort, preferred bool) {
			if !p.allowRemote(hostinfo.vpnAddrs, addr.Addr()) {
				return
			}
			p.punchFromAll([]byte{1}, addr, p.metricPunchyTx)
		})
	}
}

// PunchPublicRemotes sends an immediate 1-byte UDP hole-punch packet to every
// known non-private global unicast underlay address in rl across all local
// uplinks that is permitted by remote_allow_list. Used during coordinated
// relay-to-direct recovery so both sides open NAT/firewall conntrack
// simultaneously; peers whose public addresses are filtered by
// remote_allow_list have no permitted public remotes and are untouched.
func (p *Punchy) PunchPublicRemotes(rl *RemoteList) int {
	if p == nil || rl == nil || !p.punch.Load() || (p.punchConn == nil && len(p.punchConns) == 0) {
		return 0
	}
	sent := 0
	for _, ap := range rl.CopyAddrs(nil) {
		a := ap.Addr().Unmap()
		if a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && p.allowRemote(rl.vpnAddrs, a) {
			p.punchFromAll([]byte{1}, ap, p.metricPunchyTx)
			sent++
		}
	}
	return sent
}

// Start wires the runtime dependencies and spawns the scheduler worker.
func (p *Punchy) Start(ctx context.Context, ifce EncWriter, hm *HostMap, lh lighthouseChecker) {
	p.ctx = ctx
	p.ifce = ifce
	p.hm = hm
	p.lh = lh

	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)

	go p.sched.Run(ctx, func(job holepunchJob) {
		p.runJob(job, nb, out)
	})
}

// runJob executes one scheduled punch: a 1-byte zero packet to a target
// address across all uplinks, or an empty Nebula test packet to a VPN address.
func (p *Punchy) runJob(job holepunchJob, nb, out []byte) {
	switch {
	case job.target.IsValid():
		if p.l.Enabled(context.Background(), slog.LevelDebug) {
			p.l.Debug("Punching", "target", job.target, "vpnAddr", job.vpnAddr)
		}
		p.punchFromAll([]byte{0}, job.target, p.metricHolepunchTx)
	case job.vpnAddr.IsValid():
		// A nebula test packet to the host trying to contact us.
		// In the case of a double nat or other difficult scenario, this may help establish a tunnel.
		if p.l.Enabled(context.Background(), slog.LevelDebug) {
			p.l.Debug("Sending a nebula test packet", "vpnAddr", job.vpnAddr)
		}
		p.ifce.SendMessageToVpnAddr(header.Test, header.TestRequest, job.vpnAddr, []byte(""), nb, out)
	}
}
