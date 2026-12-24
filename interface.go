package nebula

import (
	"context"
	"crypto/fips140"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/util"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/firewall"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/batch"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/ratelimit"
	"github.com/slackhq/nebula/udp"
)

const mtu = 9001

type InterfaceConfig struct {
	HostMap            *HostMap
	Outside            udp.Conn
	Inside             overlay.Device
	pki                *PKI
	Cipher             string
	Firewall           *Firewall
	DnsServer          *dnsServer
	HandshakeManager   *HandshakeManager
	lightHouse         *LightHouse
	connectionManager  *connectionManager
	DropLocalBroadcast bool
	DropMulticast      bool
	routines           int
	MessageMetrics     *MessageMetrics
	version            string
	relayManager       *relayManager
	punchy             *Punchy
	isolatedExit       *isolatedExitPolicy
	phoneIssuer        *PhoneIssuer

	tryPromoteEvery uint32
	reQueryEvery    uint32
	reQueryWait     time.Duration

	ConntrackCacheTimeout time.Duration

	// CpuAffinity, when non-empty, names the CPUs each TUN reader goroutine
	// should pin to. Queue i pins to CpuAffinity[i % len(CpuAffinity)] —
	// shorter lists than `routines` cycle. Empty list keeps the default
	// pin-to-(i % NumCPU) behavior. Only consulted when PinThreads is true.
	CpuAffinity []int
	// PinThreads controls whether each TUN reader OS thread is pinned to a
	// single CPU (via tun.pin_threads, default true). Pinning keeps each
	// goroutine's sendmmsg on one XPS-selected NIC TX ring so per-flow
	// packets stay ordered on the wire.
	PinThreads bool

	// Uplinks are the sockets opened for listen.uplinks, empty when unset.
	Uplinks []UplinkConn

	l *slog.Logger
}

type Interface struct {
	hostMap               *HostMap
	outside               udp.Conn
	inside                overlay.Device
	pki                   *PKI
	firewall              *Firewall
	connectionManager     *connectionManager
	handshakeManager      *HandshakeManager
	dnsServer             *dnsServer
	exitNat               *exitNat
	egressProxy           *egressProxy
	proxyRouter           *proxyRouter
	exitClient            *exitClient
	vpnPanel              *vpnPanel
	isolatedExit          *isolatedExitPolicy
	phoneRegistry         *PhoneRegistry
	phoneIssuer           *PhoneIssuer
	createTime            time.Time
	lightHouse            *LightHouse
	myBroadcastAddrsTable *bart.Lite
	myVpnAddrs            []netip.Addr // A list of addresses assigned to us via our certificate
	myVpnAddrsTable       *bart.Lite
	myVpnNetworks         []netip.Prefix // A list of networks assigned to us via our certificate
	myVpnNetworksTable    *bart.Lite
	dropLocalBroadcast    bool
	dropMulticast         bool
	routines              int
	disconnectInvalid     atomic.Bool
	closed                atomic.Bool
	// cpuAffinity, when non-empty, names the CPUs each TUN reader goroutine
	// should pin to. Queue i pins to cpuAffinity[i % len(cpuAffinity)].
	// Empty falls back to the default pin-to-(allowed CPU) behavior.
	// Only consulted when pinThreads is true.
	cpuAffinity []int
	// pinThreads controls whether listenIn pins each TUN reader OS thread to
	// a CPU at all (tun.pin_threads, default true). When false, threads are
	// left free to migrate as on stock nebula.
	pinThreads   bool
	relayManager *relayManager

	tryPromoteEvery atomic.Uint32
	reQueryEvery    atomic.Uint32
	reQueryWait     atomic.Int64

	sendRecvErrorConfig   recvErrorConfig
	acceptRecvErrorConfig recvErrorConfig

	// Bumped on every udp rebind, tunnels compare it to decide they need a punch from the far side
	rebindEpoch atomic.Uint32
	version     string

	conntrackCacheTimeout time.Duration

	ctx     context.Context
	writers []udp.Conn
	// uplinks are opened once at startup and never recreated on reload;
	// uplinks[0].Conn is writers[0].
	uplinks []UplinkConn
	queues  []tio.Queue
	// batchers is one per tun queue, wrapping queues[i]. readOutsidePackets
	// commits plaintext into the batcher; the plaintext is decrypted
	// in place inside the UDP receive buffers, so listenOut must call Flush
	// at the end of each UDP recvmmsg batch, before those buffers are
	// reused (every udp.Conn ListenOut guarantees that ordering).
	batchers []*batch.MultiCoalescer
	// uplinkBatchers[k] serves the reader of uplinks[k] for k >= 1; index 0
	// stays nil because listenOut(0) uses batchers[0]. Each reader needs its
	// own coalescer even though all write into tun queue 0.
	uplinkBatchers []*batch.MultiCoalescer
	wg             sync.WaitGroup
	// readers covers just the listenIn and listenOut goroutines, wg also holds the construction token Close releases
	readers sync.WaitGroup

	udpTxErrLimiter      *ratelimit.Limiter // udp direct transmit error log limiter
	udpRelayTxErrLimiter *ratelimit.Limiter // udp relay transmit error log limiter
	txOversizeLimiter    *ratelimit.Limiter // oversized outbound packet drop log limiter

	// fatalErr holds the first unexpected reader error that caused shutdown.
	// nil means "no fatal error" (yet)
	fatalErr atomic.Pointer[error]
	// triggerShutdown is a function that will be run exactly once, when onFatal swaps something non-nil into fatalErr
	triggerShutdown func()

	metricHandshakes    metrics.Histogram
	messageMetrics      *MessageMetrics
	cachedPacketMetrics *cachedPacketMetrics
	// metricTxDropped counts outbound packets the underlay refused, both a short count from
	// the batched path and a failed single-packet write.
	metricTxDropped metrics.Counter
	// metricNoPathDropped counts outbound packets discarded because the peer has
	// no direct remote and no resolved relay.
	metricNoPathDropped metrics.Counter
	// metricIsolatedDropped counts packets dropped by isolated_exit_cidrs data-plane isolation.
	metricIsolatedDropped metrics.Counter

	trafficSample atomic.Pointer[TrafficSampleFunc]

	l *slog.Logger
}

// TrafficSampleFunc is invoked once per accepted plaintext IP packet entering or
// leaving a peer tunnel. Implementations must not retain packet past return.
type TrafficSampleFunc func(outbound bool, peerIP netip.Addr, packet []byte)

func (f *Interface) setTrafficSampleCallback(fn TrafficSampleFunc) {
	if f == nil {
		return
	}
	if fn == nil {
		f.trafficSample.Store(nil)
		return
	}
	f.trafficSample.Store(&fn)
}

func (f *Interface) sampleTraffic(outbound bool, hostinfo *HostInfo, packet []byte) {
	ptr := f.trafficSample.Load()
	if ptr == nil {
		return
	}
	fn := *ptr
	if fn == nil || hostinfo == nil || len(hostinfo.vpnAddrs) == 0 {
		return
	}
	fn(outbound, hostinfo.vpnAddrs[0], packet)
}

type EncWriter interface {
	SendVia(via *HostInfo, relay *Relay, ad, nb, out []byte, nocopy bool, q int)
	SendMessageToVpnAddr(t header.MessageType, st header.MessageSubType, vpnAddr netip.Addr, p, nb, out []byte)
	SendMessageToHostInfo(t header.MessageType, st header.MessageSubType, hostinfo *HostInfo, p, nb, out []byte)
	Handshake(vpnAddr netip.Addr)
	GetHostInfo(vpnAddr netip.Addr) *HostInfo
	GetCertState() *CertState
	// SendMessageToRemote encrypts for hostinfo and sends to an explicit
	// underlay address through an explicit uplink, bypassing the tunnel's
	// active remote. Used by HostWhoami and per-uplink path probes.
	SendMessageToRemote(t header.MessageType, st header.MessageSubType,
		hostinfo *HostInfo, remote netip.AddrPort, uplink uint8,
		p, nb, out []byte)
}

type recvErrorConfig uint8

const (
	recvErrorAlways recvErrorConfig = iota
	recvErrorNever
	recvErrorPrivate
)

func (s recvErrorConfig) ShouldRecvError(endpoint netip.AddrPort) bool {
	switch s {
	case recvErrorPrivate:
		return endpoint.Addr().IsPrivate()
	case recvErrorAlways:
		return true
	case recvErrorNever:
		return false
	default:
		panic(fmt.Errorf("invalid recvErrorConfig value: %d", s))
	}
}

func (s recvErrorConfig) String() string {
	switch s {
	case recvErrorAlways:
		return "always"
	case recvErrorNever:
		return "never"
	case recvErrorPrivate:
		return "private"
	default:
		return fmt.Sprintf("invalid(%d)", s)
	}
}

func NewInterface(ctx context.Context, c *InterfaceConfig) (*Interface, error) {
	if c.Outside == nil {
		return nil, errors.New("no outside connection")
	}
	if c.Inside == nil {
		return nil, errors.New("no inside interface (tun)")
	}
	if c.pki == nil {
		return nil, errors.New("no certificate state")
	}
	if c.Firewall == nil {
		return nil, errors.New("no firewall rules")
	}
	if c.connectionManager == nil {
		return nil, errors.New("no connection manager")
	}

	udpTxErrLimiter, err := ratelimit.New(1, time.Second)
	if err != nil {
		return nil, err
	}
	udpRelayTxErrLimiter, err := ratelimit.New(1, time.Second)
	if err != nil {
		return nil, err
	}
	txOversizeLimiter, err := ratelimit.New(1, time.Second)
	if err != nil {
		return nil, err
	}

	if c.routines <= 1 {
		c.PinThreads = false //pinning is not useful unless there's more than one tun reader
	}

	cs := c.pki.getCertState()
	isolatedExit := c.isolatedExit
	if isolatedExit == nil {
		isolatedExit = &isolatedExitPolicy{}
	}
	ifce := &Interface{
		ctx:                   ctx,
		pki:                   c.pki,
		hostMap:               c.HostMap,
		outside:               c.Outside,
		inside:                c.Inside,
		firewall:              c.Firewall,
		dnsServer:             c.DnsServer,
		handshakeManager:      c.HandshakeManager,
		isolatedExit:          isolatedExit,
		phoneIssuer:           c.phoneIssuer,
		createTime:            time.Now(),
		lightHouse:            c.lightHouse,
		dropLocalBroadcast:    c.DropLocalBroadcast,
		dropMulticast:         c.DropMulticast,
		routines:              c.routines,
		version:               c.version,
		writers:               make([]udp.Conn, c.routines),
		uplinks:               c.Uplinks,
		batchers:              make([]*batch.MultiCoalescer, c.routines),
		myVpnNetworks:         cs.myVpnNetworks,
		myVpnNetworksTable:    cs.myVpnNetworksTable,
		myVpnAddrs:            cs.myVpnAddrs,
		myVpnAddrsTable:       cs.myVpnAddrsTable,
		myBroadcastAddrsTable: cs.myVpnBroadcastAddrsTable,
		relayManager:          c.relayManager,
		connectionManager:     c.connectionManager,
		conntrackCacheTimeout: c.ConntrackCacheTimeout,
		cpuAffinity:           c.CpuAffinity,
		pinThreads:            c.PinThreads,
		udpTxErrLimiter:       udpTxErrLimiter,
		udpRelayTxErrLimiter:  udpRelayTxErrLimiter,
		txOversizeLimiter:     txOversizeLimiter,

		metricHandshakes:      metrics.GetOrRegisterHistogram("handshakes", nil, metrics.NewExpDecaySample(1028, 0.015)),
		metricTxDropped:       metrics.GetOrRegisterCounter("udp.tx.dropped", nil),
		metricNoPathDropped:   metrics.GetOrRegisterCounter("hostinfo.no_path.dropped", nil),
		metricIsolatedDropped: metrics.GetOrRegisterCounter("isolated_exit.dropped", nil),
		messageMetrics:      c.MessageMetrics,
		cachedPacketMetrics: &cachedPacketMetrics{
			sent:    metrics.GetOrRegisterCounter("hostinfo.cached_packets.sent", nil),
			dropped: metrics.GetOrRegisterCounter("hostinfo.cached_packets.dropped", nil),
		},

		l: c.l,
	}

	ifce.tryPromoteEvery.Store(c.tryPromoteEvery)
	ifce.reQueryEvery.Store(c.reQueryEvery)
	ifce.reQueryWait.Store(int64(c.reQueryWait))

	ifce.connectionManager.intf = ifce

	// Held until Close so waiting on the interface blocks until the resources are actually released
	ifce.wg.Add(1)

	return ifce, nil
}

// ResetDirectRecoveryAndWakePathProbes resets relay-to-direct recovery backoff
// and path-probe cooldowns across active peers after a local network change or
// UDP socket rebind, then wakes the connection manager loop to probe promptly.
func (f *Interface) ResetDirectRecoveryAndWakePathProbes() {
	if f == nil {
		return
	}
	if f.hostMap != nil {
		f.hostMap.ForEachVpnAddr(func(hi *HostInfo) {
			if hi != nil {
				hi.resetDirectRecoveryAndWakeProbe()
			}
		})
	}
	if f.connectionManager != nil {
		f.connectionManager.wakeAfterNetworkChange()
	}
}

// activate creates the interface on the host. After the interface is created, any
// other services that want to bind listeners to its IP may do so successfully. However,
// the interface isn't going to process anything until run() is called.
func (f *Interface) activate() error {
	// actually turn on tun dev

	addr, err := f.outside.LocalAddr()
	if err != nil {
		f.l.Error("Failed to get udp listen address", "error", err)
	}

	f.l.Info("Nebula interface is active",
		"interface", f.inside.Name(),
		"networks", f.myVpnNetworks,
		"build", f.version,
		"udpAddr", addr,
		"fips140Version", fips140.Version(),
		"fips140Enabled", fips140.Enabled(),
		"fips140Enforced", fips140.Enforced(),
	)

	if f.routines > 1 && !f.outside.SupportsMultipleReaders() {
		f.routines = 1
		f.l.Warn("multiple udp readers are not supported on this platform, falling back to a single routine")
	}

	// Prepare the tun queues. A device that can't open that many hands back
	// fewer (a single queue on platforms without multiqueue support) and we
	// size the reader routines to what we actually got.
	queues, err := f.inside.Queues(f.routines)
	if err != nil {
		return err
	}
	if len(queues) < f.routines {
		// TODO: this clamp is only safe because it is unreachable when the
		// udp side has multiple readers (linux Queues opens exactly n or
		// errors; every other platform already clamped routines to 1 above).
		// If a platform ever returns fewer queues than routines with
		// SO_REUSEPORT sockets already bound, the surplus sockets get no
		// listenOut and the kernel blackholes every flow it hashes to them —
		// fail loudly or close the extra sockets instead.
		f.l.Warn("tun multiqueue is not supported on this platform, falling back to fewer routines",
			"requested", f.routines, "opened", len(queues))
		f.routines = len(queues)
	}
	f.queues = queues

	metrics.GetOrRegisterGauge("routines", nil).Update(int64(f.routines))

	f.makeBatchers()

	// On error the caller owns the cleanup, Control.Start cancels the service context
	// before releasing our resources so a waiter never observes a live context
	if err = f.inside.Activate(); err != nil {
		return err
	}

	return nil
}

// makeBatchers wires a tun write coalescer to every underlay reader. Without
// uplinks each queue has one reader writing directly to it. With uplinks the
// readers of uplinks 1.. also write into queue 0, so queue 0 is shared by
// multiple coalescers and its WriteGSO calls go through serialGSOQueue.
func (f *Interface) makeBatchers() {
	for i := range f.queues {
		f.batchers[i] = batch.NewMultiCoalescer(f.queues[i], f.l)
	}
	if len(f.uplinks) < 2 {
		return
	}
	var w0 io.Writer = f.queues[0]
	if gw, ok := f.queues[0].(tio.GSOWriter); ok {
		w0 = &serialGSOQueue{q: gw}
	}
	f.batchers[0] = batch.NewMultiCoalescer(w0, f.l)
	f.uplinkBatchers = make([]*batch.MultiCoalescer, len(f.uplinks))
	for k := 1; k < len(f.uplinks); k++ {
		f.uplinkBatchers[k] = batch.NewMultiCoalescer(w0, f.l)
	}
}

func (f *Interface) run() {
	// Launch n queues to read packets from udp
	for i := 0; i < f.routines; i++ {
		f.readers.Add(1)
		f.wg.Go(func() {
			defer f.readers.Done()
			f.listenOut(i)
		})
	}
	// Every uplink past the first is an additional UDP socket to read;
	// uplink 0 is writers[0] and listenOut(0) already reads it.
	for k := 1; k < len(f.uplinks); k++ {
		f.readers.Add(1)
		f.wg.Go(func() {
			defer f.readers.Done()
			f.listenOutUplink(k)
		})
	}

	// Launch n queues to read packets from tun dev
	for i := 0; i < f.routines; i++ {
		f.readers.Add(1)
		f.wg.Go(func() {
			defer f.readers.Done()
			f.listenIn(f.queues[i], i)
		})
	}

}

func (f *Interface) wait() error {
	f.wg.Wait()
	if e := f.fatalErr.Load(); e != nil {
		return *e
	}
	return nil
}

// onFatal stores the first fatal reader error, and calls triggerShutdown if it was the first one
func (f *Interface) onFatal(err error) {
	swapped := f.fatalErr.CompareAndSwap(nil, &err)
	if !swapped {
		return
	}
	if f.triggerShutdown != nil {
		f.triggerShutdown()
	}
}

type rxContext struct {
	q       int
	scratch []byte
	// nb is a re-usable nonce buffer for decrypt calls to use
	nb           []byte
	h            *header.H
	fwPacket     *firewall.ParsedPacket
	hostmapCache map[uint32]*HostInfo
	// batcher takes decrypted packets for this reader; it is f.batchers[q]
	// unless this reader serves an additional uplink (see uplinkBatchers).
	batcher *batch.MultiCoalescer
	lhh     *LightHouseHandler
	ctCache *firewall.ConntrackCacheTicker
	// relayBatch holds forwarded relay packets per uplink, borrowing receive buffers until flushed
	relayBatch *sendBatches
}

func newRxContext(f *Interface, q int) *rxContext {
	return &rxContext{
		q:            q,
		scratch:      make([]byte, mtu),
		nb:           make([]byte, 12, 12),
		h:            &header.H{},
		fwPacket:     &firewall.ParsedPacket{},
		hostmapCache: map[uint32]*HostInfo{},
		batcher:      f.batchers[q],
		lhh:          f.lightHouse.NewRequestHandler(),
		ctCache:      firewall.NewConntrackCacheTicker(f.ctx, f.l, f.conntrackCacheTimeout),
		relayBatch:   f.newSendBatches(q, 0),
	}
}

func (f *Interface) listenOut(i int) {
	var li udp.Conn
	if i > 0 {
		li = f.writers[i]
	} else {
		li = f.outside
	}

	f.listenOn(li, newRxContext(f, i), 0)
	f.l.Debug("underlay reader is done", "reader", i)
}

// listenOutUplink reads uplinks[k] for k >= 1. Its packets deliver into tun
// queue 0 (the sole queue when listen.uplinks is active) through its own coalescer.
func (f *Interface) listenOutUplink(k int) {
	rxc := newRxContext(f, 0)
	rxc.batcher = f.uplinkBatchers[k]
	f.listenOn(f.uplinks[k].Conn, rxc, uint8(k))
	f.l.Debug("underlay reader is done", "uplink", k)
}

// listenOn runs one underlay reader until its socket closes, tagging each
// received packet with the uplink it arrived on.
func (f *Interface) listenOn(li udp.Conn, rxc *rxContext, uplink uint8) {
	listener := func(fromUdpAddr netip.AddrPort, payload []byte) {
		f.readOutsidePackets(ViaSender{UdpAddr: fromUdpAddr, Uplink: uplink}, payload, rxc)
	}

	flusher := func() {
		rxc.relayBatch.Flush(f, rxc.q)
		if err := rxc.batcher.Flush(); err != nil {
			f.l.Error("Failed to flush tun coalescer", "error", err)
		}
		clear(rxc.hostmapCache)
	}

	err := li.ListenOut(listener, flusher)

	// An error after teardown began is shutdown noise, the closed flag covers resources
	// Close releases itself and the cancelled ctx covers ones torn down by their owners
	// reacting to it, like the user device pipes
	if err != nil && !f.closed.Load() && f.ctx.Err() == nil {
		f.l.Error("Error while reading inbound packet, closing", "error", err)
		f.onFatal(err)
	}
}

func (f *Interface) pinThisThread(i int) {
	var cpu int
	if n := len(f.cpuAffinity); n > 0 {
		// Explicit tun.cpu_affinity list wins; parseCpuAffinity already
		// validated the entries against the allowed CPU set.
		cpu = f.cpuAffinity[i%n]
	} else if allowed, err := util.AllowedCPUs(); err == nil && len(allowed) > 0 {
		// Default: spread queues across the CPUs we're actually allowed to
		// run on. Under a cpuset/taskset mask these aren't 0..NumCPU-1, so
		// i % NumCPU would pick unrunnable IDs and every pin would fail.
		cpu = allowed[i%len(allowed)]
	} else {
		cpu = i % runtime.NumCPU()
	}
	if err := util.PinThreadToCPU(cpu); err != nil {
		f.l.Warn("failed to pin tun reader to CPU", "queue", i, "cpu", cpu, "error", err)
	}
}

func (f *Interface) listenIn(queue tio.Queue, i int) {
	// Pinning this thread (and goroutine) to a single CPU keeps every sendmmsg from this goroutine going through the
	// same TX ring on the nic, so the wire sees per-flow order. Skip entirely when tun.pin_threads is false.
	if f.pinThreads {
		f.pinThisThread(i)
	}

	rejectBuf := make([]byte, mtu)
	arenaSize := batch.SendBatchCap * (udp.MTU + 32)
	sb := f.newSendBatches(i, arenaSize)
	fwPacket := &firewall.ParsedPacket{}
	nb := make([]byte, 12, 12)

	conntrackCache := firewall.NewConntrackCacheTicker(f.ctx, f.l, f.conntrackCacheTimeout)

	for {
		pkts, err := queue.Read()
		if err != nil {
			// Same shutdown noise handling as listenOut
			if !f.closed.Load() && f.ctx.Err() == nil {
				f.l.Error("Error while reading outbound packet, closing", "error", err, "reader", i)
				f.onFatal(err)
			}
			break
		}

		for _, pkt := range pkts {
			f.consumeInsidePacket(pkt, fwPacket, nb, sb, rejectBuf, i, conntrackCache.Get())
			// Flush incrementally once a full sendmmsg batch has
			// accumulated so the first packets of a deep read drain
			// hit the wire while the rest are still being encrypted.
			if sb.Full() {
				sb.Flush(f, i)
			}
		}
		sb.Flush(f, i)
	}

	f.l.Debug("overlay reader is done", "reader", i)
}

// flushSendBatch drains sb to the underlay and accounts for anything it could not deliver. A shortfall means
// specific destinations were undeliverable (a stale remote, a reject rule), which the backend logs per peer at
// debug; here it is only a counter, so one unreachable peer cannot spam a log line per batch.
func (f *Interface) flushSendBatch(sb *batch.SendBatch, q int) {
	queued := sb.Len()
	written, err := sb.Flush()
	if err != nil {
		f.l.Error("Failed to write outgoing batch", "error", err, "writer", q)
	}
	if dropped := queued - written; dropped > 0 {
		f.metricTxDropped.Inc(int64(dropped))
	}
}

func (f *Interface) RegisterConfigChangeCallbacks(c *config.C) {
	c.RegisterReloadCallback(f.reloadFirewall)
	c.RegisterReloadCallback(f.reloadIsolatedExit)
	for _, reload := range []func(*config.C){
		f.reloadSendRecvError, f.reloadAcceptRecvError, f.reloadDisconnectInvalid, f.reloadMisc,
		warnUplinksReload(f.l),
	} {
		c.RegisterReloadCallback(func(c *config.C, _ *config.Reload) { reload(c) })
	}

	for _, udpConn := range f.writers {
		c.RegisterReloadCallback(udpConn.ReloadConfig)
	}
	for _, udpConn := range f.extraUplinkConns() {
		c.RegisterReloadCallback(udpConn.ReloadConfig)
	}
}

func (f *Interface) reloadDisconnectInvalid(c *config.C) {
	initial := c.InitialLoad()
	if initial || c.HasChanged("pki.disconnect_invalid") {
		f.disconnectInvalid.Store(c.GetBool("pki.disconnect_invalid", true))
		if !initial {
			f.l.Info("pki.disconnect_invalid changed", "value", f.disconnectInvalid.Load())
		}
	}
}

func (f *Interface) reloadFirewall(c *config.C, r *config.Reload) {
	cs := f.pki.getCertState()
	curCert := cs.getCertificate(cert.Version2)
	if curCert == nil {
		curCert = cs.getCertificate(cert.Version1)
	}

	// Compare with what the running firewall was built from, not the last config, so a firewall that failed to build
	// is tried again. The cert is the one this reload brought, PKI registers its reload callback before this one
	src := c.Render("firewall")
	if src != "" && src == f.firewall.source && curCert != nil &&
		slices.Equal(curCert.Networks(), f.firewall.assignedNetworks) &&
		slices.Equal(curCert.UnsafeNetworks(), f.firewall.unsafeNetworks) {
		f.l.Debug("No firewall config change detected")
		return
	}

	fw, err := NewFirewallFromConfig(f.l, cs, c)
	if err != nil {
		f.l.Error("Error while creating firewall during reload", "error", err)
		r.Failed()
		return
	}
	if f.exitNat == nil {
		fw.SetExitNatEnabled(false)
	}

	oldFw := f.firewall
	conntrack := oldFw.Conntrack
	conntrack.Lock()
	defer conntrack.Unlock()

	fw.rulesVersion = oldFw.rulesVersion + 1
	// If rulesVersion is back to zero, we have wrapped all the way around. Be
	// safe and just reset conntrack in this case.
	if fw.rulesVersion == 0 {
		f.l.Warn("firewall rulesVersion has overflowed, resetting conntrack",
			"firewallHashes", fw.GetRuleHashes(),
			"oldFirewallHashes", oldFw.GetRuleHashes(),
			"rulesVersion", fw.rulesVersion,
		)
	} else {
		fw.Conntrack = conntrack
	}

	f.firewall = fw

	oldFw.Destroy()
	f.l.Info("New firewall has been installed",
		"firewallHashes", fw.GetRuleHashes(),
		"oldFirewallHashes", oldFw.GetRuleHashes(),
		"rulesVersion", fw.rulesVersion,
	)
}

func (f *Interface) reloadSendRecvError(c *config.C) {
	if c.InitialLoad() || c.HasChanged("listen.send_recv_error") {
		stringValue := c.GetString("listen.send_recv_error", "always")

		switch stringValue {
		case "always":
			f.sendRecvErrorConfig = recvErrorAlways
		case "never":
			f.sendRecvErrorConfig = recvErrorNever
		case "private":
			f.sendRecvErrorConfig = recvErrorPrivate
		default:
			if c.GetBool("listen.send_recv_error", true) {
				f.sendRecvErrorConfig = recvErrorAlways
			} else {
				f.sendRecvErrorConfig = recvErrorNever
			}
		}

		f.l.Info("Loaded send_recv_error config", "sendRecvError", f.sendRecvErrorConfig.String())
	}
}

func (f *Interface) reloadAcceptRecvError(c *config.C) {
	if c.InitialLoad() || c.HasChanged("listen.accept_recv_error") {
		stringValue := c.GetString("listen.accept_recv_error", "always")

		switch stringValue {
		case "always":
			f.acceptRecvErrorConfig = recvErrorAlways
		case "never":
			f.acceptRecvErrorConfig = recvErrorNever
		case "private":
			f.acceptRecvErrorConfig = recvErrorPrivate
		default:
			if c.GetBool("listen.accept_recv_error", true) {
				f.acceptRecvErrorConfig = recvErrorAlways
			} else {
				f.acceptRecvErrorConfig = recvErrorNever
			}
		}

		f.l.Info("Loaded accept_recv_error config", "acceptRecvError", f.acceptRecvErrorConfig.String())
	}
}

func (f *Interface) reloadMisc(c *config.C) {
	if c.HasChanged("counters.try_promote") {
		n := c.GetUint32("counters.try_promote", defaultPromoteEvery)
		f.tryPromoteEvery.Store(n)
		f.l.Info("counters.try_promote has changed")
	}

	if c.HasChanged("counters.requery_every_packets") {
		n := c.GetUint32("counters.requery_every_packets", defaultReQueryEvery)
		f.reQueryEvery.Store(n)
		f.l.Info("counters.requery_every_packets has changed")
	}

	if c.HasChanged("timers.requery_wait_duration") {
		n := c.GetDuration("timers.requery_wait_duration", defaultReQueryWait)
		f.reQueryWait.Store(int64(n))
		f.l.Info("timers.requery_wait_duration has changed")
	}
}

// statsEmitter updates the interface's gauges, the stats server runs it on its capture loop.
func (f *Interface) statsEmitter() func() {
	udpStats := udp.NewUDPStatsEmitter(slices.Concat(f.writers, f.extraUplinkConns()))

	certExpirationGauge := metrics.GetOrRegisterGauge("certificate.ttl_seconds", nil)
	certInitiatingVersion := metrics.GetOrRegisterGauge("certificate.initiating_version", nil)
	certMaxVersion := metrics.GetOrRegisterGauge("certificate.max_version", nil)

	return func() {
		f.firewall.EmitStats()
		f.handshakeManager.EmitStats()
		f.hostMap.emitPathStats()
		if f.exitNat != nil {
			f.exitNat.EmitStats()
		}
		if f.egressProxy != nil {
			f.egressProxy.EmitStats()
		}
		if f.proxyRouter != nil {
			f.proxyRouter.EmitStats()
		}
		udpStats()

		certState := f.pki.getCertState()
		defaultCrt := certState.GetDefaultCertificate()
		certExpirationGauge.Update(int64(defaultCrt.NotAfter().Sub(time.Now()) / time.Second))
		certInitiatingVersion.Update(int64(defaultCrt.Version()))

		// Report the max certificate version we are capable of using
		if certState.v2Cert != nil {
			certMaxVersion.Update(int64(certState.v2Cert.Version()))
		} else {
			certMaxVersion.Update(int64(certState.v1Cert.Version()))
		}
	}
}

func (f *Interface) GetHostInfo(vpnIp netip.Addr) *HostInfo {
	return f.hostMap.QueryVpnAddr(vpnIp)
}

func (f *Interface) GetCertState() *CertState {
	return f.pki.getCertState()
}

// verifyCachedCert checks that a peer's cached certificate is still valid
// against the current CA pool, blocklist, and phone registry.
func (f *Interface) verifyCachedCert(now time.Time, c *cert.CachedCertificate) bool {
	if f.pki == nil {
		return true
	}
	if f.pki.GetCAPool().VerifyCachedCertificate(now, c) != nil {
		return false
	}
	if f.phoneRegistry != nil && f.phoneRegistry.IsRevokedCert(c) {
		return false
	}
	return true
}

// shutdowner is a udp.Conn or overlay.Device whose readers can be woken without releasing their fds
type shutdowner interface {
	Shutdown() error
}

// readerShutdownTimeout bounds how long Close waits on woken readers before releasing their fds anyway
const readerShutdownTimeout = 5 * time.Second

// Close releases the interface's resources: the udp sockets and the tun device.
// It is idempotent and safe to call at any point in the lifecycle, including on an interface that never activated,
// calls after the first return nil without doing anything.
func (f *Interface) Close() error {
	if !f.closed.CompareAndSwap(false, true) {
		return nil
	}

	var errs []error
	if f.exitClient != nil {
		if err := f.exitClient.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	closeUdp := func(i int, u udp.Conn) {
		if err := u.Close(); err != nil {
			f.l.Error("Error while closing udp socket", "error", err, "writer", i)
			errs = append(errs, err)
		}
	}
	closeTun := func() {
		if err := f.inside.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	// Wake every reader before releasing any fd, one that loops back into a syscall on a reused fd number never wakes.
	// Anything without Shutdown is closed right away, as before.
	var deferred []func()
	for i, u := range f.writers {
		if s, ok := u.(shutdowner); ok {
			if err := s.Shutdown(); err != nil {
				f.l.Error("Error while shutting down udp socket", "error", err, "writer", i)
				errs = append(errs, err)
			}
			deferred = append(deferred, func() { closeUdp(i, u) })
		} else {
			closeUdp(i, u)
		}
	}
	for i, u := range f.extraUplinkConns() {
		uplinkIdx := i + 1
		closeUplink := func() {
			if err := u.Close(); err != nil {
				f.l.Error("Error while closing uplink socket", "error", err, "uplink", uplinkIdx)
				errs = append(errs, err)
			}
		}
		if s, ok := u.(shutdowner); ok {
			if err := s.Shutdown(); err != nil {
				f.l.Error("Error while shutting down uplink socket", "error", err, "uplink", uplinkIdx)
				errs = append(errs, err)
			}
			deferred = append(deferred, closeUplink)
		} else {
			closeUplink()
		}
	}
	if s, ok := f.inside.(shutdowner); ok {
		if err := s.Shutdown(); err != nil {
			errs = append(errs, err)
		}
		deferred = append(deferred, closeTun)
	} else {
		closeTun()
	}

	if len(deferred) > 0 {
		readersDone := make(chan struct{})
		go func() {
			f.readers.Wait()
			close(readersDone)
		}()
		select {
		case <-readersDone:
		case <-time.After(readerShutdownTimeout):
			f.l.Warn("Readers did not stop, closing their fds anyway", "timeout", readerShutdownTimeout)
		}
		for _, closeFn := range deferred {
			closeFn()
		}
	}

	if f.vpnPanel != nil {
		if err := f.vpnPanel.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if f.exitNat != nil {
		if err := f.exitNat.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if f.egressProxy != nil {
		if err := f.egressProxy.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if f.proxyRouter != nil {
		if err := f.proxyRouter.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	// Release the construction token so waiters know the resources are gone
	f.wg.Done()
	return errors.Join(errs...)
}
