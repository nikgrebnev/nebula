package nebula

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
)

type socks5ReplyError struct {
	rep byte
}

func (e socks5ReplyError) Error() string {
	return fmt.Sprintf("upstream socks5 reply 0x%02x", e.rep)
}

type proxyRouterOptions struct {
	Config               *proxyRouterConfig
	OwnOverlayIPs        []netip.Addr
	VpnNetworks          *bart.Lite
	Logger               *slog.Logger
	Resolver             egressProxyResolver
	Probe                func(ip netip.Addr, now time.Time) exitPeerHealth
	WarmPeer             func(ip netip.Addr)
	Now                  func() time.Time
	WarmInterval         time.Duration
	allowLoopbackForTest bool
}

// proxyRouter embeds a client-side SOCKS5 TCP CONNECT + HTTP CONNECT router on
// one or more local/private/overlay TCP listeners. Each listener routes
// requests by domain suffix rules or default pool/action, automatically
// short-circuits self-pools to direct egress, and selects/fails over across
// remote egress_proxy upstreams using Nebula's live peer health.
type proxyRouter struct {
	l      *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc

	ownOverlayIPs        []netip.Addr
	ownOverlaySet        map[netip.Addr]struct{}
	vpnNetworks          *bart.Lite
	resolver             egressProxyResolver
	probeFn              func(ip netip.Addr, now time.Time) exitPeerHealth
	warmPeerFn           func(ip netip.Addr)
	nowFn                func() time.Time
	warmInterval         time.Duration
	allowLoopbackForTest bool

	startedListens []string
	policy         atomic.Pointer[proxyRouterPolicy]

	cooldownMu    sync.Mutex
	cooldownUntil map[netip.AddrPort]time.Time

	closeMu     sync.RWMutex
	closing     bool
	started     bool
	warmStarted bool
	listeners   map[string]net.Listener
	boundAddrs  map[string]string
	stopWatcher func() bool
	wg          sync.WaitGroup

	activeConns    atomic.Int64
	rejectInFlight atomic.Int64

	totalConns        atomic.Int64
	socks5Conns       atomic.Int64
	httpConns         atomic.Int64
	directConns       atomic.Int64
	poolConns         atomic.Int64
	selfShortCircuits atomic.Int64
	failovers         atomic.Int64
	denied            atomic.Int64
	rejected          atomic.Int64
	dialErrors        atomic.Int64
	protocolErrors    atomic.Int64

	metricActiveConns       metrics.Gauge
	metricTotalConns        metrics.Counter
	metricSocks5Conns       metrics.Counter
	metricHTTPConns         metrics.Counter
	metricDirectConns       metrics.Counter
	metricPoolConns         metrics.Counter
	metricSelfShortCircuits metrics.Counter
	metricFailovers         metrics.Counter
	metricDenied            metrics.Counter
	metricRejected          metrics.Counter
	metricDialErrors        metrics.Counter
	metricProtocolErrors    metrics.Counter
}

func newProxyRouter(parentCtx context.Context, opts proxyRouterOptions) (*proxyRouter, error) {
	if opts.Config == nil || opts.Config.Policy == nil {
		return nil, errors.New("proxy_router config/policy is nil")
	}
	if len(opts.Config.ListenOrder) == 0 {
		return nil, errors.New("proxy_router has no configured listeners")
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	warmInterval := opts.WarmInterval
	if warmInterval <= 0 {
		warmInterval = defaultProxyRouterWarmInterval
	}

	ownIPs := make([]netip.Addr, 0, len(opts.OwnOverlayIPs))
	ownSet := make(map[netip.Addr]struct{}, len(opts.OwnOverlayIPs))
	for _, ip := range opts.OwnOverlayIPs {
		if !ip.IsValid() {
			continue
		}
		u := ip.Unmap()
		ownIPs = append(ownIPs, u)
		ownSet[u] = struct{}{}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	pr := &proxyRouter{
		l:                    opts.Logger,
		ctx:                  ctx,
		cancel:               cancel,
		ownOverlayIPs:        ownIPs,
		ownOverlaySet:        ownSet,
		vpnNetworks:          opts.VpnNetworks,
		resolver:             resolver,
		probeFn:              opts.Probe,
		warmPeerFn:           opts.WarmPeer,
		nowFn:                nowFn,
		warmInterval:         warmInterval,
		allowLoopbackForTest: opts.allowLoopbackForTest,
		startedListens:       append([]string(nil), opts.Config.ListenOrder...),
		cooldownUntil:        make(map[netip.AddrPort]time.Time),
		listeners:            make(map[string]net.Listener, len(opts.Config.ListenOrder)),
		boundAddrs:           make(map[string]string, len(opts.Config.ListenOrder)),

		metricActiveConns:       metrics.GetOrRegisterGauge("proxy_router.conns.active", nil),
		metricTotalConns:        metrics.GetOrRegisterCounter("proxy_router.conns.total", nil),
		metricSocks5Conns:       metrics.GetOrRegisterCounter("proxy_router.conns.socks5", nil),
		metricHTTPConns:         metrics.GetOrRegisterCounter("proxy_router.conns.http_connect", nil),
		metricDirectConns:       metrics.GetOrRegisterCounter("proxy_router.conns.direct", nil),
		metricPoolConns:         metrics.GetOrRegisterCounter("proxy_router.conns.pool", nil),
		metricSelfShortCircuits: metrics.GetOrRegisterCounter("proxy_router.conns.self_short_circuit", nil),
		metricFailovers:         metrics.GetOrRegisterCounter("proxy_router.failovers", nil),
		metricDenied:            metrics.GetOrRegisterCounter("proxy_router.denied", nil),
		metricRejected:          metrics.GetOrRegisterCounter("proxy_router.rejected", nil),
		metricDialErrors:        metrics.GetOrRegisterCounter("proxy_router.dial_errors", nil),
		metricProtocolErrors:    metrics.GetOrRegisterCounter("proxy_router.protocol_errors", nil),
	}
	pr.policy.Store(opts.Config.Policy)
	return pr, nil
}

// newProxyRouterForInterface constructs a proxyRouter wired to Nebula's
// Interface peer health, tunnel warmer, and live SIGHUP reload callback.
func newProxyRouterForInterface(ctx context.Context, l *slog.Logger, c *config.C, ifce *Interface, cfg *proxyRouterConfig) (*proxyRouter, error) {
	var warmMu sync.Mutex
	warmNB := make([]byte, 12)
	warmOut := make([]byte, mtu)

	pr, err := newProxyRouter(ctx, proxyRouterOptions{
		Config:        cfg,
		OwnOverlayIPs: ifce.myVpnAddrs,
		VpnNetworks:   ifce.myVpnNetworksTable,
		Logger:        l,
		Probe: func(ip netip.Addr, now time.Time) exitPeerHealth {
			return probeInterfacePeerHealth(ifce, ip, now)
		},
		WarmPeer: func(ip netip.Addr) {
			if ifce == nil || !ip.IsValid() {
				return
			}
			warmMu.Lock()
			ifce.SendMessageToVpnAddr(header.Test, header.TestRequest, ip, nil, warmNB, warmOut)
			warmMu.Unlock()
		},
	})
	if err != nil {
		return nil, err
	}
	if c != nil {
		c.RegisterReloadCallback(pr.ReloadConfig)
	}
	l.Info("Embedded proxy_router configured",
		"listeners", cfg.ListenOrder,
		"pools", cfg.Policy.poolOrder,
		"mark", cfg.Policy.mark,
		"maxConns", cfg.Policy.maxConns,
	)
	return pr, nil
}

// Start binds all configured TCP listeners and starts accept loops and the
// optional warm-standby background goroutine.
func (pr *proxyRouter) Start() error {
	pr.closeMu.Lock()
	if pr.closing || pr.ctx.Err() != nil || pr.started {
		pr.closeMu.Unlock()
		return nil
	}

	bound := make(map[string]net.Listener, len(pr.startedListens))
	boundAddrs := make(map[string]string, len(pr.startedListens))
	for _, cfgListen := range pr.startedListens {
		ln, err := net.Listen("tcp", cfgListen)
		if err != nil {
			for _, openLn := range bound {
				_ = openLn.Close()
			}
			pr.closeMu.Unlock()
			return fmt.Errorf("proxy_router listen %s: %w", cfgListen, err)
		}
		bound[cfgListen] = ln
		boundAddrs[cfgListen] = ln.Addr().String()
	}

	pr.started = true
	pr.listeners = bound
	pr.boundAddrs = boundAddrs
	pr.stopWatcher = context.AfterFunc(pr.ctx, func() {
		pr.closeListeners()
	})

	startWarm := pr.warmPeerFn != nil && pr.policy.Load().hasWarmStandby()
	if startWarm {
		pr.warmStarted = true
		pr.wg.Add(1)
	}
	pr.wg.Add(len(bound))
	pr.closeMu.Unlock()

	for _, cfgListen := range pr.startedListens {
		ln := bound[cfgListen]
		if pr.l != nil {
			pr.l.Info("Embedded proxy_router listener started", "listen", boundAddrs[cfgListen])
		}
		go pr.acceptLoop(cfgListen, ln)
	}
	if startWarm {
		go pr.warmStandbyLoop()
	}
	return nil
}

// BoundAddr returns the bound address for the given configured listen key.
func (pr *proxyRouter) BoundAddr(cfgListen string) string {
	pr.closeMu.RLock()
	defer pr.closeMu.RUnlock()
	if a, ok := pr.boundAddrs[cfgListen]; ok && a != "" {
		return a
	}
	return cfgListen
}

// ReloadConfig validates and atomically swaps reloadable proxy_router pools,
// listener rules, direct-path CIDRs, mark, concurrency cap, and timeouts.
func (pr *proxyRouter) ReloadConfig(c *config.C, r *config.Reload) {
	if r != nil {
		r.RestartRequiredIfChanged("proxy_router.enabled")
	}
	enabled, err := parseExitNatBool(c, "proxy_router.enabled", false)
	if err != nil {
		if pr.l != nil {
			pr.l.Error("Failed to reload proxy_router config", "error", err)
		}
		if r != nil {
			r.Failed()
		}
		return
	}
	if !enabled {
		if pr.l != nil {
			pr.l.Warn("proxy_router.enabled changed to false; restart required to stop listeners")
		}
		return
	}

	newPol, err := parseProxyRouterPolicy(c, pr.ownOverlayIPs)
	if err != nil {
		if pr.l != nil {
			pr.l.Error("Failed to reload proxy_router config", "error", err)
		}
		if r != nil {
			r.Failed()
		}
		return
	}

	listenChanged := len(newPol.listeners) != len(pr.startedListens)
	oldPol := pr.policy.Load()
	if !listenChanged {
		for _, listenKey := range pr.startedListens {
			if _, ok := newPol.listeners[listenKey]; !ok {
				listenChanged = true
				break
			}
		}
	}
	if listenChanged {
		if r != nil {
			r.RestartRequiredIfChanged("proxy_router.listeners")
			r.RestartRequired()
		}
		if pr.l != nil {
			pr.l.Warn("proxy_router listener bind addresses changed; restart required to apply listener additions/removals")
		}
		// Keep previous policy for any still-running listener removed from YAML
		// until restart so accept loops never observe a missing listener policy.
		if oldPol != nil {
			for _, listenKey := range pr.startedListens {
				if _, ok := newPol.listeners[listenKey]; !ok {
					if prevLP, prevOK := oldPol.listeners[listenKey]; prevOK {
						newPol.listeners[listenKey] = prevLP
					}
				}
			}
		}
	}

	pr.policy.Store(newPol)
	if newPol.hasWarmStandby() {
		pr.ensureWarmStandbyRunning()
	}
	if pr.l != nil {
		pr.l.Info("Reloaded proxy_router policy",
			"pools", newPol.poolOrder,
			"mark", newPol.mark,
			"maxConns", newPol.maxConns,
			"dialTimeout", newPol.dialTimeout,
			"idleTimeout", newPol.idleTimeout,
			"failureCooldown", newPol.failureCooldown,
		)
	}
}

func (pr *proxyRouter) ensureWarmStandbyRunning() {
	if pr.warmPeerFn == nil {
		return
	}
	pr.closeMu.Lock()
	if pr.closing || !pr.started || pr.warmStarted {
		pr.closeMu.Unlock()
		return
	}
	pr.warmStarted = true
	pr.wg.Add(1)
	pr.closeMu.Unlock()
	go pr.warmStandbyLoop()
}

// EmitStats refreshes active connection gauges on the stats emitter loop.
func (pr *proxyRouter) EmitStats() {
	pr.metricActiveConns.Update(pr.activeConns.Load())
}

// Status returns a point-in-time snapshot for /status.json.
func (pr *proxyRouter) Status() *statusProxyRouter {
	pol := pr.policy.Load()
	now := pr.now()

	listeners := make([]statusProxyRouterListener, 0, len(pr.startedListens))
	for _, listenKey := range pr.startedListens {
		st := statusProxyRouterListener{
			Listen: pr.BoundAddr(listenKey),
		}
		if pol != nil {
			if lp, ok := pol.listeners[listenKey]; ok && lp != nil {
				st.RuleCount = len(lp.rules)
				if lp.defaultTarget.action == proxyRouterActionPool {
					st.DefaultPool = lp.defaultTarget.pool
				} else {
					st.DefaultAction = lp.defaultTarget.action
				}
			}
		}
		listeners = append(listeners, st)
	}

	var pools []statusProxyRouterPool
	if pol != nil {
		pools = make([]statusProxyRouterPool, 0, len(pol.poolOrder))
		for _, poolName := range pol.poolOrder {
			pool := pol.pools[poolName]
			if pool == nil {
				continue
			}
			ups := make([]statusProxyRouterUpstream, 0, len(pool.upstreams))
			for _, u := range pool.upstreams {
				h := pr.probePeer(u.ip, now)
				ups = append(ups, statusProxyRouterUpstream{
					Addr:       u.addr,
					Healthy:    h.isHealthy(),
					HasTunnel:  h.HasTunnel,
					InCooldown: pr.isInCooldown(u.addrPort, now),
					RTTMs:      h.RTTMs,
					LossPct:    h.LossPct,
					BulkState:  h.BulkState,
				})
			}
			pools = append(pools, statusProxyRouterPool{
				Name:        pool.name,
				Strategy:    pool.strategy,
				WarmStandby: pool.warmStandby,
				SelfLocal:   pr.poolContainsSelf(pool),
				Upstreams:   ups,
			})
		}
	}

	return &statusProxyRouter{
		Enabled:           true,
		Listeners:         listeners,
		Pools:             pools,
		ActiveConns:       pr.activeConns.Load(),
		TotalConns:        pr.totalConns.Load(),
		Socks5Conns:       pr.socks5Conns.Load(),
		HTTPConnectConns:  pr.httpConns.Load(),
		DirectConns:       pr.directConns.Load(),
		PoolConns:         pr.poolConns.Load(),
		SelfShortCircuits: pr.selfShortCircuits.Load(),
		Failovers:         pr.failovers.Load(),
		Denied:            pr.denied.Load(),
		Rejected:          pr.rejected.Load(),
		DialErrors:        pr.dialErrors.Load(),
		ProtocolErrors:    pr.protocolErrors.Load(),
	}
}

// Close stops accepting new connections on all listeners, tears down active
// tunnels and the warm-standby goroutine, and waits until all goroutines exit.
func (pr *proxyRouter) Close() error {
	pr.closeMu.Lock()
	if pr.closing {
		pr.closeMu.Unlock()
		return nil
	}
	pr.closing = true
	lns := pr.listeners
	pr.listeners = nil
	stopWatcher := pr.stopWatcher
	pr.stopWatcher = nil
	pr.closeMu.Unlock()

	if stopWatcher != nil {
		stopWatcher()
	}
	pr.cancel()
	for _, ln := range lns {
		if ln != nil {
			_ = ln.Close()
		}
	}
	pr.wg.Wait()
	return nil
}

func (pr *proxyRouter) closeListeners() {
	pr.closeMu.Lock()
	lns := pr.listeners
	pr.listeners = nil
	pr.closeMu.Unlock()
	for _, ln := range lns {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

func (pr *proxyRouter) startTask(fn func()) bool {
	pr.closeMu.RLock()
	if pr.closing {
		pr.closeMu.RUnlock()
		return false
	}
	pr.wg.Add(1)
	pr.closeMu.RUnlock()
	go func() {
		defer pr.wg.Done()
		fn()
	}()
	return true
}

func (pr *proxyRouter) acceptLoop(listenKey string, ln net.Listener) {
	defer pr.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if pr.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if pr.l != nil {
				pr.l.Error("proxy_router accept error", "listen", listenKey, "error", err)
			}
			return
		}

		pol := pr.policy.Load()
		if !tryAcquireSlot(&pr.activeConns, pol.maxConns) {
			pr.rejected.Add(1)
			pr.metricRejected.Inc(1)
			pr.rejectOverCapacity(conn)
			continue
		}
		pr.totalConns.Add(1)
		pr.metricTotalConns.Inc(1)
		pr.metricActiveConns.Update(pr.activeConns.Load())

		started := pr.startTask(func() {
			defer func() {
				pr.activeConns.Add(-1)
				pr.metricActiveConns.Update(pr.activeConns.Load())
			}()
			pr.handleConn(listenKey, conn)
		})
		if !started {
			pr.activeConns.Add(-1)
			pr.metricActiveConns.Update(pr.activeConns.Load())
			_ = conn.Close()
		}
	}
}

func (pr *proxyRouter) rejectOverCapacity(conn net.Conn) {
	if !tryAcquireSlot(&pr.rejectInFlight, egressProxyMaxRejectInFlight) {
		_ = conn.Close()
		return
	}
	started := pr.startTask(func() {
		defer pr.rejectInFlight.Add(-1)
		defer conn.Close()
		stopCancel := context.AfterFunc(pr.ctx, func() { _ = conn.Close() })
		defer stopCancel()

		_ = conn.SetDeadline(time.Now().Add(egressProxyRejectTimeout))
		br := bufio.NewReaderSize(conn, egressProxyMaxLineLen)
		first, err := br.Peek(1)
		if err != nil {
			return
		}
		if first[0] == socks5Version {
			if err := consumeSocks5GreetingForReject(conn, br); err == nil {
				_, _ = conn.Write(socks5ReplyBytes(socks5RepGeneralFailure))
			}
			return
		}
		_, _, _ = readHTTPConnectRequest(br)
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	})
	if !started {
		pr.rejectInFlight.Add(-1)
		_ = conn.Close()
	}
}

func (pr *proxyRouter) handleConn(listenKey string, conn net.Conn) {
	defer conn.Close()
	stopCancel := context.AfterFunc(pr.ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
	}

	_ = conn.SetDeadline(time.Now().Add(defaultEgressProxyHandshakeTimeout))
	br := bufio.NewReaderSize(conn, egressProxyMaxLineLen)
	first, err := br.Peek(1)
	if err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && pr.ctx.Err() == nil {
			pr.protocolErrors.Add(1)
			pr.metricProtocolErrors.Inc(1)
		}
		return
	}

	if first[0] == socks5Version {
		pr.handleSocks5(listenKey, conn, br)
		return
	}
	pr.handleHTTPConnect(listenKey, conn, br)
}

func (pr *proxyRouter) handleSocks5(listenKey string, conn net.Conn, br *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		return
	}
	nmethods := int(hdr[1])
	if hdr[0] != socks5Version || nmethods == 0 {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		return
	}
	var methods [256]byte
	if _, err := io.ReadFull(br, methods[:nmethods]); err != nil {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		return
	}

	hasNoAuth := false
	for _, m := range methods[:nmethods] {
		if m == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return
	}

	cmd, host, literalIP, port, err := readSocks5Request(br)
	if err != nil {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		if errors.Is(err, errSocks5AddrTypeNotSupported) {
			_, _ = conn.Write(socks5ReplyBytes(socks5RepAddrNotSupported))
		} else {
			_, _ = conn.Write(socks5ReplyBytes(socks5RepGeneralFailure))
		}
		return
	}
	if cmd != socks5CmdConnect {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		_, _ = conn.Write(socks5ReplyBytes(socks5RepCmdNotSupported))
		return
	}

	targetHost, targetIP, isDomain, reqErr := normalizeProxyTarget(host, literalIP, port)
	if reqErr != nil {
		if errors.Is(reqErr, errEgressProxyDenied) {
			pr.denied.Add(1)
			pr.metricDenied.Inc(1)
			_, _ = conn.Write(socks5ReplyBytes(socks5RepNotAllowed))
		} else {
			pr.protocolErrors.Add(1)
			pr.metricProtocolErrors.Inc(1)
			_, _ = conn.Write(socks5ReplyBytes(socks5RepGeneralFailure))
		}
		return
	}

	pr.socks5Conns.Add(1)
	pr.metricSocks5Conns.Inc(1)

	_ = conn.SetDeadline(time.Time{})

	upstream, err := pr.dialRouted(listenKey, targetHost, targetIP, isDomain, port)
	if err != nil {
		rep := pr.recordDialErrorAndMapSocks5(err)
		_ = conn.SetWriteDeadline(time.Now().Add(egressProxyRejectTimeout))
		_, _ = conn.Write(socks5ReplyBytes(rep))
		return
	}
	defer upstream.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(defaultEgressProxyHandshakeTimeout))
	if _, err := conn.Write(socks5ReplyBytes(socks5RepSucceeded)); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	relayProxyConn(pr.ctx, conn, upstream, br, func() time.Duration {
		return pr.policy.Load().idleTimeout
	})
}

func (pr *proxyRouter) handleHTTPConnect(listenKey string, conn net.Conn, br *bufio.Reader) {
	method, target, err := readHTTPConnectRequest(br)
	if err != nil {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if method != "CONNECT" {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		pr.protocolErrors.Add(1)
		pr.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	targetHost, targetIP, isDomain, reqErr := normalizeProxyTarget(host, netip.Addr{}, uint16(portNum))
	if reqErr != nil {
		if errors.Is(reqErr, errEgressProxyDenied) {
			pr.denied.Add(1)
			pr.metricDenied.Inc(1)
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		} else {
			pr.protocolErrors.Add(1)
			pr.metricProtocolErrors.Inc(1)
			_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}

	pr.httpConns.Add(1)
	pr.metricHTTPConns.Inc(1)

	_ = conn.SetDeadline(time.Time{})

	upstream, err := pr.dialRouted(listenKey, targetHost, targetIP, isDomain, uint16(portNum))
	if err != nil {
		resp := pr.recordDialErrorAndMapHTTP(err)
		_ = conn.SetWriteDeadline(time.Now().Add(egressProxyRejectTimeout))
		_, _ = io.WriteString(conn, resp)
		return
	}
	defer upstream.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(defaultEgressProxyHandshakeTimeout))
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	relayProxyConn(pr.ctx, conn, upstream, br, func() time.Duration {
		return pr.policy.Load().idleTimeout
	})
}

func normalizeProxyTarget(host string, literalIP netip.Addr, port uint16) (targetHost string, targetIP netip.Addr, isDomain bool, err error) {
	if port == 0 {
		return "", netip.Addr{}, false, errEgressProxyDenied
	}
	if literalIP.IsValid() {
		if literalIP.Zone() != "" {
			return "", netip.Addr{}, false, errEgressProxyDenied
		}
		return "", literalIP.Unmap(), false, nil
	}
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n\x00") {
		return "", netip.Addr{}, false, errEgressProxyBadReq
	}
	if parsed, perr := netip.ParseAddr(host); perr == nil {
		if parsed.Zone() != "" {
			return "", netip.Addr{}, false, errEgressProxyDenied
		}
		return "", parsed.Unmap(), false, nil
	}
	if strings.Contains(host, "%") {
		return "", netip.Addr{}, false, errEgressProxyDenied
	}
	return host, netip.Addr{}, true, nil
}

func (pr *proxyRouter) dialRouted(listenKey, host string, literalIP netip.Addr, isDomain bool, port uint16) (net.Conn, error) {
	pol := pr.policy.Load()
	if pol == nil {
		return nil, errEgressProxyDenied
	}
	lp, ok := pol.listeners[listenKey]
	if !ok || lp == nil {
		return nil, errEgressProxyDenied
	}

	decision := lp.route(host, isDomain)
	switch decision.action {
	case proxyRouterActionDeny:
		return nil, errEgressProxyDenied
	case proxyRouterActionDirect:
		pr.directConns.Add(1)
		pr.metricDirectConns.Inc(1)
		return pr.dialDirect(pol, host, literalIP, port)
	case proxyRouterActionPool:
		pool := pol.pools[decision.pool]
		if pool == nil || len(pool.upstreams) == 0 {
			return nil, errEgressProxyDenied
		}
		if pr.poolContainsSelf(pool) {
			pr.selfShortCircuits.Add(1)
			pr.metricSelfShortCircuits.Inc(1)
			pr.directConns.Add(1)
			pr.metricDirectConns.Inc(1)
			return pr.dialDirect(pol, host, literalIP, port)
		}
		pr.poolConns.Add(1)
		pr.metricPoolConns.Inc(1)
		return pr.dialPool(pol, pool, host, literalIP, isDomain, port)
	default:
		return nil, errEgressProxyDenied
	}
}

func (pr *proxyRouter) isDirectIPAllowed(pol *proxyRouterPolicy, ip netip.Addr) bool {
	return isProxyIPAllowed(ip, pr.allowLoopbackForTest, pr.vpnNetworks, pol.hasAllowList, pol.allowTable, pol.denyTable)
}

func (pr *proxyRouter) dialDirect(pol *proxyRouterPolicy, host string, literalIP netip.Addr, port uint16) (net.Conn, error) {
	control := proxyDialControl(
		pr.l,
		func() int {
			cur := pr.policy.Load()
			if cur == nil {
				cur = pol
			}
			return cur.mark
		},
		func(ip netip.Addr) bool {
			cur := pr.policy.Load()
			if cur == nil {
				cur = pol
			}
			return pr.isDirectIPAllowed(cur, ip)
		},
	)
	return dialProxyTarget(
		pr.ctx,
		pr.resolver,
		pol.dialTimeout,
		func(ip netip.Addr) bool { return pr.isDirectIPAllowed(pol, ip) },
		control,
		host,
		literalIP,
		port,
	)
}

type rankedProxyUpstream struct {
	upstream   proxyRouterUpstream
	idx        int
	tier       int
	health     exitPeerHealth
	inCooldown bool
}

func (pr *proxyRouter) rankUpstreams(pool *proxyRouterPool, now time.Time) []rankedProxyUpstream {
	ranked := make([]rankedProxyUpstream, len(pool.upstreams))
	for i, u := range pool.upstreams {
		h := pr.probePeer(u.ip, now)
		healthy := h.isHealthy()
		inCooldown := pr.isInCooldown(u.addrPort, now)
		tier := 0
		switch {
		case healthy && !inCooldown:
			tier = 0
		case !healthy && !inCooldown:
			tier = 1
		case healthy && inCooldown:
			tier = 2
		default:
			tier = 3
		}
		ranked[i] = rankedProxyUpstream{
			upstream:   u,
			idx:        i,
			tier:       tier,
			health:     h,
			inCooldown: inCooldown,
		}
	}

	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		if pool.strategy == proxyRouterStrategyLowestRTT {
			aRTT := a.health.hasMeasuredRTT()
			bRTT := b.health.hasMeasuredRTT()
			if aRTT != bRTT {
				return aRTT
			}
			if aRTT && a.health.RTTMs != b.health.RTTMs {
				return a.health.RTTMs < b.health.RTTMs
			}
			if a.health.LossPct != b.health.LossPct {
				return a.health.LossPct < b.health.LossPct
			}
		}
		return a.idx < b.idx
	})
	return ranked
}

func (pr *proxyRouter) dialPool(pol *proxyRouterPolicy, pool *proxyRouterPool, host string, literalIP netip.Addr, isDomain bool, port uint16) (net.Conn, error) {
	now := pr.now()
	ranked := pr.rankUpstreams(pool, now)
	maxAttempts := min(len(ranked), proxyRouterMaxFailoverAttempts)

	totalCtx, totalCancel := context.WithTimeout(pr.ctx, pol.dialTimeout)
	defer totalCancel()
	deadline, _ := totalCtx.Deadline()

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if pr.ctx.Err() != nil {
			return nil, pr.ctx.Err()
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, context.DeadlineExceeded
		}
		attemptTimeout := remaining / time.Duration(maxAttempts-attempt)
		if attemptTimeout <= 0 {
			attemptTimeout = remaining
		}

		cand := ranked[attempt]
		conn, rep, err := pr.dialUpstreamSocks5(totalCtx, attemptTimeout, cand.upstream.addr, host, literalIP, isDomain, port)
		if err == nil {
			pr.clearCooldown(cand.upstream.addrPort)
			return conn, nil
		}

		// Do not mark cooldown or fail over when our own context is shutting down.
		if pr.ctx.Err() != nil {
			return nil, pr.ctx.Err()
		}

		// Upstream explicitly denied the destination by ruleset policy (0x02) or
		// reported a destination-side refusal/unsupported command — never cool
		// down a healthy upstream or fail over away from explicit denial.
		if rep == socks5RepNotAllowed {
			return nil, errEgressProxyDenied
		}
		if rep == socks5RepConnRefused || rep == socks5RepCmdNotSupported || rep == socks5RepAddrNotSupported {
			return nil, socks5ReplyError{rep: rep}
		}

		pr.markCooldown(cand.upstream.addrPort, pr.now().Add(pol.failureCooldown))
		lastErr = err
		if attempt+1 < maxAttempts {
			pr.failovers.Add(1)
			pr.metricFailovers.Inc(1)
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, context.DeadlineExceeded
}

// dialUpstreamSocks5 connects to an upstream egress_proxy and performs a SOCKS5
// NO-AUTH TCP CONNECT handshake, forwarding domain targets via ATYP 0x03 so DNS
// always resolves on the exit node.
func (pr *proxyRouter) dialUpstreamSocks5(parentCtx context.Context, timeout time.Duration, upstreamAddr, host string, literalIP netip.Addr, isDomain bool, port uint16) (net.Conn, byte, error) {
	dialCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(dialCtx, "tcp", upstreamAddr)
	if err != nil {
		return nil, 0, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
	}

	// Ensure context cancellation aborts an in-flight SOCKS5 handshake immediately.
	stopAbort := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	deadline, hasDeadline := dialCtx.Deadline()
	if hasDeadline {
		_ = conn.SetDeadline(deadline)
	}

	rep, err := performSocks5ConnectHandshake(conn, host, literalIP, isDomain, port)
	stopAbort()
	if err != nil {
		_ = conn.Close()
		if dialCtx.Err() != nil && parentCtx.Err() == nil && rep == 0 {
			return nil, 0, dialCtx.Err()
		}
		return nil, rep, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, socks5RepSucceeded, nil
}

func performSocks5ConnectHandshake(conn net.Conn, host string, literalIP netip.Addr, isDomain bool, port uint16) (byte, error) {
	// Greeting: VER=5, NMETHODS=1, NO AUTH=0
	if _, err := conn.Write([]byte{socks5Version, 0x01, socks5AuthNone}); err != nil {
		return 0, err
	}
	var methodRep [2]byte
	if _, err := io.ReadFull(conn, methodRep[:]); err != nil {
		return 0, err
	}
	if methodRep[0] != socks5Version || methodRep[1] != socks5AuthNone {
		return 0, fmt.Errorf("upstream socks5 auth rejected: 0x%02x 0x%02x", methodRep[0], methodRep[1])
	}

	// Build CONNECT request: VER=5, CMD=CONNECT(1), RSV=0, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 0, 4+len(host)+1+16+2)
	req = append(req, socks5Version, socks5CmdConnect, 0x00)
	if isDomain {
		if len(host) == 0 || len(host) > 255 {
			return 0, errEgressProxyBadReq
		}
		req = append(req, socks5AtypDomain, byte(len(host)))
		req = append(req, host...)
	} else {
		u := literalIP.Unmap()
		if u.Is4() {
			ip4 := u.As4()
			req = append(req, socks5AtypIPv4)
			req = append(req, ip4[:]...)
		} else if u.Is6() {
			ip6 := u.As16()
			req = append(req, socks5AtypIPv6)
			req = append(req, ip6[:]...)
		} else {
			return 0, errEgressProxyBadReq
		}
	}
	req = binary.BigEndian.AppendUint16(req, port)

	if _, err := conn.Write(req); err != nil {
		return 0, err
	}

	// Reply header: VER, REP, RSV, ATYP
	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return 0, err
	}
	if repHdr[0] != socks5Version {
		return 0, fmt.Errorf("upstream socks5 invalid reply version 0x%02x", repHdr[0])
	}
	switch repHdr[3] {
	case socks5AtypIPv4:
		var skip [6]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			return 0, err
		}
	case socks5AtypIPv6:
		var skip [18]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			return 0, err
		}
	case socks5AtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return 0, err
		}
		skip := make([]byte, int(dlen[0])+2)
		if _, err := io.ReadFull(conn, skip); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("upstream socks5 invalid reply atyp 0x%02x", repHdr[3])
	}

	if repHdr[1] != socks5RepSucceeded {
		return repHdr[1], socks5ReplyError{rep: repHdr[1]}
	}
	return socks5RepSucceeded, nil
}

func (pr *proxyRouter) warmStandbyLoop() {
	defer pr.wg.Done()
	ticker := time.NewTicker(pr.warmInterval)
	defer ticker.Stop()

	for {
		select {
		case <-pr.ctx.Done():
			return
		case <-ticker.C:
			pr.warmStandbyPools()
		}
	}
}

// warmStandbyPools sends lightweight peer warmup probes to up to 2 standby
// peers per warm_standby-enabled remote pool so failover has zero handshake RTT.
func (pr *proxyRouter) warmStandbyPools() {
	if pr.warmPeerFn == nil {
		return
	}
	pol := pr.policy.Load()
	if pol == nil {
		return
	}
	now := pr.now()
	seen := make(map[netip.Addr]struct{})
	var targets []netip.Addr

	for _, poolName := range pol.poolOrder {
		pool := pol.pools[poolName]
		if pool == nil || !pool.warmStandby || len(pool.upstreams) == 0 {
			continue
		}
		if pr.poolContainsSelf(pool) {
			continue
		}
		ranked := pr.rankUpstreams(pool, now)
		startIdx := 0
		if len(ranked) > 0 && ranked[0].health.HasTunnel && ranked[0].health.isHealthy() && !ranked[0].inCooldown {
			// Primary already has a warm healthy tunnel; warm up to 2 standbys behind it.
			startIdx = 1
		}
		warmed := 0
		for _, cand := range ranked[startIdx:] {
			if warmed >= proxyRouterWarmStandbyLimit {
				break
			}
			ip := cand.upstream.ip
			if _, isSelf := pr.ownOverlaySet[ip]; isSelf {
				continue
			}
			warmed++
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			targets = append(targets, ip)
		}
	}

	for _, ip := range targets {
		if pr.ctx.Err() != nil {
			return
		}
		pr.warmPeerFn(ip)
	}
}

func (pr *proxyRouter) poolContainsSelf(pool *proxyRouterPool) bool {
	if pool == nil || len(pr.ownOverlaySet) == 0 {
		return false
	}
	for _, u := range pool.upstreams {
		if _, ok := pr.ownOverlaySet[u.ip]; ok {
			return true
		}
	}
	return false
}

func (pr *proxyRouter) probePeer(ip netip.Addr, now time.Time) exitPeerHealth {
	if pr.probeFn == nil {
		return exitPeerHealth{}
	}
	return pr.probeFn(ip, now)
}

func (pr *proxyRouter) now() time.Time {
	return pr.nowFn()
}

func (pr *proxyRouter) isInCooldown(ap netip.AddrPort, now time.Time) bool {
	pr.cooldownMu.Lock()
	defer pr.cooldownMu.Unlock()
	until, ok := pr.cooldownUntil[ap]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(pr.cooldownUntil, ap)
		return false
	}
	return true
}

func (pr *proxyRouter) markCooldown(ap netip.AddrPort, until time.Time) {
	pr.cooldownMu.Lock()
	defer pr.cooldownMu.Unlock()
	pr.cooldownUntil[ap] = until
}

func (pr *proxyRouter) clearCooldown(ap netip.AddrPort) {
	pr.cooldownMu.Lock()
	defer pr.cooldownMu.Unlock()
	delete(pr.cooldownUntil, ap)
}

func (pr *proxyRouter) recordDialErrorAndMapSocks5(err error) byte {
	if errors.Is(err, errEgressProxyDenied) {
		pr.denied.Add(1)
		pr.metricDenied.Inc(1)
		return socks5RepNotAllowed
	}
	pr.dialErrors.Add(1)
	pr.metricDialErrors.Inc(1)
	var repErr socks5ReplyError
	if errors.As(err, &repErr) {
		return repErr.rep
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return socks5RepConnRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return socks5RepNetUnreach
	case errors.Is(err, syscall.EHOSTUNREACH):
		return socks5RepHostUnreach
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return socks5RepTTLExpired
	default:
		return socks5RepGeneralFailure
	}
}

func (pr *proxyRouter) recordDialErrorAndMapHTTP(err error) string {
	if errors.Is(err, errEgressProxyDenied) {
		pr.denied.Add(1)
		pr.metricDenied.Inc(1)
		return "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	}
	pr.dialErrors.Add(1)
	pr.metricDialErrors.Inc(1)
	var repErr socks5ReplyError
	if errors.As(err, &repErr) && repErr.rep == socks5RepTTLExpired {
		return "HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return "HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	}
	return "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
}
