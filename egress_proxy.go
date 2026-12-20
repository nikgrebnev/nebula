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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
)

const (
	egressProxyMaxLineLen        = 4096
	egressProxyMaxHeaders        = 64
	egressProxyMaxHeaderBytes    = 16384
	egressProxyMaxRejectInFlight = 64
	egressProxyRejectTimeout     = 2 * time.Second

	socks5Version          = 0x05
	socks5AuthNone         = 0x00
	socks5AuthNoAcceptable = 0xff

	socks5CmdConnect = 0x01

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSucceeded       = 0x00
	socks5RepGeneralFailure  = 0x01
	socks5RepNotAllowed      = 0x02
	socks5RepNetUnreach      = 0x03
	socks5RepHostUnreach     = 0x04
	socks5RepConnRefused     = 0x05
	socks5RepTTLExpired      = 0x06
	socks5RepCmdNotSupported = 0x07
	socks5RepAddrNotSupported = 0x08
)

var (
	errEgressProxyDenied   = errors.New("destination denied by egress_proxy policy")
	errEgressProxyBadReq   = errors.New("malformed egress_proxy request")
	egressProxyIPv4Bcast   = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

type egressProxyResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type egressProxyOptions struct {
	Listen               string
	Policy               *egressProxyPolicy
	VpnNetworks          *bart.Lite
	Logger               *slog.Logger
	Resolver             egressProxyResolver // optional; defaults to net.DefaultResolver
	allowLoopbackForTest bool                // test-only: permits 127.0.0.0/8 & ::1/128 in unit tests
}

// egressProxy serves SOCKS5 TCP CONNECT and HTTP CONNECT on a single
// overlay-only TCP listener so Nebula peers can proxy outbound TCP connections
// through this exit node without L3 routing or host NAT configuration.
type egressProxy struct {
	l      *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc

	listenAddr           string
	policy               atomic.Pointer[egressProxyPolicy]
	vpnNetworks          *bart.Lite
	resolver             egressProxyResolver
	allowLoopbackForTest bool

	closeMu     sync.RWMutex
	closing     bool
	ln          net.Listener
	boundAddr   string
	stopWatcher func() bool
	wg          sync.WaitGroup

	activeConns    atomic.Int64
	rejectInFlight atomic.Int64

	totalConns     atomic.Int64
	socks5Conns    atomic.Int64
	httpConns      atomic.Int64
	denied         atomic.Int64
	rejected       atomic.Int64
	dialErrors     atomic.Int64
	protocolErrors atomic.Int64

	metricActiveConns    metrics.Gauge
	metricTotalConns     metrics.Counter
	metricSocks5Conns    metrics.Counter
	metricHTTPConns      metrics.Counter
	metricDenied         metrics.Counter
	metricRejected       metrics.Counter
	metricDialErrors     metrics.Counter
	metricProtocolErrors metrics.Counter
}

func newEgressProxy(parentCtx context.Context, opts egressProxyOptions) (*egressProxy, error) {
	if opts.Policy == nil {
		return nil, errors.New("egress_proxy policy is nil")
	}
	if opts.Listen == "" {
		return nil, errors.New("egress_proxy listen address is empty")
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	ctx, cancel := context.WithCancel(parentCtx)
	p := &egressProxy{
		l:                    opts.Logger,
		ctx:                  ctx,
		cancel:               cancel,
		listenAddr:           opts.Listen,
		vpnNetworks:          opts.VpnNetworks,
		resolver:             resolver,
		allowLoopbackForTest: opts.allowLoopbackForTest,

		metricActiveConns:    metrics.GetOrRegisterGauge("egress_proxy.conns.active", nil),
		metricTotalConns:     metrics.GetOrRegisterCounter("egress_proxy.conns.total", nil),
		metricSocks5Conns:    metrics.GetOrRegisterCounter("egress_proxy.conns.socks5", nil),
		metricHTTPConns:      metrics.GetOrRegisterCounter("egress_proxy.conns.http_connect", nil),
		metricDenied:         metrics.GetOrRegisterCounter("egress_proxy.denied", nil),
		metricRejected:       metrics.GetOrRegisterCounter("egress_proxy.rejected", nil),
		metricDialErrors:     metrics.GetOrRegisterCounter("egress_proxy.dial_errors", nil),
		metricProtocolErrors: metrics.GetOrRegisterCounter("egress_proxy.protocol_errors", nil),
	}
	p.policy.Store(opts.Policy)
	return p, nil
}

// newEgressProxyForInterface constructs an egressProxy bound to this node's
// overlay interface and registers live SIGHUP reload for reloadable policy keys.
func newEgressProxyForInterface(ctx context.Context, l *slog.Logger, c *config.C, ifce *Interface, cfg *egressProxyConfig) (*egressProxy, error) {
	p, err := newEgressProxy(ctx, egressProxyOptions{
		Listen:      cfg.Listen,
		Policy:      cfg.Policy,
		VpnNetworks: ifce.myVpnNetworksTable,
		Logger:      l,
	})
	if err != nil {
		return nil, err
	}
	c.RegisterReloadCallback(p.ReloadConfig)
	l.Info("Embedded egress_proxy configured",
		"listen", cfg.Listen,
		"allowSocks5", cfg.Policy.allowSocks5,
		"allowHttpConnect", cfg.Policy.allowHTTPConnect,
		"mark", cfg.Policy.mark,
		"maxConns", cfg.Policy.maxConns,
	)
	return p, nil
}

// Start binds the configured TCP listener and begins accepting connections.
// Safe to call once after the overlay TUN interface is active.
func (p *egressProxy) Start() error {
	p.closeMu.Lock()
	if p.closing || p.ctx.Err() != nil || p.ln != nil {
		p.closeMu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", p.listenAddr)
	if err != nil {
		p.closeMu.Unlock()
		return fmt.Errorf("egress_proxy listen %s: %w", p.listenAddr, err)
	}
	p.ln = ln
	p.boundAddr = ln.Addr().String()
	p.wg.Add(1)
	p.stopWatcher = context.AfterFunc(p.ctx, func() {
		p.closeListener()
	})
	p.closeMu.Unlock()

	if p.l != nil {
		p.l.Info("Embedded egress_proxy listener started", "listen", p.boundAddr)
	}
	go p.acceptLoop(ln)
	return nil
}

// Addr returns the bound listener address once started, or the configured address before Start.
func (p *egressProxy) Addr() string {
	p.closeMu.RLock()
	defer p.closeMu.RUnlock()
	if p.boundAddr != "" {
		return p.boundAddr
	}
	return p.listenAddr
}

// ReloadConfig validates and atomically swaps reloadable egress_proxy policy on SIGHUP.
func (p *egressProxy) ReloadConfig(c *config.C, r *config.Reload) {
	if r != nil {
		r.RestartRequiredIfChanged("egress_proxy.enabled", "egress_proxy.listen")
	}
	pol, err := parseEgressProxyPolicy(c)
	if err != nil {
		if p.l != nil {
			p.l.Error("Failed to reload egress_proxy config", "error", err)
		}
		if r != nil {
			r.Failed()
		}
		return
	}
	p.policy.Store(pol)
	if p.l != nil {
		p.l.Info("Reloaded egress_proxy policy",
			"allowSocks5", pol.allowSocks5,
			"allowHttpConnect", pol.allowHTTPConnect,
			"mark", pol.mark,
			"maxConns", pol.maxConns,
			"dialTimeout", pol.dialTimeout,
			"idleTimeout", pol.idleTimeout,
		)
	}
}

// EmitStats refreshes active connection gauges on the stats emitter loop.
func (p *egressProxy) EmitStats() {
	p.metricActiveConns.Update(p.activeConns.Load())
}

// Status returns a point-in-time snapshot for /status.json.
func (p *egressProxy) Status() *statusEgressProxy {
	pol := p.policy.Load()
	return &statusEgressProxy{
		Enabled:          true,
		Listen:           p.Addr(),
		AllowSocks5:      pol.allowSocks5,
		AllowHTTPConnect: pol.allowHTTPConnect,
		ActiveConns:      p.activeConns.Load(),
		TotalConns:       p.totalConns.Load(),
		Socks5Conns:      p.socks5Conns.Load(),
		HTTPConnectConns: p.httpConns.Load(),
		Denied:           p.denied.Load(),
		Rejected:         p.rejected.Load(),
		DialErrors:       p.dialErrors.Load(),
		ProtocolErrors:   p.protocolErrors.Load(),
	}
}

// Close stops accepting new connections, tears down active proxy tunnels,
// and waits until all background goroutines have exited.
func (p *egressProxy) Close() error {
	p.closeMu.Lock()
	if p.closing {
		p.closeMu.Unlock()
		return nil
	}
	p.closing = true
	ln := p.ln
	p.ln = nil
	stopWatcher := p.stopWatcher
	p.stopWatcher = nil
	p.closeMu.Unlock()

	if stopWatcher != nil {
		stopWatcher()
	}
	p.cancel()
	if ln != nil {
		_ = ln.Close()
	}
	p.wg.Wait()
	return nil
}

func (p *egressProxy) closeListener() {
	p.closeMu.Lock()
	ln := p.ln
	p.ln = nil
	p.closeMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (p *egressProxy) startTask(fn func()) bool {
	p.closeMu.RLock()
	if p.closing {
		p.closeMu.RUnlock()
		return false
	}
	p.wg.Add(1)
	p.closeMu.RUnlock()
	go func() {
		defer p.wg.Done()
		fn()
	}()
	return true
}

func (p *egressProxy) acceptLoop(ln net.Listener) {
	defer p.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if p.l != nil {
				p.l.Error("egress_proxy accept error", "error", err)
			}
			return
		}

		pol := p.policy.Load()
		if !tryAcquireSlot(&p.activeConns, pol.maxConns) {
			p.rejected.Add(1)
			p.metricRejected.Inc(1)
			p.rejectOverCapacity(conn)
			continue
		}
		p.totalConns.Add(1)
		p.metricTotalConns.Inc(1)
		p.metricActiveConns.Update(p.activeConns.Load())

		started := p.startTask(func() {
			defer func() {
				p.activeConns.Add(-1)
				p.metricActiveConns.Update(p.activeConns.Load())
			}()
			p.handleConn(conn)
		})
		if !started {
			p.activeConns.Add(-1)
			p.metricActiveConns.Update(p.activeConns.Load())
			_ = conn.Close()
		}
	}
}

// rejectOverCapacity replies cleanly with HTTP 503 or SOCKS5 general failure (0x01)
// using a bounded pool of short-lived helper goroutines so overload cannot leak memory.
func (p *egressProxy) rejectOverCapacity(conn net.Conn) {
	if !tryAcquireSlot(&p.rejectInFlight, egressProxyMaxRejectInFlight) {
		_ = conn.Close()
		return
	}
	started := p.startTask(func() {
		defer p.rejectInFlight.Add(-1)
		defer conn.Close()
		stopCancel := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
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
		// Consume bounded HTTP request headers before responding 503 to avoid TCP RST.
		_, _, _ = readHTTPConnectRequest(br)
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	})
	if !started {
		p.rejectInFlight.Add(-1)
		_ = conn.Close()
	}
}

func consumeSocks5GreetingForReject(conn net.Conn, br *bufio.Reader) error {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socks5Version || hdr[1] == 0 {
		return errEgressProxyBadReq
	}
	var methods [256]byte
	if _, err := io.ReadFull(br, methods[:hdr[1]]); err != nil {
		return err
	}
	hasNoAuth := false
	for _, m := range methods[:hdr[1]] {
		if m == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
		return errEgressProxyBadReq
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return err
	}
	// Read the client request header + target so the reply maps cleanly to the CONNECT request.
	_, _, _, _, err := readSocks5Request(br)
	return err
}

func (p *egressProxy) handleConn(conn net.Conn) {
	defer conn.Close()
	stopCancel := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
	}

	_ = conn.SetDeadline(time.Now().Add(defaultEgressProxyHandshakeTimeout))
	br := bufio.NewReaderSize(conn, egressProxyMaxLineLen)
	first, err := br.Peek(1)
	if err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && p.ctx.Err() == nil {
			p.protocolErrors.Add(1)
			p.metricProtocolErrors.Inc(1)
		}
		return
	}

	if first[0] == socks5Version {
		p.handleSocks5(conn, br)
		return
	}
	p.handleHTTPConnect(conn, br)
}

func (p *egressProxy) handleSocks5(conn net.Conn, br *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		return
	}
	nmethods := int(hdr[1])
	if hdr[0] != socks5Version || nmethods == 0 {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		return
	}
	var methods [256]byte
	if _, err := io.ReadFull(br, methods[:nmethods]); err != nil {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		return
	}

	pol := p.policy.Load()
	hasNoAuth := false
	for _, m := range methods[:nmethods] {
		if m == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !pol.allowSocks5 || !hasNoAuth {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAcceptable})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return
	}

	cmd, host, literalIP, port, err := readSocks5Request(br)
	if err != nil {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		if errors.Is(err, errSocks5AddrTypeNotSupported) {
			_, _ = conn.Write(socks5ReplyBytes(socks5RepAddrNotSupported))
		} else {
			_, _ = conn.Write(socks5ReplyBytes(socks5RepGeneralFailure))
		}
		return
	}
	if cmd != socks5CmdConnect {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		_, _ = conn.Write(socks5ReplyBytes(socks5RepCmdNotSupported))
		return
	}

	p.socks5Conns.Add(1)
	p.metricSocks5Conns.Inc(1)

	// Clear handshake deadline; dialTarget uses pol.dialTimeout and relayConn uses pol.idleTimeout.
	_ = conn.SetDeadline(time.Time{})

	upstream, err := p.dialTarget(pol, host, literalIP, port)
	if err != nil {
		rep := p.recordDialErrorAndMapSocks5(err)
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

	p.relayConn(conn, upstream, br)
}

var errSocks5AddrTypeNotSupported = errors.New("socks5 address type not supported")

func readSocks5Request(br *bufio.Reader) (cmd byte, host string, literalIP netip.Addr, port uint16, err error) {
	var req [4]byte
	if _, err = io.ReadFull(br, req[:]); err != nil {
		return 0, "", netip.Addr{}, 0, err
	}
	if req[0] != socks5Version || req[2] != 0x00 {
		return 0, "", netip.Addr{}, 0, errEgressProxyBadReq
	}
	cmd = req[1]
	switch req[3] {
	case socks5AtypIPv4:
		var ip4 [4]byte
		if _, err = io.ReadFull(br, ip4[:]); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		literalIP = netip.AddrFrom4(ip4)
	case socks5AtypIPv6:
		var ip6 [16]byte
		if _, err = io.ReadFull(br, ip6[:]); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		literalIP = netip.AddrFrom16(ip6)
	case socks5AtypDomain:
		dlen, rerr := br.ReadByte()
		if rerr != nil {
			return 0, "", netip.Addr{}, 0, rerr
		}
		if dlen == 0 {
			return 0, "", netip.Addr{}, 0, errEgressProxyBadReq
		}
		var dbuf [255]byte
		if _, err = io.ReadFull(br, dbuf[:dlen]); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		host = string(dbuf[:dlen])
	default:
		return 0, "", netip.Addr{}, 0, errSocks5AddrTypeNotSupported
	}

	var portBuf [2]byte
	if _, err = io.ReadFull(br, portBuf[:]); err != nil {
		return 0, "", netip.Addr{}, 0, err
	}
	port = binary.BigEndian.Uint16(portBuf[:])
	return cmd, host, literalIP, port, nil
}

func socks5ReplyBytes(rep byte) []byte {
	return []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
}

func (p *egressProxy) recordDialErrorAndMapSocks5(err error) byte {
	if errors.Is(err, errEgressProxyDenied) {
		p.denied.Add(1)
		p.metricDenied.Inc(1)
		return socks5RepNotAllowed
	}
	p.dialErrors.Add(1)
	p.metricDialErrors.Inc(1)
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

func (p *egressProxy) handleHTTPConnect(conn net.Conn, br *bufio.Reader) {
	method, target, err := readHTTPConnectRequest(br)
	if err != nil {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	pol := p.policy.Load()
	if !pol.allowHTTPConnect || method != "CONNECT" {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		if pol.allowHTTPConnect {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		} else {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		p.protocolErrors.Add(1)
		p.metricProtocolErrors.Inc(1)
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	p.httpConns.Add(1)
	p.metricHTTPConns.Inc(1)

	_ = conn.SetDeadline(time.Time{})

	upstream, err := p.dialTarget(pol, host, netip.Addr{}, uint16(portNum))
	if err != nil {
		resp := p.recordDialErrorAndMapHTTP(err)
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

	p.relayConn(conn, upstream, br)
}

func readHTTPConnectRequest(br *bufio.Reader) (method, target string, err error) {
	reqLine, n, err := readBoundedLine(br)
	if err != nil {
		return "", "", err
	}
	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 {
		return "", "", errEgressProxyBadReq
	}
	method, target, proto := parts[0], parts[1], parts[2]
	if !isHTTPToken(method) || target == "" || (proto != "HTTP/1.1" && proto != "HTTP/1.0") {
		return "", "", errEgressProxyBadReq
	}

	totalBytes := n
	for headers := 0; ; {
		line, ln, err := readBoundedLine(br)
		if err != nil {
			return "", "", err
		}
		totalBytes += ln
		if totalBytes > egressProxyMaxHeaderBytes {
			return "", "", errEgressProxyBadReq
		}
		if line == "" {
			return method, target, nil
		}
		headers++
		if headers > egressProxyMaxHeaders {
			return "", "", errEgressProxyBadReq
		}
	}
}

func readBoundedLine(br *bufio.Reader) (string, int, error) {
	raw, err := br.ReadSlice('\n')
	if err != nil {
		return "", 0, err
	}
	line := string(raw)
	if strings.HasSuffix(line, "\r\n") {
		line = line[:len(line)-2]
	} else if strings.HasSuffix(line, "\n") {
		line = line[:len(line)-1]
	}
	if strings.ContainsAny(line, "\r\x00") {
		return "", 0, errEgressProxyBadReq
	}
	return line, len(raw), nil
}

func isHTTPToken(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

func (p *egressProxy) recordDialErrorAndMapHTTP(err error) string {
	if errors.Is(err, errEgressProxyDenied) {
		p.denied.Add(1)
		p.metricDenied.Inc(1)
		return "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	}
	p.dialErrors.Add(1)
	p.metricDialErrors.Inc(1)
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return "HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	}
	return "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
}

// isIPAllowed checks whether dst is permitted under pol and unconditional safety rules.
func (p *egressProxy) isIPAllowed(pol *egressProxyPolicy, ip netip.Addr) bool {
	return isProxyIPAllowed(ip, p.allowLoopbackForTest, p.vpnNetworks, pol.hasAllowList, pol.allowTable, pol.denyTable)
}

// isProxyIPAllowed checks whether ip is permitted under the provided allow/deny
// tables and unconditional safety denials (loopback, unspecified, multicast,
// IPv4 limited broadcast, and this node's own overlay networks).
func isProxyIPAllowed(ip netip.Addr, allowLoopbackForTest bool, vpnNetworks *bart.Lite, hasAllowList bool, allowTable, denyTable *bart.Lite) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	dst := ip.Unmap()
	if !allowLoopbackForTest && exitNatLoopbackTable.Contains(dst) {
		return false
	}
	if exitNatAlwaysDenyTable.Contains(dst) || dst == egressProxyIPv4Bcast {
		return false
	}
	if vpnNetworks != nil && vpnNetworks.Contains(dst) {
		return false
	}
	if denyTable != nil && denyTable.Contains(dst) {
		return false
	}
	if hasAllowList && (allowTable == nil || !allowTable.Contains(dst)) {
		return false
	}
	return true
}

// dialControl enforces destination IP policy immediately before connect(2) and
// applies SO_MARK (on Linux) in the same net.Dialer.Control hook to prevent any
// DNS-rebinding bypass.
func (p *egressProxy) dialControl(pol *egressProxyPolicy) func(network, address string, c syscall.RawConn) error {
	return proxyDialControl(
		p.l,
		func() int {
			curPol := p.policy.Load()
			if curPol == nil {
				curPol = pol
			}
			return curPol.mark
		},
		func(ip netip.Addr) bool {
			curPol := p.policy.Load()
			if curPol == nil {
				curPol = pol
			}
			return p.isIPAllowed(curPol, ip)
		},
	)
}

func proxyDialControl(l *slog.Logger, getMark func() int, isAllowed func(netip.Addr) bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("proxy dial control invalid address %q: %w", address, err)
		}
		if !isAllowed(ap.Addr()) {
			return errEgressProxyDenied
		}
		if markCtrl := exitNatDialControl(l, getMark()); markCtrl != nil {
			return markCtrl(network, address, c)
		}
		return nil
	}
}

func (p *egressProxy) dialTarget(pol *egressProxyPolicy, host string, literalIP netip.Addr, port uint16) (net.Conn, error) {
	return dialProxyTarget(
		p.ctx,
		p.resolver,
		pol.dialTimeout,
		func(ip netip.Addr) bool { return p.isIPAllowed(pol, ip) },
		p.dialControl(pol),
		host,
		literalIP,
		port,
	)
}

func dialProxyTarget(
	parentCtx context.Context,
	resolver egressProxyResolver,
	dialTimeout time.Duration,
	isAllowed func(netip.Addr) bool,
	control func(network, address string, c syscall.RawConn) error,
	host string,
	literalIP netip.Addr,
	port uint16,
) (net.Conn, error) {
	if port == 0 {
		return nil, errEgressProxyDenied
	}

	dialCtx, cancel := context.WithTimeout(parentCtx, dialTimeout)
	defer cancel()

	var candidates []netip.Addr
	if literalIP.IsValid() {
		if !isAllowed(literalIP) {
			return nil, errEgressProxyDenied
		}
		candidates = []netip.Addr{literalIP.Unmap()}
	} else {
		if host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n\x00") {
			return nil, errEgressProxyBadReq
		}
		if parsed, err := netip.ParseAddr(host); err == nil {
			if !isAllowed(parsed) {
				return nil, errEgressProxyDenied
			}
			candidates = []netip.Addr{parsed.Unmap()}
		} else {
			if strings.Contains(host, "%") {
				return nil, errEgressProxyDenied
			}
			addrs, err := resolver.LookupNetIP(dialCtx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("egress_proxy resolved no addresses for %q", host)
			}
			seen := make(map[netip.Addr]struct{}, len(addrs))
			for _, a := range addrs {
				if !isAllowed(a) {
					continue
				}
				u := a.Unmap()
				if _, dup := seen[u]; dup {
					continue
				}
				seen[u] = struct{}{}
				candidates = append(candidates, u)
			}
			if len(candidates) == 0 {
				return nil, errEgressProxyDenied
			}
		}
	}

	dialer := net.Dialer{
		Timeout: dialTimeout,
		Control: control,
	}

	var lastErr error
	allDenied := true
	for _, ip := range candidates {
		if dialCtx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, dialCtx.Err()
		}
		addr := netip.AddrPortFrom(ip, port).String()
		upstream, err := dialer.DialContext(dialCtx, "tcp", addr)
		if err == nil {
			if tc, ok := upstream.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
			}
			return upstream, nil
		}
		if !errors.Is(err, errEgressProxyDenied) {
			allDenied = false
		}
		lastErr = err
	}
	if allDenied && lastErr != nil {
		return nil, errEgressProxyDenied
	}
	return nil, lastErr
}

func (p *egressProxy) relayConn(client, upstream net.Conn, clientReader *bufio.Reader) {
	relayProxyConn(p.ctx, client, upstream, clientReader, func() time.Duration {
		return p.policy.Load().idleTimeout
	})
}

func relayProxyConn(ctx context.Context, client, upstream net.Conn, clientReader *bufio.Reader, getTimeout func() time.Duration) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancel()

	var clientSrc net.Conn = client
	if clientReader.Buffered() > 0 {
		clientSrc = &bufferedConn{Conn: client, r: clientReader}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		copyWithIdleTimeout(upstream, clientSrc, getTimeout)
		closeWrite(upstream)
	}()
	copyWithIdleTimeout(client, upstream, getTimeout)
	closeWrite(client)
	wg.Wait()
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
