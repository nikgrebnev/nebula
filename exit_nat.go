package nebula

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/iputil"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/ratelimit"
	"golang.org/x/net/icmp"
	xipv4 "golang.org/x/net/ipv4"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	gvipv6 "gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	gvudp "gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	exitNatNICID          tcpip.NICID = 1
	exitNatChannelSize                = 1024
	exitNatMaxInFlight                = 2048
	exitNatMaxICMPActive              = 64
	exitNatTCPBufSize                 = 32 * 1024
	exitNatUDPBufSize                 = 65535
	maxExitNatClientStats             = 256
)

var (
	exitNatTCPBufPool = sync.Pool{New: func() any { b := make([]byte, exitNatTCPBufSize); return &b }}
	exitNatUDPBufPool = sync.Pool{New: func() any { b := make([]byte, exitNatUDPBufSize); return &b }}
)

type exitNatClientStats struct {
	ip        netip.Addr
	isolated  atomic.Bool
	rxPackets atomic.Int64
	txPackets atomic.Int64
	rxBytes   atomic.Int64
	txBytes   atomic.Int64
	tcpActive atomic.Int64
	udpActive atomic.Int64
	lastSeen  atomic.Int64
}

type exitNatOptions struct {
	Policy        *exitNatPolicy
	VpnNetworks   *bart.Lite
	MTUProvider   overlay.MTUProvider
	FallbackMTU   int
	SendReply     func(dstVpnIP netip.Addr, raw []byte)
	IsolatedExit  *isolatedExitPolicy
	ResolveClient func(ip netip.Addr) (name string, isPhone bool, nameVersion int64)
	Logger        *slog.Logger
	allowLoopback bool // test-only: permits 127.0.0.0/8 & ::1/128 in unit tests
}

// exitNat terminates overlay L3/L4 traffic in an embedded gVisor netstack and
// proxies TCP, UDP, and ICMPv4 echo through normal host sockets so a node can
// act as a selective/personal exit without host ip_forward or iptables setup.
type exitNat struct {
	l      *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc

	policy               atomic.Pointer[exitNatPolicy]
	vpnNetworks          *bart.Lite
	mtuProvider          overlay.MTUProvider
	fallbackMTU          atomic.Int64
	sendReply            func(dstVpnIP netip.Addr, raw []byte)
	isolatedExit         *isolatedExitPolicy
	resolveClient        func(ip netip.Addr) (name string, isPhone bool, nameVersion int64)
	nowFn                func() time.Time
	allowLoopbackForTest bool

	stack  *stack.Stack
	linkEP *channel.Endpoint

	closeMu sync.RWMutex
	closing bool
	wg      sync.WaitGroup

	tcpActive    atomic.Int64
	udpActive    atomic.Int64
	icmpInFlight atomic.Int64

	rxPackets     atomic.Int64
	txPackets     atomic.Int64
	rxBytes       atomic.Int64
	txBytes       atomic.Int64
	droppedDenied atomic.Int64
	droppedMTU    atomic.Int64
	tcpRejected   atomic.Int64
	tcpDialErrors atomic.Int64
	udpRejected   atomic.Int64

	clientsMu sync.RWMutex
	clients   map[netip.Addr]*exitNatClientStats

	metricRxPackets     metrics.Counter
	metricTxPackets     metrics.Counter
	metricRxBytes       metrics.Counter
	metricTxBytes       metrics.Counter
	metricDroppedDenied metrics.Counter
	metricDroppedMTU    metrics.Counter
	metricTCPActive     metrics.Gauge
	metricTCPRejected   metrics.Counter
	metricTCPDialErrors metrics.Counter
	metricUDPActive     metrics.Gauge
	metricUDPRejected   metrics.Counter

	icmpErrLimiter *ratelimit.Limiter
}

func newExitNat(parentCtx context.Context, opts exitNatOptions) (*exitNat, error) {
	if opts.Policy == nil {
		return nil, errors.New("exit_nat policy is nil")
	}
	if opts.SendReply == nil {
		return nil, errors.New("exit_nat sendReply callback is nil")
	}
	icmpLimiter, err := ratelimit.New(1, time.Minute)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	e := &exitNat{
		l:                    opts.Logger,
		ctx:                  ctx,
		cancel:               cancel,
		vpnNetworks:          opts.VpnNetworks,
		mtuProvider:          opts.MTUProvider,
		sendReply:            opts.SendReply,
		isolatedExit:         opts.IsolatedExit,
		resolveClient:        opts.ResolveClient,
		allowLoopbackForTest: opts.allowLoopback,
		icmpErrLimiter:       icmpLimiter,
		clients:              make(map[netip.Addr]*exitNatClientStats),

		metricRxPackets:     metrics.GetOrRegisterCounter("exit_nat.rx.packets", nil),
		metricTxPackets:     metrics.GetOrRegisterCounter("exit_nat.tx.packets", nil),
		metricRxBytes:       metrics.GetOrRegisterCounter("exit_nat.rx.bytes", nil),
		metricTxBytes:       metrics.GetOrRegisterCounter("exit_nat.tx.bytes", nil),
		metricDroppedDenied: metrics.GetOrRegisterCounter("exit_nat.dropped.denied", nil),
		metricDroppedMTU:    metrics.GetOrRegisterCounter("exit_nat.dropped.mtu", nil),
		metricTCPActive:     metrics.GetOrRegisterGauge("exit_nat.tcp.active", nil),
		metricTCPRejected:   metrics.GetOrRegisterCounter("exit_nat.tcp.rejected", nil),
		metricTCPDialErrors: metrics.GetOrRegisterCounter("exit_nat.tcp.dial_errors", nil),
		metricUDPActive:     metrics.GetOrRegisterGauge("exit_nat.udp.active", nil),
		metricUDPRejected:   metrics.GetOrRegisterCounter("exit_nat.udp.rejected", nil),
	}
	e.policy.Store(opts.Policy)
	fallback := opts.FallbackMTU
	if fallback <= 0 {
		fallback = overlay.DefaultMTU
	}
	e.fallbackMTU.Store(int64(fallback))

	if err := e.initStack(); err != nil {
		cancel()
		return nil, err
	}
	e.startTask(e.egressLoop)
	return e, nil
}

func (e *exitNat) initStack() error {
	v4Proto := gvipv4.NewProtocol
	if e.allowLoopbackForTest {
		v4Proto = gvipv4.NewProtocolWithOptions(gvipv4.Options{AllowExternalLoopbackTraffic: true})
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{v4Proto, gvipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol, gvudp.NewProtocol},
	})
	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(gvtcp.ProtocolNumber, &sackOpt); err != nil {
		s.Destroy()
		return fmt.Errorf("exit_nat enable TCP SACK: %v", err)
	}

	linkEP := channel.New(exitNatChannelSize, uint32(overlay.MaxMTU), "")
	if err := s.CreateNIC(exitNatNICID, linkEP); err != nil {
		s.Destroy()
		return fmt.Errorf("exit_nat create NIC: %v", err)
	}
	if err := s.SetPromiscuousMode(exitNatNICID, true); err != nil {
		s.Destroy()
		return fmt.Errorf("exit_nat promiscuous mode: %v", err)
	}
	if err := s.SetSpoofing(exitNatNICID, true); err != nil {
		s.Destroy()
		return fmt.Errorf("exit_nat spoofing mode: %v", err)
	}

	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom(strings.Repeat("\x00", 4)))
	v6Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom16([16]byte{}), tcpip.MaskFrom(strings.Repeat("\x00", 16)))
	s.SetRouteTable([]tcpip.Route{
		{Destination: v4Sub, NIC: exitNatNICID},
		{Destination: v6Sub, NIC: exitNatNICID},
	})

	tcpFwd := gvtcp.NewForwarder(s, 0, exitNatMaxInFlight, e.handleTCPForward)
	s.SetTransportProtocolHandler(gvtcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := gvudp.NewForwarder(s, e.handleUDPForward)
	s.SetTransportProtocolHandler(gvudp.ProtocolNumber, udpFwd.HandlePacket)

	e.stack = s
	e.linkEP = linkEP
	return nil
}

// ReloadConfig validates and swaps reloadable exit_nat policy settings on SIGHUP.
func (e *exitNat) ReloadConfig(c *config.C, r *config.Reload) {
	if r != nil {
		r.RestartRequiredIfChanged("exit_nat.enabled")
	}
	pol, err := parseExitNatPolicy(c)
	if err != nil {
		if e.l != nil {
			e.l.Error("Failed to reload exit_nat config", "error", err)
		}
		if r != nil {
			r.Failed()
		}
		return
	}
	if m := c.GetInt("tun.mtu", overlay.DefaultMTU); m > 0 {
		e.fallbackMTU.Store(int64(m))
	}
	e.policy.Store(pol)
	if e.l != nil {
		e.l.Info("Reloaded exit_nat policy", "mtu", pol.mtu, "maxTCP", pol.maxTCPConns, "maxUDP", pol.maxUDPSessions, "icmp", pol.icmpEnabled)
	}
}

func hasDefaultPrefix(prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.IsValid() && p.Bits() == 0 {
			return true
		}
	}
	return false
}

// AdvertisesDefaultExit reports whether this node should advertise
// linkFlagExitNat as a general 0.0.0.0/0 (or ::/0) internet exit in the
// lighthouse link map. LAN-only exit_nat gateways with narrow certificate
// UnsafeNetworks or narrow exit_nat.allow_cidrs return false so clients do not
// select them as default internet exits.
func (e *exitNat) AdvertisesDefaultExit(unsafeNets []netip.Prefix) bool {
	if e == nil || !hasDefaultPrefix(unsafeNets) {
		return false
	}
	pol := e.policy.Load()
	if pol == nil {
		return false
	}
	return !pol.hasAllowList || pol.allowHasDefault
}

// HandleInbound inspects one firewall-approved inbound overlay packet.
// Returns true when exit_nat owns the destination (even if dropped by deny_cidrs)
// so owned traffic never leaks into the host kernel TUN device.
func (e *exitNat) HandleInbound(raw []byte, srcVpnIP, dstIP netip.Addr) bool {
	return e.handleInbound(raw, srcVpnIP, dstIP, false)
}

// HandleInboundIsolated inspects one firewall-approved inbound overlay packet
// from an isolated exit peer. It enforces exit_nat.isolated_deny_cidrs in
// addition to normal exit_nat deny rules and always drops rather than falling
// through to the host kernel TUN device (always returning true).
func (e *exitNat) HandleInboundIsolated(raw []byte, srcVpnIP, dstIP netip.Addr) bool {
	return e.handleInbound(raw, srcVpnIP, dstIP, true)
}

func (e *exitNat) handleInbound(raw []byte, srcVpnIP, dstIP netip.Addr, isolated bool) bool {
	pol := e.policy.Load()
	dst := dstIP.Unmap()
	if pol.hasAllowList && !pol.allowTable.Contains(dst) {
		if isolated {
			e.droppedDenied.Add(1)
			e.metricDroppedDenied.Inc(1)
			return true
		}
		return false
	}
	if e.isDenied(pol, dst) || (isolated && pol.isolatedDenyTable != nil && pol.isolatedDenyTable.Contains(dst)) {
		e.droppedDenied.Add(1)
		e.metricDroppedDenied.Inc(1)
		return true
	}
	if len(raw) < 1 {
		return true
	}

	e.rxPackets.Add(1)
	e.metricRxPackets.Inc(1)
	nBytes := int64(len(raw))
	e.rxBytes.Add(nBytes)
	e.metricRxBytes.Inc(nBytes)
	src := srcVpnIP.Unmap()
	if cs := e.getOrCreateClientStats(src, isolated || e.isIsolatedClient(src)); cs != nil {
		cs.rxPackets.Add(1)
		cs.rxBytes.Add(nBytes)
	}

	ver := raw[0] >> 4
	if ver == 4 && isICMPv4EchoRequest(raw) {
		e.dispatchICMPv4Echo(pol, raw, src, dst)
		return true
	}

	var proto tcpip.NetworkProtocolNumber
	var isV6 bool
	switch ver {
	case 4:
		proto = gvheader.IPv4ProtocolNumber
	case 6:
		proto = gvheader.IPv6ProtocolNumber
		isV6 = true
	default:
		return true
	}

	buf := bytes.Clone(raw)
	clampTCPMSS(buf, e.effectiveMTU(pol, srcVpnIP.Unmap(), isV6))
	e.injectInbound(proto, buf)
	return true
}

func (e *exitNat) injectInbound(proto tcpip.NetworkProtocolNumber, buf []byte) {
	e.closeMu.RLock()
	if e.closing {
		e.closeMu.RUnlock()
		return
	}
	pktBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
	e.linkEP.InjectInbound(proto, pktBuf)
	pktBuf.DecRef()
	e.closeMu.RUnlock()
}

func (e *exitNat) isDenied(pol *exitNatPolicy, dst netip.Addr) bool {
	if !dst.IsValid() {
		return true
	}
	if !e.allowLoopbackForTest && exitNatLoopbackTable.Contains(dst) {
		return true
	}
	if exitNatAlwaysDenyTable.Contains(dst) {
		return true
	}
	if e.vpnNetworks != nil && e.vpnNetworks.Contains(dst) {
		return true
	}
	return pol.denyTable != nil && pol.denyTable.Contains(dst)
}

func (e *exitNat) effectiveMTU(pol *exitNatPolicy, peerIP netip.Addr, isV6 bool) int {
	mtuVal := 0
	if e.mtuProvider != nil && peerIP.IsValid() {
		mtuVal = e.mtuProvider.MTUFor(peerIP)
	}
	if mtuVal <= 0 {
		mtuVal = int(e.fallbackMTU.Load())
	}
	if mtuVal <= 0 {
		mtuVal = overlay.DefaultMTU
	}
	if pol != nil && pol.mtu > 0 && pol.mtu < mtuVal {
		mtuVal = pol.mtu
	}
	if isV6 {
		return max(mtuVal, exitNatMinIPv6MTU)
	}
	return max(mtuVal, exitNatMinIPv4MTU)
}

func (e *exitNat) egressLoop() {
	for {
		pkt := e.linkEP.ReadContext(e.ctx)
		if pkt == nil {
			if e.ctx.Err() != nil {
				return
			}
			continue
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		pkt.DecRef()
		e.handleEgressPacket(raw)
		view.Release()
	}
}

func (e *exitNat) handleEgressPacket(raw []byte) {
	dstVpnIP, isV6, ok := extractDstAddr(raw)
	if !ok {
		return
	}
	peerMTU := e.effectiveMTU(e.policy.Load(), dstVpnIP, isV6)
	clampTCPMSS(raw, peerMTU)

	if len(raw) <= peerMTU {
		e.sendReplyPacket(dstVpnIP, raw)
		return
	}
	if !isV6 && raw[9] != iputil.IPProtocolTCP {
		if frags, ok := fragmentIPv4(raw, peerMTU); ok {
			for _, f := range frags {
				e.sendReplyPacket(dstVpnIP, f)
			}
			return
		}
	}
	e.droppedMTU.Add(1)
	e.metricDroppedMTU.Inc(1)
	if isV6 {
		if icmpErr := buildICMPv6PacketTooBig(raw, uint32(peerMTU)); icmpErr != nil {
			e.injectInbound(gvheader.IPv6ProtocolNumber, icmpErr)
		}
	} else {
		if icmpErr := buildICMPv4FragNeeded(raw, peerMTU); icmpErr != nil {
			e.injectInbound(gvheader.IPv4ProtocolNumber, icmpErr)
		}
	}
}

func extractDstAddr(raw []byte) (netip.Addr, bool, bool) {
	if len(raw) < 1 {
		return netip.Addr{}, false, false
	}
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < exitNatIPv4MinHdrLen {
			return netip.Addr{}, false, false
		}
		dst, ok := netip.AddrFromSlice(raw[16:20])
		return dst, false, ok
	case 6:
		if len(raw) < exitNatIPv6HdrLen {
			return netip.Addr{}, true, false
		}
		dst, ok := netip.AddrFromSlice(raw[24:40])
		return dst, true, ok
	default:
		return netip.Addr{}, false, false
	}
}

func (e *exitNat) sendReplyPacket(dstVpnIP netip.Addr, raw []byte) {
	dst := dstVpnIP.Unmap()
	nBytes := int64(len(raw))
	e.txPackets.Add(1)
	e.metricTxPackets.Inc(1)
	e.txBytes.Add(nBytes)
	e.metricTxBytes.Inc(nBytes)
	if cs := e.getOrCreateClientStats(dst, e.isIsolatedClient(dst)); cs != nil {
		cs.txPackets.Add(1)
		cs.txBytes.Add(nBytes)
	}
	e.sendReply(dstVpnIP, raw)
}

func (e *exitNat) handleTCPForward(r *gvtcp.ForwarderRequest) {
	pol := e.policy.Load()
	if !tryAcquireSlot(&e.tcpActive, pol.maxTCPConns) {
		e.tcpRejected.Add(1)
		e.metricTCPRejected.Inc(1)
		r.Complete(true)
		return
	}
	e.metricTCPActive.Update(e.tcpActive.Load())

	started := e.startTask(func() {
		defer func() {
			e.tcpActive.Add(-1)
			e.metricTCPActive.Update(e.tcpActive.Load())
		}()
		e.proxyTCP(r)
	})
	if !started {
		e.tcpActive.Add(-1)
		e.metricTCPActive.Update(e.tcpActive.Load())
		r.Complete(true)
	}
}

func (e *exitNat) proxyTCP(r *gvtcp.ForwarderRequest) {
	pol := e.policy.Load()
	id := r.ID()
	if clientIP, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice()); ok {
		if cs := e.enterClientSession(clientIP, false); cs != nil {
			defer cs.tcpActive.Add(-1)
		}
	}
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		r.Complete(true)
		return
	}

	// Dial upstream before accepting the TCP handshake so unreachable targets
	// return an honest RST instead of hanging an already-established socket.
	dialCtx, cancel := context.WithTimeout(e.ctx, pol.tcpDialTimeout)
	dialer := net.Dialer{
		Timeout: pol.tcpDialTimeout,
		Control: exitNatDialControl(e.l, pol.mark),
	}
	upstream, err := dialer.DialContext(dialCtx, "tcp", netip.AddrPortFrom(dstIP.Unmap(), id.LocalPort).String())
	cancel()
	if err != nil {
		e.tcpDialErrors.Add(1)
		e.metricTCPDialErrors.Inc(1)
		r.Complete(true)
		return
	}

	if e.ctx.Err() != nil {
		_ = upstream.Close()
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		_ = upstream.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	ep.SocketOptions().SetKeepAlive(true)
	client := gonet.NewTCPConn(&wq, ep)

	stopCancel := context.AfterFunc(e.ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancel()
	defer client.Close()
	defer upstream.Close()

	e.relayTCP(client, upstream)
}

func (e *exitNat) relayTCP(client, upstream net.Conn) {
	getTimeout := func() time.Duration { return e.policy.Load().tcpIdleTimeout }
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		copyWithIdleTimeout(upstream, client, getTimeout)
		closeWrite(upstream)
	}()
	copyWithIdleTimeout(client, upstream, getTimeout)
	closeWrite(client)
	wg.Wait()
}

func copyWithIdleTimeout(dst, src net.Conn, getTimeout func() time.Duration) {
	bufPtr := exitNatTCPBufPool.Get().(*[]byte)
	defer exitNatTCPBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		timeout := getTimeout()
		_ = src.SetReadDeadline(time.Now().Add(timeout))
		n, rerr := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(timeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				now := time.Now()
				_ = dst.SetReadDeadline(now)
				_ = src.SetReadDeadline(now)
				return
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				now := time.Now()
				_ = dst.SetReadDeadline(now)
				_ = src.SetReadDeadline(now)
			}
			return
		}
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (e *exitNat) handleUDPForward(r *gvudp.ForwarderRequest) bool {
	pol := e.policy.Load()
	if !tryAcquireSlot(&e.udpActive, pol.maxUDPSessions) {
		e.udpRejected.Add(1)
		e.metricUDPRejected.Inc(1)
		return true
	}
	e.metricUDPActive.Update(e.udpActive.Load())

	var wq waiter.Queue
	ep, udpErr := r.CreateEndpoint(&wq)
	if udpErr != nil {
		e.udpActive.Add(-1)
		e.metricUDPActive.Update(e.udpActive.Load())
		return true
	}
	client := gonet.NewUDPConn(&wq, ep)
	id := r.ID()

	started := e.startTask(func() {
		defer func() {
			e.udpActive.Add(-1)
			e.metricUDPActive.Update(e.udpActive.Load())
		}()
		e.proxyUDP(id, client)
	})
	if !started {
		_ = client.Close()
		e.udpActive.Add(-1)
		e.metricUDPActive.Update(e.udpActive.Load())
	}
	return true
}

func (e *exitNat) proxyUDP(id stack.TransportEndpointID, client net.Conn) {
	defer client.Close()
	if clientIP, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice()); ok {
		if cs := e.enterClientSession(clientIP, true); cs != nil {
			defer cs.udpActive.Add(-1)
		}
	}
	pol := e.policy.Load()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return
	}

	dialer := net.Dialer{
		Timeout: pol.tcpDialTimeout,
		Control: exitNatDialControl(e.l, pol.mark),
	}
	upstream, err := dialer.DialContext(e.ctx, "udp", netip.AddrPortFrom(dstIP.Unmap(), id.LocalPort).String())
	if err != nil {
		return
	}
	defer upstream.Close()

	stopCancel := context.AfterFunc(e.ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancel()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.relayUDPDirection(upstream, client, &lastActive)
		_ = upstream.Close()
		_ = client.Close()
	}()
	e.relayUDPDirection(client, upstream, &lastActive)
	_ = client.Close()
	_ = upstream.Close()
	wg.Wait()
}

func (e *exitNat) relayUDPDirection(dst, src net.Conn, lastActive *atomic.Int64) {
	bufPtr := exitNatUDPBufPool.Get().(*[]byte)
	defer exitNatUDPBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		idle := e.policy.Load().udpIdleTimeout
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			lastActive.Store(time.Now().UnixNano())
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && e.ctx.Err() == nil {
				if time.Since(time.Unix(0, lastActive.Load())) < e.policy.Load().udpIdleTimeout {
					continue
				}
			}
			return
		}
	}
}

func isICMPv4EchoRequest(raw []byte) bool {
	if len(raw) < exitNatIPv4MinHdrLen+exitNatICMPHdrLen || raw[0]>>4 != 4 {
		return false
	}
	if binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 || raw[9] != iputil.IPProtocolICMP {
		return false
	}
	ihl := int(raw[0]&0x0f) << 2
	total := int(binary.BigEndian.Uint16(raw[2:4]))
	if ihl < exitNatIPv4MinHdrLen || total < ihl+exitNatICMPHdrLen || total > len(raw) {
		return false
	}
	return raw[ihl] == 8 && raw[ihl+1] == 0
}

func (e *exitNat) dispatchICMPv4Echo(pol *exitNatPolicy, raw []byte, srcVpnIP, dstIP netip.Addr) {
	if !pol.icmpEnabled || !tryAcquireSlot(&e.icmpInFlight, exitNatMaxICMPActive) {
		return
	}
	req := bytes.Clone(raw)
	started := e.startTask(func() {
		defer e.icmpInFlight.Add(-1)
		e.handleICMPv4Echo(req, srcVpnIP, dstIP)
	})
	if !started {
		e.icmpInFlight.Add(-1)
	}
}

func (e *exitNat) handleICMPv4Echo(req []byte, srcVpnIP, dstIP netip.Addr) {
	ihl := int(req[0]&0x0f) << 2
	total := int(binary.BigEndian.Uint16(req[2:4]))
	msg, err := icmp.ParseMessage(iputil.IPProtocolICMP, req[ihl:total])
	if err != nil {
		return
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		return
	}

	pol := e.policy.Load()
	pc, network, err := e.listenICMPv4(pol.mark)
	if err != nil {
		if l, ok := logging.RateLimited(e.l, e.icmpErrLimiter); ok && l != nil {
			l.Warn("exit_nat failed to open host ICMP socket; dropping echo", "error", err)
		}
		return
	}
	defer pc.Close()
	stopCancel := context.AfterFunc(e.ctx, func() { _ = pc.Close() })
	defer stopCancel()

	wb, err := (&icmp.Message{
		Type: xipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{ID: echo.ID, Seq: echo.Seq, Data: echo.Data},
	}).Marshal(nil)
	if err != nil {
		return
	}
	var dstAddr net.Addr
	if network == "udp4" {
		dstAddr = &net.UDPAddr{IP: dstIP.AsSlice()}
	} else {
		dstAddr = &net.IPAddr{IP: dstIP.AsSlice()}
	}

	timeout := min(pol.tcpDialTimeout, 5*time.Second)
	deadline := time.Now().Add(timeout)
	_ = pc.SetDeadline(deadline)
	if _, err := pc.WriteTo(wb, dstAddr); err != nil {
		return
	}

	replyData, ok := readMatchingICMPv4Reply(pc, network, dstIP, echo.ID, echo.Seq)
	if !ok {
		return
	}
	replyPkt := buildICMPv4EchoReply(req, replyData, uint16(echo.ID), uint16(echo.Seq))
	if replyPkt == nil {
		return
	}
	e.deliverICMPv4Reply(srcVpnIP, replyPkt)
}

func (e *exitNat) listenICMPv4(mark int) (net.PacketConn, string, error) {
	if pc, err := listenICMPv4Datagram(e.l, mark); err == nil {
		return pc, "udp4", nil
	}
	pc, err := listenICMPv4Raw(e.ctx, e.l, mark)
	return pc, "ip4:icmp", err
}

func readMatchingICMPv4Reply(pc net.PacketConn, network string, dstIP netip.Addr, id, seq int) ([]byte, bool) {
	bufPtr := exitNatUDPBufPool.Get().(*[]byte)
	defer exitNatUDPBufPool.Put(bufPtr)
	rb := *bufPtr
	for {
		n, peer, err := pc.ReadFrom(rb)
		if err != nil {
			return nil, false
		}
		if !icmpPeerMatches(peer, dstIP) {
			continue
		}
		rm, err := icmp.ParseMessage(iputil.IPProtocolICMP, rb[:n])
		if err != nil || rm.Type != xipv4.ICMPTypeEchoReply {
			continue
		}
		rep, ok := rm.Body.(*icmp.Echo)
		if !ok || rep.Seq != seq {
			continue
		}
		// Unprivileged udp4 ICMP sockets rewrite the echo ID to the socket port,
		// so only match ID on raw ip4:icmp sockets.
		if network == "ip4:icmp" && rep.ID != id {
			continue
		}
		return bytes.Clone(rep.Data), true
	}
}

func icmpPeerMatches(peer net.Addr, want netip.Addr) bool {
	var ip net.IP
	switch a := peer.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	default:
		return false
	}
	got, ok := netip.AddrFromSlice(ip)
	return ok && got.Unmap() == want.Unmap()
}

func (e *exitNat) deliverICMPv4Reply(srcVpnIP netip.Addr, replyPkt []byte) {
	peerMTU := e.effectiveMTU(e.policy.Load(), srcVpnIP, false)
	if len(replyPkt) <= peerMTU {
		e.sendReplyPacket(srcVpnIP, replyPkt)
		return
	}
	if frags, ok := fragmentIPv4(replyPkt, peerMTU); ok {
		for _, f := range frags {
			e.sendReplyPacket(srcVpnIP, f)
		}
		return
	}
	e.droppedMTU.Add(1)
	e.metricDroppedMTU.Inc(1)
}

// EmitStats refreshes the active connection gauges on the stats emitter loop.
func (e *exitNat) EmitStats() {
	e.metricTCPActive.Update(e.tcpActive.Load())
	e.metricUDPActive.Update(e.udpActive.Load())
}

func (e *exitNat) nowUnix() int64 {
	if e.nowFn != nil {
		return e.nowFn().Unix()
	}
	return time.Now().Unix()
}

func (e *exitNat) isIsolatedClient(ip netip.Addr) bool {
	if e == nil || e.isolatedExit == nil || !ip.IsValid() {
		return false
	}
	return e.isolatedExit.contains(ip)
}

func (e *exitNat) getOrCreateClientStats(ip netip.Addr, isolated bool) *exitNatClientStats {
	return e.touchClientStats(ip, isolated, false, false)
}

func (e *exitNat) enterClientSession(ip netip.Addr, isUDP bool) *exitNatClientStats {
	if e == nil || !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	return e.touchClientStats(ip, e.isIsolatedClient(ip), true, isUDP)
}

func (e *exitNat) touchClientStats(ip netip.Addr, isolated, enterSession, isUDP bool) *exitNatClientStats {
	if e == nil || !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	now := e.nowUnix()

	markActive := func(cs *exitNatClientStats) {
		if isolated && !cs.isolated.Load() {
			cs.isolated.Store(true)
		}
		if cs.lastSeen.Load() != now {
			cs.lastSeen.Store(now)
		}
		if enterSession {
			if isUDP {
				cs.udpActive.Add(1)
			} else {
				cs.tcpActive.Add(1)
			}
		}
	}

	e.clientsMu.RLock()
	cs := e.clients[ip]
	if cs != nil {
		markActive(cs)
		e.clientsMu.RUnlock()
		return cs
	}
	e.clientsMu.RUnlock()

	e.clientsMu.Lock()
	defer e.clientsMu.Unlock()
	if cs = e.clients[ip]; cs != nil {
		markActive(cs)
		return cs
	}

	if len(e.clients) >= maxExitNatClientStats {
		var victimIP netip.Addr
		var victimSeen int64
		found := false
		for k, v := range e.clients {
			if v.tcpActive.Load() != 0 || v.udpActive.Load() != 0 {
				continue
			}
			ls := v.lastSeen.Load()
			if !found || ls < victimSeen || (ls == victimSeen && k.Less(victimIP)) {
				victimIP = k
				victimSeen = ls
				found = true
			}
		}
		if !found {
			return nil
		}
		delete(e.clients, victimIP)
	}

	cs = &exitNatClientStats{ip: ip}
	markActive(cs)
	e.clients[ip] = cs
	return cs
}

func (e *exitNat) snapshotClients() []*exitNatClientStats {
	e.clientsMu.RLock()
	out := make([]*exitNatClientStats, 0, len(e.clients))
	for _, cs := range e.clients {
		out = append(out, cs)
	}
	e.clientsMu.RUnlock()
	return out
}

func (e *exitNat) resolveClientInfo(ip netip.Addr, isolated bool) (name string, isPhone bool, nameVersion int64) {
	if e.resolveClient != nil {
		name, isPhone, nameVersion = e.resolveClient(ip)
	}
	if name == "" {
		name = ip.String()
	}
	if nameVersion < 1 {
		nameVersion = 1
	}
	isPhone = isPhone || isolated
	return name, isPhone, nameVersion
}

// Status returns a point-in-time snapshot for /status.json.
func (e *exitNat) Status() *statusExitNat {
	pol := e.policy.Load()
	snap := e.snapshotClients()

	type clientEntry struct {
		addr netip.Addr
		stat statusExitNatClient
	}
	entries := make([]clientEntry, 0, len(snap))
	for _, cs := range snap {
		rxP := cs.rxPackets.Load()
		txP := cs.txPackets.Load()
		tcpA := cs.tcpActive.Load()
		udpA := cs.udpActive.Load()
		if rxP == 0 && txP == 0 && tcpA == 0 && udpA == 0 {
			continue
		}
		rxB := cs.rxBytes.Load()
		txB := cs.txBytes.Load()
		isolated := cs.isolated.Load()
		name, isPhone, _ := e.resolveClientInfo(cs.ip, isolated || e.isIsolatedClient(cs.ip))
		kind := "node"
		if isPhone {
			kind = "phone"
		}
		entries = append(entries, clientEntry{
			addr: cs.ip,
			stat: statusExitNatClient{
				IP:        cs.ip.String(),
				Name:      name,
				Kind:      kind,
				RxBytes:   rxB,
				TxBytes:   txB,
				RxPackets: rxP,
				TxPackets: txP,
				TCPActive: tcpA,
				UDPActive: udpA,
				LastSeen:  cs.lastSeen.Load(),
			},
		})
	}
	slices.SortFunc(entries, func(a, b clientEntry) int {
		aTotal := a.stat.TxBytes + a.stat.RxBytes
		bTotal := b.stat.TxBytes + b.stat.RxBytes
		if c := cmp.Compare(bTotal, aTotal); c != 0 {
			return c
		}
		return a.addr.Compare(b.addr)
	})
	var clients []statusExitNatClient
	if len(entries) > 0 {
		clients = make([]statusExitNatClient, len(entries))
		for i, ent := range entries {
			clients[i] = ent.stat
		}
	}

	return &statusExitNat{
		Enabled:       true,
		MTU:           e.effectiveMTU(pol, netip.Addr{}, false),
		TCPActive:     e.tcpActive.Load(),
		UDPActive:     e.udpActive.Load(),
		RxPackets:     e.rxPackets.Load(),
		TxPackets:     e.txPackets.Load(),
		RxBytes:       e.rxBytes.Load(),
		TxBytes:       e.txBytes.Load(),
		DroppedDenied: e.droppedDenied.Load(),
		DroppedMTU:    e.droppedMTU.Load(),
		TCPRejected:   e.tcpRejected.Load(),
		TCPDialErrors: e.tcpDialErrors.Load(),
		UDPRejected:   e.udpRejected.Load(),
		Clients:       clients,
	}
}

// Close stops the netstack, tears down all active sessions, and blocks until
// every background goroutine has exited.
func (e *exitNat) Close() error {
	e.closeMu.Lock()
	if e.closing {
		e.closeMu.Unlock()
		return nil
	}
	e.closing = true
	e.closeMu.Unlock()

	e.cancel()
	e.linkEP.Close()
	e.wg.Wait()
	_ = e.stack.RemoveNIC(exitNatNICID)
	e.stack.Destroy()
	return nil
}

func (e *exitNat) startTask(fn func()) bool {
	e.closeMu.RLock()
	if e.closing {
		e.closeMu.RUnlock()
		return false
	}
	e.wg.Add(1)
	e.closeMu.RUnlock()
	go func() {
		defer e.wg.Done()
		fn()
	}()
	return true
}

func tryAcquireSlot(counter *atomic.Int64, limit int) bool {
	for {
		cur := counter.Load()
		if cur >= int64(limit) {
			return false
		}
		if counter.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

type exitNatReplyBuf struct {
	nb  []byte
	out []byte
}

// newExitNatForInterface constructs an exitNat wired to ifce's outbound send
// path and overlay MTU provider, and registers live SIGHUP policy reload.
func newExitNatForInterface(ctx context.Context, l *slog.Logger, c *config.C, ifce *Interface, pol *exitNatPolicy) (*exitNat, error) {
	bufPool := &sync.Pool{
		New: func() any {
			return &exitNatReplyBuf{
				nb:  make([]byte, 12, 12),
				out: make([]byte, mtu),
			}
		},
	}
	mtuProvider, _ := ifce.inside.(overlay.MTUProvider)
	en, err := newExitNat(ctx, exitNatOptions{
		Policy:       pol,
		VpnNetworks:  ifce.myVpnNetworksTable,
		MTUProvider:  mtuProvider,
		FallbackMTU:  c.GetInt("tun.mtu", overlay.DefaultMTU),
		IsolatedExit: ifce.isolatedExit,
		ResolveClient: func(ip netip.Addr) (string, bool, int64) {
			ip = ip.Unmap()
			if ifce.phoneRegistry != nil {
				if name, nameUpdatedAt, ok := ifce.phoneRegistry.DisplayInfoForIP(ip); ok {
					return name, true, max(int64(3), nameUpdatedAt)
				}
			}
			isPhone := ifce.isIsolatedExitAddr(ip)
			if ifce.hostMap != nil {
				if h := ifce.hostMap.QueryVpnAddr(ip); h != nil {
					if hc := h.GetCert(); hc != nil && hc.Certificate != nil {
						if name := trimOriginName(hc.Certificate.Name()); name != "" {
							return name, isPhone, 2
						}
					}
				}
			}
			return ip.String(), isPhone, 1
		},
		Logger: l,
		SendReply: func(dstVpnIP netip.Addr, raw []byte) {
			b := bufPool.Get().(*exitNatReplyBuf)
			ifce.SendMessageToVpnAddr(header.Message, 0, dstVpnIP, raw, b.nb, b.out)
			bufPool.Put(b)
		},
	})
	if err != nil {
		return nil, err
	}
	c.RegisterReloadCallback(en.ReloadConfig)
	l.Info("Userspace exit_nat enabled (intended for personal/selective exit traffic, not 10G transit)",
		"mtu", pol.mtu,
		"mark", pol.mark,
		"maxTCP", pol.maxTCPConns,
		"maxUDP", pol.maxUDPSessions,
		"icmp", pol.icmpEnabled,
	)
	return en, nil
}
