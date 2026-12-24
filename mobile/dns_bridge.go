package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	gvheader "gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	gvipv4 "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	gvtcp "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	gvudp "gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// MobileMeshDNSIP is the local TUN DNS server address exposed to Android VpnService.
	MobileMeshDNSIP = "100.64.250.53"
	// MobileMeshDNSPort is the UDP port intercepted on MobileMeshDNSIP.
	MobileMeshDNSPort = 53

	dnsProbePortMin   = 59000
	dnsProbePortMax   = 59999
	dnsProbePortCount = dnsProbePortMax - dnsProbePortMin + 1

	dnsBridgeMaxConcurrency = 64
	dnsBridgeQueryTimeout   = 5 * time.Second
	dnsBridgePruneInterval  = 15 * time.Second

	defaultMobileDNSDomain  = "mesh"
	defaultMobileDNSMinTTL  = 60 * time.Second
	defaultMobileDNSMaxTTL  = 1 * time.Hour
	defaultMobileDNSHostTTL = 30 * time.Second
	defaultMobileUDPPayload = 512
	maxMobileEDNSUDPPayload = 1232
)

var (
	mobileMeshDNSIP4        = [4]byte{100, 64, 250, 53}
	defaultMobileDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	ipv4BroadcastAddr       = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// dynamicRouteTarget is implemented by *nebula.Control (and test mocks) to
// inject DNS-resolved split routes and query the active default exit.
type dynamicRouteTarget interface {
	UpsertDynamicSplitRoutes(entries []nebula.DynamicSplitRouteEntry) int
	PruneDynamicSplitRoutes(now time.Time) int
	ActiveExitForDNS() (netip.Addr, bool)
}

// probePortTarget is implemented by *nebula.Control (and test mocks) to route
// ephemeral gVisor UDP/TCP probe sockets through a chosen exit node.
type probePortTarget interface {
	SetProbePortExit(port uint16, exitIP netip.Addr)
	ClearProbePortExit(port uint16)
}

type dnsNetSpec struct {
	id          string
	vpnIP       netip.Addr
	vpnIP4      [4]byte
	target      dynamicRouteTarget
	probeCtrl   probePortTarget
	memDev      *memDevice
	exitHealth  func() map[netip.Addr]bool
	upstreams   []string
	domain      string
	minTTL      time.Duration
	maxTTL      time.Duration
	hostTTL     time.Duration
}

type dnsPortSlot struct {
	active     atomic.Bool
	mu         sync.RWMutex
	proto      uint8
	remoteIP4  [4]byte
	remotePort uint16
}

type dnsPortPool struct {
	slots   [dnsProbePortCount]dnsPortSlot
	closed  atomic.Bool
	mu      sync.Mutex
	nextIdx int
}

func (p *dnsPortPool) alloc(proto uint8, remoteIP4 [4]byte, remotePort uint16) (uint16, bool) {
	if p == nil || p.closed.Load() {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := 0; i < dnsProbePortCount; i++ {
		idx := (p.nextIdx + i) % dnsProbePortCount
		slot := &p.slots[idx]
		if !slot.active.Load() {
			slot.mu.Lock()
			slot.proto = proto
			slot.remoteIP4 = remoteIP4
			slot.remotePort = remotePort
			slot.active.Store(true)
			slot.mu.Unlock()
			p.nextIdx = (idx + 1) % dnsProbePortCount
			return uint16(dnsProbePortMin + idx), true
		}
	}
	return 0, false
}

func (p *dnsPortPool) release(port uint16) {
	if p == nil || port < dnsProbePortMin || port > dnsProbePortMax {
		return
	}
	slot := &p.slots[int(port-dnsProbePortMin)]
	slot.mu.Lock()
	slot.active.Store(false)
	slot.proto = 0
	slot.remoteIP4 = [4]byte{}
	slot.remotePort = 0
	slot.mu.Unlock()
}

func (p *dnsPortPool) matches(dstIP4, expectedVPNIP4 [4]byte, proto uint8, srcIP4 [4]byte, srcPort, dstPort uint16) bool {
	if p == nil || dstIP4 != expectedVPNIP4 || dstPort < dnsProbePortMin || dstPort > dnsProbePortMax {
		return false
	}
	slot := &p.slots[int(dstPort-dnsProbePortMin)]
	if !slot.active.Load() {
		return false
	}
	slot.mu.RLock()
	ok := slot.active.Load() && slot.proto == proto && slot.remoteIP4 == srcIP4 && slot.remotePort == srcPort
	slot.mu.RUnlock()
	return ok
}

type dnsNetState struct {
	bridge     *mobileDNSBridge
	id         string
	vpnIP      netip.Addr
	vpnIP4     [4]byte
	target     dynamicRouteTarget
	probeCtrl  probePortTarget
	memDev     *memDevice
	exitHealth func() map[netip.Addr]bool
	resolver   *nebula.MeshDNS

	mu         sync.RWMutex
	domain     string
	upstreams  []string
	hosts      map[string][]netip.Addr
	exitGroups map[string][]netip.Addr
	routes     []nebula.MeshDomainRoute
	minTTL     time.Duration
	maxTTL     time.Duration
	hostTTL    time.Duration
	dynRoutes  map[netip.Prefix]time.Time

	ports      dnsPortPool
	stackMu    sync.RWMutex
	gvStack    *stack.Stack
	gvEp       *channel.Endpoint
	pumpCancel context.CancelFunc
	pumpWG     sync.WaitGroup
}

type mobileDNSBridge struct {
	enabled atomic.Bool
	dnsIP4  [4]byte
	ipID    atomic.Uint32

	nets         []*dnsNetState
	netsByID     map[string]*dnsNetState
	defaultNetFn func() string
	uidNetFn     func(proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) string
	protectFn    func(fd int) bool
	writeToTun   func([]byte)
	nowFn        func() time.Time

	routeUnmatchedViaActiveExit atomic.Bool
	exchangeOverride            func(ctx context.Context, netID string, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error)

	sem       chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	stopCh    chan struct{}
	closeMu   sync.RWMutex
	closed    bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type mobileDNSBridgeOpts struct {
	dnsIP            netip.Addr
	defaultNetFn     func() string
	uidNetFn         func(proto uint8, srcPort uint16, dstIP netip.Addr, dstPort uint16) string
	protectFn        func(fd int) bool
	writeToTun       func([]byte)
	nowFn            func() time.Time
	exchangeOverride func(ctx context.Context, netID string, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error)
}

func newMobileDNSBridge(specs []dnsNetSpec, opts mobileDNSBridgeOpts) (*mobileDNSBridge, error) {
	dnsIP4 := mobileMeshDNSIP4
	if opts.dnsIP.IsValid() && opts.dnsIP.Is4() {
		dnsIP4 = opts.dnsIP.As4()
	}
	nowFn := opts.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &mobileDNSBridge{
		dnsIP4:           dnsIP4,
		nets:             make([]*dnsNetState, 0, len(specs)),
		netsByID:         make(map[string]*dnsNetState, len(specs)),
		defaultNetFn:     opts.defaultNetFn,
		uidNetFn:         opts.uidNetFn,
		protectFn:        opts.protectFn,
		writeToTun:       opts.writeToTun,
		nowFn:            nowFn,
		exchangeOverride: opts.exchangeOverride,
		sem:              make(chan struct{}, dnsBridgeMaxConcurrency),
		ctx:              ctx,
		cancel:           cancel,
		stopCh:           make(chan struct{}),
	}
	b.enabled.Store(true)
	b.routeUnmatchedViaActiveExit.Store(true)

	for _, sp := range specs {
		domain := strings.ToLower(strings.TrimSpace(sp.domain))
		if domain == "" {
			domain = defaultMobileDNSDomain
		}
		upstreams := slices.Clone(sp.upstreams)
		if len(upstreams) == 0 {
			upstreams = slices.Clone(defaultMobileDNSServers)
		}
		minTTL := sp.minTTL
		if minTTL <= 0 {
			minTTL = defaultMobileDNSMinTTL
		}
		maxTTL := sp.maxTTL
		if maxTTL <= 0 {
			maxTTL = defaultMobileDNSMaxTTL
		}
		hostTTL := sp.hostTTL
		if hostTTL <= 0 {
			hostTTL = defaultMobileDNSHostTTL
		}

		ns := &dnsNetState{
			bridge:     b,
			id:         sp.id,
			vpnIP:      sp.vpnIP.Unmap(),
			vpnIP4:     sp.vpnIP4,
			target:     sp.target,
			probeCtrl:  sp.probeCtrl,
			memDev:     sp.memDev,
			exitHealth: sp.exitHealth,
			domain:     domain,
			upstreams:  upstreams,
			minTTL:     minTTL,
			maxTTL:     maxTTL,
			hostTTL:    hostTTL,
			dynRoutes:  make(map[netip.Prefix]time.Time),
		}
		if !ns.vpnIP.IsValid() && ns.vpnIP4 != ([4]byte{}) {
			ns.vpnIP = netip.AddrFrom4(ns.vpnIP4)
		}

		resolver, err := nebula.NewMeshDNS(nebula.MeshDNSConfig{
			Enabled:   false,
			Listen:    "",
			Domain:    domain,
			Upstreams: upstreams,
			MinTTL:    minTTL,
			MaxTTL:    maxTTL,
			HostTTL:   hostTTL,
		}, nebula.MeshDNSOptions{
			RouteUnmatchedViaActiveExit: false,
			UpstreamExchange: func(exCtx context.Context, req *dns.Msg, targetExit netip.Addr, ups []string) (*dns.Msg, error) {
				if h, ok := exCtx.Value(usedExitKey{}).(*usedExitHolder); ok && h != nil {
					h.set(targetExit)
				}
				return ns.exchangeUpstream(exCtx, req, targetExit, ups)
			},
			PickExit: func(group string, candidates []netip.Addr) netip.Addr {
				return ns.pickExit(group, candidates)
			},
			Now: nowFn,
		})
		if err != nil {
			_ = b.Close()
			return nil, fmt.Errorf("init mesh dns for network %q: %w", sp.id, err)
		}
		ns.resolver = resolver
		b.nets = append(b.nets, ns)
		b.netsByID[ns.id] = ns
	}

	b.wg.Add(1)
	go b.pruneLoop()
	return b, nil
}

func (b *mobileDNSBridge) pruneLoop() {
	defer b.wg.Done()
	ticker := time.NewTicker(dnsBridgePruneInterval)
	defer ticker.Stop()

	for {
		select {
		case <-b.stopCh:
			return
		case <-ticker.C:
			now := b.nowFn()
			for _, ns := range b.nets {
				ns.pruneExpired(now)
			}
		}
	}
}

func (b *mobileDNSBridge) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		b.closeMu.Lock()
		b.closed = true
		close(b.stopCh)
		b.closeMu.Unlock()

		b.cancel()
		b.wg.Wait()

		for _, ns := range b.nets {
			ns.closeStack()
			if ns.resolver != nil {
				_ = ns.resolver.Close()
			}
		}
	})
	return nil
}

func (ns *dnsNetState) closeStack() {
	ns.ports.closed.Store(true)
	ns.stackMu.Lock()
	cancel := ns.pumpCancel
	ep := ns.gvEp
	s := ns.gvStack
	ns.pumpCancel = nil
	ns.gvEp = nil
	ns.gvStack = nil
	ns.stackMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ep != nil {
		ep.Close()
	}
	if s != nil {
		s.Close()
		s.Wait()
	}
	ns.pumpWG.Wait()
}

func (ns *dnsNetState) ensureGvisorStack() (*stack.Stack, *channel.Endpoint, error) {
	ns.stackMu.Lock()
	defer ns.stackMu.Unlock()

	if ns.ports.closed.Load() {
		return nil, nil, errors.New("dns bridge is closed")
	}
	if ns.gvStack != nil && ns.gvEp != nil {
		return ns.gvStack, ns.gvEp, nil
	}
	if ns.memDev == nil || !ns.vpnIP.IsValid() || !ns.vpnIP.Is4() {
		return nil, nil, fmt.Errorf("network %q lacks memDevice or IPv4 VPN address for exit DNS", ns.id)
	}

	const nicID = tcpip.NICID(1)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{gvipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{gvtcp.NewProtocol, gvudp.NewProtocol},
	})
	ep := channel.New(gvisorLinkQueueSize, defaultMobileMTU, "")
	if tcErr := s.CreateNIC(nicID, ep); tcErr != nil {
		ep.Close()
		s.Close()
		return nil, nil, fmt.Errorf("dns gvisor create NIC: %s", tcErr)
	}
	vpnAddr := tcpip.AddrFrom4(ns.vpnIP4)
	if tcErr := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          gvipv4.ProtocolNumber,
		AddressWithPrefix: vpnAddr.WithPrefix(),
	}, stack.AddressProperties{}); tcErr != nil {
		ep.Close()
		s.Close()
		return nil, nil, fmt.Errorf("dns gvisor add address: %s", tcErr)
	}
	v4Sub, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{}), tcpip.MaskFrom("\x00\x00\x00\x00"))
	s.SetRouteTable([]tcpip.Route{{Destination: v4Sub, NIC: nicID}})

	pumpCtx, pumpCancel := context.WithCancel(ns.bridge.ctx)
	ns.gvStack = s
	ns.gvEp = ep
	ns.pumpCancel = pumpCancel

	ns.pumpWG.Add(1)
	go func() {
		defer ns.pumpWG.Done()
		for {
			pkt := ep.ReadContext(pumpCtx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := bytes.Clone(v.AsSlice())
			v.Release()
			pkt.DecRef()
			if !injectToNebulaWithBackoff(pumpCtx, ns.memDev, raw) {
				return
			}
		}
	}()

	return s, ep, nil
}

func (b *mobileDNSBridge) maybeInterceptFromNebula(netID string, pkt []byte) bool {
	if b == nil || len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return false
	}
	ns := b.netsByID[netID]
	if ns == nil || ns.ports.closed.Load() {
		return false
	}
	ihl := int(pkt[0]&0x0f) << 2
	if ihl < ipv4MinHeaderLen || len(pkt) < ihl+4 {
		return false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return false
	}
	proto := pkt[9]
	if proto != ipProtoUDP && proto != ipProtoTCP {
		return false
	}
	var srcIP4, dstIP4 [4]byte
	copy(srcIP4[:], pkt[12:16])
	copy(dstIP4[:], pkt[16:20])
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if !ns.ports.matches(dstIP4, ns.vpnIP4, proto, srcIP4, srcPort, dstPort) {
		return false
	}

	ns.stackMu.RLock()
	defer ns.stackMu.RUnlock()
	if ns.ports.closed.Load() || ns.gvEp == nil {
		return false
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(bytes.Clone(pkt)),
	})
	ns.gvEp.InjectInbound(gvheader.IPv4ProtocolNumber, pb)
	pb.DecRef()
	return true
}

func (b *mobileDNSBridge) maybeHandlePacket(pkt []byte) bool {
	if b == nil || !b.enabled.Load() {
		return false
	}
	if len(pkt) < ipv4MinHeaderLen || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) << 2
	if ihl < ipv4MinHeaderLen || len(pkt) < ihl {
		return false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return false
	}
	if pkt[16] != b.dnsIP4[0] || pkt[17] != b.dnsIP4[1] || pkt[18] != b.dnsIP4[2] || pkt[19] != b.dnsIP4[3] {
		return false
	}
	if pkt[9] != ipProtoUDP {
		if totalLen >= ihl+4 && binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) == MobileMeshDNSPort {
			return true
		}
		return false
	}
	if totalLen < ihl+udpHeaderLen {
		return false
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != MobileMeshDNSPort {
		return false
	}
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < udpHeaderLen || ihl+udpLen > totalLen {
		return true
	}

	var srcIP4, dstIP4 [4]byte
	copy(srcIP4[:], pkt[12:16])
	copy(dstIP4[:], pkt[16:20])
	payload := bytes.Clone(pkt[ihl+udpHeaderLen : ihl+udpLen])

	select {
	case b.sem <- struct{}{}:
	default:
		// Concurrency limit reached; drop without stalling the TUN read loop.
		return true
	}

	b.closeMu.RLock()
	if b.closed {
		b.closeMu.RUnlock()
		<-b.sem
		return true
	}
	b.wg.Add(1)
	b.closeMu.RUnlock()

	go func() {
		defer func() {
			<-b.sem
			b.wg.Done()
		}()

		req := new(dns.Msg)
		if err := req.Unpack(payload); err != nil {
			return
		}

		ctx, cancel := context.WithTimeout(b.ctx, dnsBridgeQueryTimeout)
		defer cancel()

		resp := b.resolveQuery(ctx, srcPort, netip.AddrFrom4(dstIP4), dstPort, req)
		if resp == nil {
			return
		}
		maxPayload := maxUDPPayloadSize(req)
		wire, err := packDNSReply(resp, maxPayload)
		if err != nil {
			return
		}

		replyPkt := b.buildUDPIPv4Reply(dstIP4, srcIP4, dstPort, srcPort, wire)
		if len(replyPkt) > 0 && b.writeToTun != nil {
			b.writeToTun(replyPkt)
		}
	}()
	return true
}

func maxUDPPayloadSize(req *dns.Msg) int {
	if req != nil {
		if opt := req.IsEdns0(); opt != nil {
			if sz := int(opt.UDPSize()); sz > defaultMobileUDPPayload {
				if sz > maxMobileEDNSUDPPayload {
					return maxMobileEDNSUDPPayload
				}
				return sz
			}
		}
	}
	return defaultMobileUDPPayload
}

func clampOutboundEDNS(req *dns.Msg) *dns.Msg {
	if req == nil {
		return nil
	}
	cp := req.Copy()
	if opt := cp.IsEdns0(); opt != nil && opt.UDPSize() > maxMobileEDNSUDPPayload {
		opt.SetUDPSize(maxMobileEDNSUDPPayload)
	}
	return cp
}

func packDNSReply(resp *dns.Msg, maxPayload int) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("nil dns response")
	}
	wire, err := resp.Pack()
	if err != nil {
		return nil, err
	}
	if maxPayload > 0 && len(wire) > maxPayload {
		tc := resp.Copy()
		tc.Truncate(maxPayload)
		wire, err = tc.Pack()
		if err != nil {
			return nil, err
		}
		if len(wire) > maxPayload {
			tc.Answer = nil
			tc.Ns = nil
			tc.Extra = nil
			tc.Truncated = true
			wire, err = tc.Pack()
			if err != nil {
				return nil, err
			}
		}
	}
	return wire, nil
}

func (b *mobileDNSBridge) buildUDPIPv4Reply(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := udpHeaderLen + len(payload)
	totalLen := ipv4MinHeaderLen + udpLen
	if totalLen > defaultMobileMTU {
		return nil
	}
	pkt := make([]byte, totalLen)

	ipID := uint16(b.ipID.Add(1))
	pkt[0] = 0x45
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], ipID)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = ipProtoUDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:ipv4MinHeaderLen]))

	l4 := pkt[ipv4MinHeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint16(l4[4:6], uint16(udpLen))
	copy(l4[udpHeaderLen:], payload)
	binary.BigEndian.PutUint16(l4[6:8], udpIPv4Checksum(srcIP, dstIP, l4))
	return pkt
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func udpIPv4Checksum(srcIP, dstIP [4]byte, udpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(ipProtoUDP)
	sum += uint32(len(udpSeg))

	for i := 0; i+1 < len(udpSeg); i += 2 {
		if i == 6 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(udpSeg[i : i+2]))
	}
	if len(udpSeg)%2 == 1 {
		sum += uint32(udpSeg[len(udpSeg)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	csum := ^uint16(sum)
	if csum == 0 {
		return 0xffff
	}
	return csum
}

func (b *mobileDNSBridge) orderedNetworks(srcPort uint16, dstIP netip.Addr, dstPort uint16) []*dnsNetState {
	if len(b.nets) == 0 {
		return nil
	}
	prefID := ""
	if b.uidNetFn != nil {
		prefID = b.uidNetFn(ipProtoUDP, srcPort, dstIP, dstPort)
	}
	if prefID == "" && b.defaultNetFn != nil {
		prefID = b.defaultNetFn()
	}
	if prefID == "" {
		return slices.Clone(b.nets)
	}
	out := make([]*dnsNetState, 0, len(b.nets))
	if pref := b.netsByID[prefID]; pref != nil {
		out = append(out, pref)
	}
	for _, ns := range b.nets {
		if ns.id != prefID {
			out = append(out, ns)
		}
	}
	return out
}

type usedExitKey struct{}

type usedExitHolder struct {
	mu   sync.Mutex
	addr netip.Addr
}

func (h *usedExitHolder) set(ip netip.Addr) {
	h.mu.Lock()
	h.addr = ip.Unmap()
	h.mu.Unlock()
}

func (h *usedExitHolder) get() netip.Addr {
	h.mu.Lock()
	ip := h.addr
	h.mu.Unlock()
	return ip
}

func (b *mobileDNSBridge) resolveQuery(ctx context.Context, srcPort uint16, dstIP netip.Addr, dstPort uint16, req *dns.Msg) *dns.Msg {
	if req == nil {
		return nil
	}
	if len(req.Question) != 1 {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	ordered := b.orderedNetworks(srcPort, dstIP, dstPort)
	if len(ordered) == 0 {
		return mobileServfail(req)
	}

	qname := normalizeDNSQname(req.Question[0].Name)

	// 1. Check internal *.<domain> (e.g., *.mesh) across all active networks so
	// internal names from ANY active network resolve locally with zero leaks.
	var nodataReply *dns.Msg
	var nxdomainReply *dns.Msg
	for _, ns := range ordered {
		if !ns.matchesInternalDomain(qname) {
			continue
		}
		resp := ns.resolver.HandleQuery(ctx, req)
		if resp == nil {
			continue
		}
		if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
			return resp
		}
		if resp.Rcode == dns.RcodeSuccess && nodataReply == nil {
			nodataReply = resp
		} else if nxdomainReply == nil {
			nxdomainReply = resp
		}
	}
	if nodataReply != nil {
		return nodataReply
	}
	if nxdomainReply != nil {
		return nxdomainReply
	}

	// 2. Check domain_routes match across active networks.
	for _, ns := range ordered {
		route, matched := ns.resolver.MatchDomainRoute(qname)
		if !matched {
			continue
		}
		holder := &usedExitHolder{}
		qCtx := context.WithValue(ctx, usedExitKey{}, holder)
		resp := ns.resolver.HandleQuery(qCtx, req)
		if resp != nil && resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
			ns.injectDynamicRoutes(qname, route, holder.get(), resp.Answer)
		}
		return resp
	}

	// 3. Unmatched query: route via active default exit when enabled (zero leaks),
	// or direct via ProtectSocket-protected UDP when default exit is off.
	primary := ordered[0]
	var targetExit netip.Addr
	if b.routeUnmatchedViaActiveExit.Load() && primary.target != nil {
		if activeExit, ok := primary.target.ActiveExitForDNS(); ok && activeExit.IsValid() {
			targetExit = activeExit.Unmap()
		}
	}
	primary.mu.RLock()
	ups := slices.Clone(primary.upstreams)
	primary.mu.RUnlock()

	upstreamResp, err := primary.exchangeUpstream(ctx, req.Copy(), targetExit, ups)
	if err != nil || upstreamResp == nil {
		return mobileServfail(req)
	}
	reply := upstreamResp.Copy()
	reply.Id = req.Id
	return reply
}

func mobileServfail(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = dns.RcodeServerFailure
	resp.RecursionAvailable = true
	return resp
}

func normalizeDNSQname(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	for strings.HasSuffix(s, ".") {
		s = strings.TrimSuffix(s, ".")
	}
	return s
}

func (ns *dnsNetState) matchesInternalDomain(qname string) bool {
	if ns == nil || qname == "" {
		return false
	}
	ns.mu.RLock()
	dom := ns.domain
	ns.mu.RUnlock()
	if dom == "" {
		return false
	}
	return qname == dom || strings.HasSuffix(qname, "."+dom)
}

func (ns *dnsNetState) pickExit(_ string, candidates []netip.Addr) netip.Addr {
	valid := make([]netip.Addr, 0, len(candidates))
	for _, raw := range candidates {
		ip := raw.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip == ns.vpnIP {
			continue
		}
		valid = append(valid, ip)
	}
	if len(valid) == 0 {
		return netip.Addr{}
	}
	var active netip.Addr
	if ns.target != nil {
		if a, ok := ns.target.ActiveExitForDNS(); ok {
			active = a.Unmap()
		}
	}
	var health map[netip.Addr]bool
	if ns.exitHealth != nil {
		health = ns.exitHealth()
	}
	if len(health) > 0 {
		if active.IsValid() && slices.Contains(valid, active) && health[active] {
			return active
		}
		for _, ip := range valid {
			if health[ip] {
				return ip
			}
		}
	}
	if active.IsValid() && slices.Contains(valid, active) {
		return active
	}
	return valid[0]
}

func (ns *dnsNetState) injectDynamicRoutes(qname string, route nebula.MeshDomainRoute, usedExit netip.Addr, answers []dns.RR) {
	if ns == nil || ns.target == nil || len(answers) == 0 {
		return
	}
	direct := strings.EqualFold(route.Action, "direct")
	var targetExit netip.Addr
	if !direct {
		if usedExit.IsValid() {
			targetExit = usedExit.Unmap()
		} else if route.ExitIP.IsValid() {
			targetExit = route.ExitIP.Unmap()
		}
		if !targetExit.IsValid() || targetExit.IsUnspecified() || targetExit == ns.vpnIP {
			return
		}
	}

	ns.mu.RLock()
	minTTL := ns.minTTL
	maxTTL := ns.maxTTL
	protected := ns.collectProtectedIPsLocked(targetExit)
	ns.mu.RUnlock()

	entries := make([]nebula.DynamicSplitRouteEntry, 0, len(answers))
	for _, rr := range answers {
		switch r := rr.(type) {
		case *dns.A:
			ip, ok := netip.AddrFromSlice(r.A.To4())
			if !ok || !ns.isAllowedDynamicIP(ip, direct, targetExit, protected) {
				continue
			}
			pfx := netip.PrefixFrom(ip, 32)
			entries = append(entries, buildMobileDynamicEntry(qname, pfx, r.Hdr.Ttl, direct, targetExit, minTTL, maxTTL))
		case *dns.AAAA:
			ip, ok := netip.AddrFromSlice(r.AAAA.To16())
			if !ok || ip.Is4In6() || !ns.isAllowedDynamicIP(ip, direct, targetExit, protected) {
				continue
			}
			pfx := netip.PrefixFrom(ip, 128)
			entries = append(entries, buildMobileDynamicEntry(qname, pfx, r.Hdr.Ttl, direct, targetExit, minTTL, maxTTL))
		}
	}
	if len(entries) == 0 {
		return
	}
	ns.target.UpsertDynamicSplitRoutes(entries)
	ns.recordDynamicRoutes(entries, ns.bridge.nowFn())
}

func (ns *dnsNetState) collectProtectedIPsLocked(targetExit netip.Addr) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	for _, addrs := range ns.hosts {
		for _, ip := range addrs {
			if ip.IsValid() {
				out[ip.Unmap()] = struct{}{}
			}
		}
	}
	for _, addrs := range ns.exitGroups {
		for _, ip := range addrs {
			if ip.IsValid() {
				out[ip.Unmap()] = struct{}{}
			}
		}
	}
	for _, r := range ns.routes {
		if r.ExitIP.IsValid() {
			out[r.ExitIP.Unmap()] = struct{}{}
		}
	}
	if targetExit.IsValid() {
		out[targetExit.Unmap()] = struct{}{}
	}
	return out
}

func (ns *dnsNetState) isAllowedDynamicIP(ip netip.Addr, direct bool, targetExit netip.Addr, protected map[netip.Addr]struct{}) bool {
	if !ip.IsValid() || ip.Is4In6() {
		return false
	}
	if ip.IsUnspecified() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip == ipv4BroadcastAddr {
		return false
	}
	if ns.vpnIP.IsValid() && ip == ns.vpnIP {
		return false
	}
	if !direct && targetExit.IsValid() && ip == targetExit {
		return false
	}
	if _, ok := protected[ip]; ok {
		return false
	}
	return true
}

func buildMobileDynamicEntry(domain string, pfx netip.Prefix, rawTTL uint32, direct bool, targetExit netip.Addr, minTTL, maxTTL time.Duration) nebula.DynamicSplitRouteEntry {
	ttl := time.Duration(rawTTL) * time.Second
	if minTTL > 0 && ttl < minTTL {
		ttl = minTTL
	}
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	if ttl <= 0 {
		ttl = defaultMobileDNSMinTTL
	}
	route := nebula.ExitSplitRoute{
		CIDR:    pfx,
		Direct:  direct,
		Comment: "mesh_dns:" + domain,
	}
	if !direct {
		route.Via = targetExit
	}
	return nebula.DynamicSplitRouteEntry{
		Prefix: pfx,
		Route:  route,
		TTL:    ttl,
		Domain: domain,
	}
}

func (ns *dnsNetState) recordDynamicRoutes(entries []nebula.DynamicSplitRouteEntry, now time.Time) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for pfx, exp := range ns.dynRoutes {
		if !exp.After(now) {
			delete(ns.dynRoutes, pfx)
		}
	}
	for _, e := range entries {
		exp := now.Add(e.TTL)
		if prev, ok := ns.dynRoutes[e.Prefix]; !ok || exp.After(prev) {
			ns.dynRoutes[e.Prefix] = exp
		}
	}
}

func (ns *dnsNetState) pruneExpired(now time.Time) {
	if ns.target != nil {
		ns.target.PruneDynamicSplitRoutes(now)
	}
	ns.mu.Lock()
	for pfx, exp := range ns.dynRoutes {
		if !exp.After(now) {
			delete(ns.dynRoutes, pfx)
		}
	}
	ns.mu.Unlock()
}

func (ns *dnsNetState) dynamicSplitCount(now time.Time) int {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	cnt := 0
	for pfx, exp := range ns.dynRoutes {
		if !exp.After(now) {
			delete(ns.dynRoutes, pfx)
			continue
		}
		cnt++
	}
	return cnt
}

func (ns *dnsNetState) exchangeUpstream(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
	outReq := clampOutboundEDNS(req)
	if targetExit.IsValid() && ns.vpnIP.IsValid() && targetExit.Unmap() == ns.vpnIP {
		return nil, fmt.Errorf("exit_ip %s matches node own overlay address", targetExit)
	}
	if ns.bridge.exchangeOverride != nil {
		return ns.bridge.exchangeOverride(ctx, ns.id, outReq, targetExit, upstreams)
	}
	if len(upstreams) == 0 {
		return nil, errors.New("no upstream DNS servers configured")
	}
	if targetExit.IsValid() {
		return ns.exchangeViaExitGvisor(ctx, outReq, targetExit, upstreams)
	}
	return ns.exchangeDirectProtected(ctx, outReq, upstreams)
}

func (ns *dnsNetState) exchangeViaExitGvisor(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
	if targetExit.IsValid() && ns.vpnIP.IsValid() && targetExit.Unmap() == ns.vpnIP {
		return nil, fmt.Errorf("exit_ip %s matches node own overlay address", targetExit)
	}
	s, _, err := ns.ensureGvisorStack()
	if err != nil {
		return nil, err
	}
	vpnAddr := tcpip.AddrFrom4(ns.vpnIP4)
	var lastErr error

	for _, upstream := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ap, err := netip.ParseAddrPort(strings.TrimSpace(upstream))
		if err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
			lastErr = fmt.Errorf("invalid IPv4 upstream %q", upstream)
			continue
		}

		resp, err := ns.exchangeSingleGvisorUDP(ctx, s, vpnAddr, targetExit, ap, req)
		if err == nil && resp != nil && resp.Truncated {
			if tcpResp, tcpErr := ns.exchangeSingleGvisorTCP(ctx, s, vpnAddr, targetExit, ap, req); tcpErr == nil && tcpResp != nil {
				return tcpResp, nil
			}
		}
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("exit DNS exchange failed")
	}
	return nil, lastErr
}

func (ns *dnsNetState) exchangeSingleGvisorUDP(
	ctx context.Context,
	s *stack.Stack,
	vpnAddr tcpip.Address,
	targetExit netip.Addr,
	upstream netip.AddrPort,
	req *dns.Msg,
) (*dns.Msg, error) {
	localPort, ok := ns.ports.alloc(ipProtoUDP, upstream.Addr().As4(), upstream.Port())
	if !ok {
		return nil, errors.New("exhausted DNS probe ports")
	}
	if ns.probeCtrl != nil {
		ns.probeCtrl.SetProbePortExit(localPort, targetExit)
	}
	cleanup := func() {
		if ns.probeCtrl != nil {
			ns.probeCtrl.ClearProbePortExit(localPort)
		}
		ns.ports.release(localPort)
	}

	const nicID = tcpip.NICID(1)
	laddr := &tcpip.FullAddress{NIC: nicID, Addr: vpnAddr, Port: localPort}
	raddr := &tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(upstream.Addr().As4()), Port: upstream.Port()}
	conn, err := gonet.DialUDP(s, laddr, raddr, gvipv4.ProtocolNumber)
	if err != nil {
		cleanup()
		return nil, err
	}
	defer func() {
		_ = conn.Close()
		cleanup()
	}()

	return exchangeOnNetConn(ctx, conn, req)
}

func (ns *dnsNetState) exchangeSingleGvisorTCP(
	ctx context.Context,
	s *stack.Stack,
	vpnAddr tcpip.Address,
	targetExit netip.Addr,
	upstream netip.AddrPort,
	req *dns.Msg,
) (*dns.Msg, error) {
	localPort, ok := ns.ports.alloc(ipProtoTCP, upstream.Addr().As4(), upstream.Port())
	if !ok {
		return nil, errors.New("exhausted DNS probe ports")
	}
	if ns.probeCtrl != nil {
		ns.probeCtrl.SetProbePortExit(localPort, targetExit)
	}
	cleanup := func() {
		if ns.probeCtrl != nil {
			ns.probeCtrl.ClearProbePortExit(localPort)
		}
		ns.ports.release(localPort)
	}

	const nicID = tcpip.NICID(1)
	laddr := tcpip.FullAddress{NIC: nicID, Addr: vpnAddr, Port: localPort}
	raddr := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(upstream.Addr().As4()), Port: upstream.Port()}
	conn, err := gonet.DialTCPWithBind(ctx, s, laddr, raddr, gvipv4.ProtocolNumber)
	if err != nil {
		cleanup()
		return nil, err
	}
	defer func() {
		_ = conn.Close()
		cleanup()
	}()

	return exchangeOnNetConn(ctx, conn, req)
}

func (ns *dnsNetState) exchangeDirectProtected(ctx context.Context, req *dns.Msg, upstreams []string) (*dns.Msg, error) {
	protectFn := ns.bridge.protectFn
	dialer := &net.Dialer{
		Timeout: dnsBridgeQueryTimeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			if protectFn == nil {
				return nil
			}
			var controlErr error
			if err := c.Control(func(fd uintptr) {
				if !protectFn(int(fd)) {
					controlErr = errors.New("android VpnService.protect failed for DNS socket")
				}
			}); err != nil {
				return err
			}
			return controlErr
		},
	}

	var lastErr error
	for _, upstream := range upstreams {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ap, err := netip.ParseAddrPort(strings.TrimSpace(upstream))
		if err != nil || !ap.Addr().IsValid() || ap.Addr().IsUnspecified() || ap.Addr().Is4In6() || ap.Port() == 0 {
			lastErr = fmt.Errorf("invalid IP upstream %q", upstream)
			continue
		}
		addrStr := ap.String()
		conn, err := dialer.DialContext(ctx, "udp", addrStr)
		if err != nil {
			lastErr = err
			continue
		}
		resp, exErr := exchangeOnNetConn(ctx, conn, req)
		_ = conn.Close()
		if exErr == nil && resp != nil && resp.Truncated {
			tcpConn, tcpErr := dialer.DialContext(ctx, "tcp", addrStr)
			if tcpErr == nil {
				tcpResp, tcpExErr := exchangeOnNetConn(ctx, tcpConn, req)
				_ = tcpConn.Close()
				if tcpExErr == nil && tcpResp != nil {
					return tcpResp, nil
				}
			}
		}
		if exErr == nil && resp != nil {
			return resp, nil
		}
		lastErr = exErr
	}
	if lastErr == nil {
		lastErr = errors.New("direct DNS exchange failed")
	}
	return nil, lastErr
}

func exchangeOnNetConn(ctx context.Context, conn net.Conn, req *dns.Msg) (*dns.Msg, error) {
	deadline := time.Now().Add(dnsBridgeQueryTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	udpSz := uint16(4096)
	if sz := maxUDPPayloadSize(req); sz > int(udpSz) {
		udpSz = uint16(sz)
	}
	co := &dns.Conn{Conn: conn, UDPSize: udpSz}
	if err := co.WriteMsg(req); err != nil {
		return nil, err
	}
	for {
		resp, err := co.ReadMsg()
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.Id == req.Id {
			return resp, nil
		}
	}
}

// --- MultiNode gomobile-safe exported API ---

// SetMeshDNSEnabled enables or disables the local TUN MeshDNS interceptor at runtime.
func (m *MultiNode) SetMeshDNSEnabled(enabled bool) {
	if m == nil {
		return
	}
	if db := m.dnsBridge.Load(); db != nil {
		db.enabled.Store(enabled)
	}
}

func (m *MultiNode) resolveDNSNetState(networkID string) (*dnsNetState, error) {
	if err := m.ensureRunning(); err != nil {
		return nil, err
	}
	db := m.dnsBridge.Load()
	if db == nil {
		return nil, errors.New("mesh DNS bridge is unavailable")
	}
	id := strings.TrimSpace(networkID)
	if id == "" {
		m.mu.RLock()
		id = m.defaultNetworkID
		m.mu.RUnlock()
		if id == "" && len(m.networks) > 0 {
			id = m.networks[0].id
		}
	}
	ns := db.netsByID[id]
	if ns == nil {
		return nil, fmt.Errorf("unknown network %q", networkID)
	}
	return ns, nil
}

type rawMobileDomainRoute struct {
	Pattern   string `json:"pattern"`
	ExitGroup string `json:"exit_group"`
	ExitIP    string `json:"exit_ip"`
	Action    string `json:"action"`
}

// SetDomainRoutes hot-reloads domain_routes on the specified network (or default
// network if networkID is empty). rulesJSON is a JSON array of
// {pattern, exit_group, exit_ip, action}.
func (m *MultiNode) SetDomainRoutes(networkID string, rulesJSON string) error {
	ns, err := m.resolveDNSNetState(networkID)
	if err != nil {
		return err
	}
	routes, err := parseMobileDomainRoutesJSON(rulesJSON)
	if err != nil {
		return err
	}
	for i, r := range routes {
		if r.ExitIP.IsValid() && ns.vpnIP.IsValid() && r.ExitIP.Unmap() == ns.vpnIP {
			return fmt.Errorf("domain_routes[%d].exit_ip %s matches node own overlay address", i, r.ExitIP)
		}
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if err := ns.resolver.UpdateDomainRoutes(routes); err != nil {
		return err
	}
	ns.routes = slices.Clone(routes)
	return nil
}

func parseMobileDomainRoutesJSON(rulesJSON string) ([]nebula.MeshDomainRoute, error) {
	trimmed := strings.TrimSpace(rulesJSON)
	if trimmed == "" {
		return nil, errors.New("domain routes JSON must not be empty")
	}
	var raw []rawMobileDomainRoute
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid domain routes JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid domain routes JSON: unexpected trailing data")
	}
	if raw == nil {
		return nil, errors.New("domain routes JSON must be an array")
	}

	out := make([]nebula.MeshDomainRoute, 0, len(raw))
	for i, r := range raw {
		var exitIP netip.Addr
		if rawIP := strings.TrimSpace(r.ExitIP); rawIP != "" {
			parsed, err := netip.ParseAddr(rawIP)
			if err != nil {
				return nil, fmt.Errorf("domain_routes[%d].exit_ip %q: %w", i, r.ExitIP, err)
			}
			exitIP = parsed.Unmap()
		}
		out = append(out, nebula.MeshDomainRoute{
			Pattern:   r.Pattern,
			ExitGroup: strings.TrimSpace(r.ExitGroup),
			ExitIP:    exitIP,
			Action:    strings.TrimSpace(r.Action),
		})
	}
	return out, nil
}

// UpdateMeshHosts hot-reloads the *.<domain> host table on the specified network.
// hostsJSON is a JSON map of hostname -> "ip" or ["ip1", "ip2"].
func (m *MultiNode) UpdateMeshHosts(networkID string, hostsJSON string) error {
	ns, err := m.resolveDNSNetState(networkID)
	if err != nil {
		return err
	}
	hosts, err := parseMobileMeshHostsJSON(hostsJSON)
	if err != nil {
		return err
	}
	ns.mu.Lock()
	ns.resolver.UpdateHosts(hosts)
	ns.hosts = cloneAddrMap(hosts)
	ns.mu.Unlock()
	return nil
}

func parseMobileMeshHostsJSON(hostsJSON string) (map[string][]netip.Addr, error) {
	trimmed := strings.TrimSpace(hostsJSON)
	if trimmed == "" {
		return nil, errors.New("hosts JSON must not be empty")
	}
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid hosts JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid hosts JSON: unexpected trailing data")
	}
	if raw == nil {
		return nil, errors.New("hosts JSON must be a JSON object")
	}

	out := make(map[string][]netip.Addr, len(raw))
	for k, v := range raw {
		host := normalizeDNSQname(k)
		if host == "" || strings.ContainsAny(host, "* \t\r\n/:") {
			return nil, fmt.Errorf("invalid host name %q", k)
		}
		var single string
		var list []string
		if err := json.Unmarshal(v, &single); err == nil {
			list = []string{single}
		} else if err := json.Unmarshal(v, &list); err != nil {
			return nil, fmt.Errorf("hosts[%q] must be an IP string or []string", k)
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("hosts[%q] must contain at least one IP address", k)
		}
		addrs := make([]netip.Addr, 0, len(list))
		for i, rawIP := range list {
			ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
			if err != nil || !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
				return nil, fmt.Errorf("hosts[%q][%d] invalid IP %q", k, i, rawIP)
			}
			addrs = append(addrs, ip)
		}
		out[host] = addrs
	}
	return out, nil
}

// UpdateExitGroups hot-reloads named exit groups on the specified network.
// groupsJSON is a JSON map of group -> []string VPN IPs.
func (m *MultiNode) UpdateExitGroups(networkID string, groupsJSON string) error {
	ns, err := m.resolveDNSNetState(networkID)
	if err != nil {
		return err
	}
	groups, err := parseMobileExitGroupsJSON(groupsJSON)
	if err != nil {
		return err
	}
	ns.mu.Lock()
	ns.resolver.UpdateExitGroups(groups)
	ns.exitGroups = cloneAddrMap(groups)
	ns.mu.Unlock()
	return nil
}

func parseMobileExitGroupsJSON(groupsJSON string) (map[string][]netip.Addr, error) {
	trimmed := strings.TrimSpace(groupsJSON)
	if trimmed == "" {
		return nil, errors.New("exit groups JSON must not be empty")
	}
	var raw map[string][]string
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid exit groups JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid exit groups JSON: unexpected trailing data")
	}
	if raw == nil {
		return nil, errors.New("exit groups JSON must be a JSON object")
	}

	out := make(map[string][]netip.Addr, len(raw))
	for k, list := range raw {
		name := strings.TrimSpace(k)
		if name == "" {
			return nil, errors.New("exit group name must not be empty")
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("exit_groups[%q] must contain at least one IP address", name)
		}
		addrs := make([]netip.Addr, 0, len(list))
		for i, rawIP := range list {
			ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
			if err != nil || !ip.IsValid() || ip.IsUnspecified() || ip.Is4In6() {
				return nil, fmt.Errorf("exit_groups[%q][%d] invalid IP %q", name, i, rawIP)
			}
			addrs = append(addrs, ip.Unmap())
		}
		out[name] = addrs
	}
	return out, nil
}

func cloneAddrMap(in map[string][]netip.Addr) map[string][]netip.Addr {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]netip.Addr, len(in))
	for k, v := range in {
		out[k] = slices.Clone(v)
	}
	return out
}

type meshDNSStatusJSON struct {
	Enabled           bool   `json:"enabled"`
	ListenIP          string `json:"listen_ip"`
	Domain            string `json:"domain"`
	HostCount         int    `json:"host_count"`
	RouteCount        int    `json:"route_count"`
	DynamicSplitCount int    `json:"dynamic_split_count"`
}

// GetMeshDNSStatusJSON returns the live MeshDNS status summary for networkID as JSON.
func (m *MultiNode) GetMeshDNSStatusJSON(networkID string) string {
	status := meshDNSStatusJSON{
		ListenIP: MobileMeshDNSIP,
		Domain:   defaultMobileDNSDomain,
	}
	var db *mobileDNSBridge
	if m != nil {
		db = m.dnsBridge.Load()
	}
	if db == nil {
		raw, _ := json.Marshal(status)
		return string(raw)
	}
	status.Enabled = db.enabled.Load()
	ns, err := m.resolveDNSNetState(networkID)
	if err != nil {
		raw, _ := json.Marshal(status)
		return string(raw)
	}

	ns.mu.RLock()
	status.Domain = ns.domain
	status.HostCount = len(ns.hosts)
	status.RouteCount = len(ns.routes)
	ns.mu.RUnlock()
	status.DynamicSplitCount = ns.dynamicSplitCount(m.nowFn())

	raw, _ := json.Marshal(status)
	return string(raw)
}

type meshDNSConfigJSON struct {
	Enabled      bool                   `json:"enabled"`
	ListenIP     string                 `json:"listen_ip"`
	Domain       string                 `json:"domain"`
	Upstreams    []string               `json:"upstreams"`
	Hosts        map[string][]string    `json:"hosts"`
	ExitGroups   map[string][]string    `json:"exit_groups"`
	DomainRoutes []rawMobileDomainRoute `json:"domain_routes"`
}

// GetMeshDNSConfigJSON returns the active MeshDNS configuration for networkID as JSON.
func (m *MultiNode) GetMeshDNSConfigJSON(networkID string) string {
	cfg := meshDNSConfigJSON{
		ListenIP:     MobileMeshDNSIP,
		Domain:       defaultMobileDNSDomain,
		Upstreams:    slices.Clone(defaultMobileDNSServers),
		Hosts:        map[string][]string{},
		ExitGroups:   map[string][]string{},
		DomainRoutes: []rawMobileDomainRoute{},
	}
	var db *mobileDNSBridge
	if m != nil {
		db = m.dnsBridge.Load()
	}
	if db == nil {
		raw, _ := json.Marshal(cfg)
		return string(raw)
	}
	cfg.Enabled = db.enabled.Load()
	ns, err := m.resolveDNSNetState(networkID)
	if err != nil {
		raw, _ := json.Marshal(cfg)
		return string(raw)
	}

	ns.mu.RLock()
	cfg.Domain = ns.domain
	cfg.Upstreams = slices.Clone(ns.upstreams)
	for k, addrs := range ns.hosts {
		s := make([]string, 0, len(addrs))
		for _, ip := range addrs {
			s = append(s, ip.String())
		}
		cfg.Hosts[k] = s
	}
	for k, addrs := range ns.exitGroups {
		s := make([]string, 0, len(addrs))
		for _, ip := range addrs {
			s = append(s, ip.String())
		}
		cfg.ExitGroups[k] = s
	}
	for _, r := range ns.routes {
		item := rawMobileDomainRoute{
			Pattern:   r.Pattern,
			ExitGroup: r.ExitGroup,
			Action:    r.Action,
		}
		if r.ExitIP.IsValid() {
			item.ExitIP = r.ExitIP.String()
		}
		cfg.DomainRoutes = append(cfg.DomainRoutes, item)
	}
	ns.mu.RUnlock()

	raw, _ := json.Marshal(cfg)
	return string(raw)
}
