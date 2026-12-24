package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockDynamicTarget struct {
	mu          sync.Mutex
	activeExit  netip.Addr
	activeOn    bool
	upserted    []nebula.DynamicSplitRouteEntry
	pruneCalls  int
	probePorts  map[uint16]netip.Addr
	probeEvents []string
}

func newMockDynamicTarget() *mockDynamicTarget {
	return &mockDynamicTarget{
		probePorts: make(map[uint16]netip.Addr),
	}
}

func (t *mockDynamicTarget) UpsertDynamicSplitRoutes(entries []nebula.DynamicSplitRouteEntry) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.upserted = append(t.upserted, entries...)
	return len(entries)
}

func (t *mockDynamicTarget) PruneDynamicSplitRoutes(_ time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneCalls++
	return 0
}

func (t *mockDynamicTarget) ActiveExitForDNS() (netip.Addr, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.activeExit, t.activeOn
}

func (t *mockDynamicTarget) SetProbePortExit(port uint16, exitIP netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probePorts[port] = exitIP
	t.probeEvents = append(t.probeEvents, "set")
}

func (t *mockDynamicTarget) ClearProbePortExit(port uint16) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.probePorts, port)
	t.probeEvents = append(t.probeEvents, "clear")
}

func (t *mockDynamicTarget) snapshotUpserted() []nebula.DynamicSplitRouteEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]nebula.DynamicSplitRouteEntry, len(t.upserted))
	copy(out, t.upserted)
	return out
}

func buildSyntheticDNSUDPPacket(t *testing.T, srcIP, dstIP [4]byte, srcPort, dstPort uint16, qname string, qtype uint16, id uint16) []byte {
	t.Helper()
	msg := new(dns.Msg)
	msg.Id = id
	msg.RecursionDesired = true
	msg.Question = []dns.Question{{Name: dns.Fqdn(qname), Qtype: qtype, Qclass: dns.ClassINET}}
	wire, err := msg.Pack()
	require.NoError(t, err)
	return buildSyntheticIPv4UDPPacket(srcIP, dstIP, srcPort, dstPort, wire)
}

func buildSyntheticIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := udpHeaderLen + len(payload)
	totalLen := ipv4MinHeaderLen + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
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

func verifyIPv4AndUDPChecksums(t *testing.T, pkt []byte) (srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) {
	t.Helper()
	require.GreaterOrEqual(t, len(pkt), ipv4MinHeaderLen+udpHeaderLen)
	require.Equal(t, uint8(4), pkt[0]>>4)
	ihl := int(pkt[0]&0x0f) << 2
	require.Equal(t, ipv4MinHeaderLen, ihl)
	require.Equal(t, uint8(ipProtoUDP), pkt[9])

	var ipSum uint32
	for i := 0; i < ihl; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for ipSum > 0xffff {
		ipSum = (ipSum >> 16) + (ipSum & 0xffff)
	}
	require.Equal(t, uint16(0xffff), uint16(ipSum), "invalid IPv4 header checksum")

	copy(srcIP[:], pkt[12:16])
	copy(dstIP[:], pkt[16:20])

	l4 := pkt[ihl:]
	srcPort = binary.BigEndian.Uint16(l4[0:2])
	dstPort = binary.BigEndian.Uint16(l4[2:4])
	udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
	require.Equal(t, len(l4), udpLen)
	udpCsum := binary.BigEndian.Uint16(l4[6:8])
	require.NotEqual(t, uint16(0), udpCsum, "UDP checksum must be populated")

	var uSum uint32
	uSum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	uSum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	uSum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	uSum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	uSum += uint32(ipProtoUDP)
	uSum += uint32(udpLen)
	for i := 0; i+1 < udpLen; i += 2 {
		uSum += uint32(binary.BigEndian.Uint16(l4[i : i+2]))
	}
	if udpLen%2 == 1 {
		uSum += uint32(l4[udpLen-1]) << 8
	}
	for uSum > 0xffff {
		uSum = (uSum >> 16) + (uSum & 0xffff)
	}
	require.Equal(t, uint16(0xffff), uint16(uSum), "invalid UDP checksum")

	payload = l4[udpHeaderLen:]
	return srcIP, dstIP, srcPort, dstPort, payload
}

func TestMobileDNSBridge_PacketInterceptAndChecksums(t *testing.T) {
	tunReplyCh := make(chan []byte, 8)
	var upstreamCalls atomic.Int32

	bridge, err := newMobileDNSBridge([]dnsNetSpec{{
		id:     "net-a",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
	}}, mobileDNSBridgeOpts{
		writeToTun: func(pkt []byte) {
			tunReplyCh <- pkt
		},
		exchangeOverride: func(_ context.Context, _ string, _ *dns.Msg, _ netip.Addr, _ []string) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			return nil, nil
		},
	})
	require.NoError(t, err)
	defer bridge.Close()

	bridge.netsByID["net-a"].resolver.UpdateHosts(map[string][]netip.Addr{
		"api": {netip.MustParseAddr("10.42.0.10")},
	})

	clientIP := [4]byte{100, 64, 250, 2}
	dnsIP := [4]byte{100, 64, 250, 53}

	// Non-matching packets must be left untouched.
	assert.False(t, bridge.maybeHandlePacket(buildSyntheticDNSUDPPacket(t, clientIP, [4]byte{8, 8, 8, 8}, 41001, 53, "api.mesh", dns.TypeA, 1)))
	assert.False(t, bridge.maybeHandlePacket(buildSyntheticDNSUDPPacket(t, clientIP, dnsIP, 41002, 5353, "api.mesh", dns.TypeA, 2)))
	// Non-UDP to 100.64.250.53:53 (e.g. TCP/53 fallback) must be swallowed cleanly (handled=true, no leak to Nebula).
	tcpPkt := buildTestIPv4L4Packet(ipProtoTCP, clientIP, dnsIP, 41003, 53, 0)
	assert.True(t, bridge.maybeHandlePacket(tcpPkt))
	// Fragmented packets (both non-zero offset and MF=1 at offset 0) must be rejected.
	fragPkt := buildSyntheticDNSUDPPacket(t, clientIP, dnsIP, 41004, 53, "api.mesh", dns.TypeA, 3)
	binary.BigEndian.PutUint16(fragPkt[6:8], 8)
	assert.False(t, bridge.maybeHandlePacket(fragPkt))
	mfPkt := buildSyntheticDNSUDPPacket(t, clientIP, dnsIP, 41005, 53, "api.mesh", dns.TypeA, 4)
	binary.BigEndian.PutUint16(mfPkt[6:8], 0x2000)
	assert.False(t, bridge.maybeHandlePacket(mfPkt))

	// Packet with IPv4 options (IHL=24) targeting 100.64.250.53:53 must still parse and reply cleanly.
	baseQPkt := buildSyntheticDNSUDPPacket(t, clientIP, dnsIP, 42000, 53, "api.mesh", dns.TypeA, 0x1233)
	optPkt := make([]byte, len(baseQPkt)+4)
	copy(optPkt[:20], baseQPkt[:20])
	optPkt[0] = 0x46 // IHL = 6 (24 bytes)
	binary.BigEndian.PutUint16(optPkt[2:4], uint16(len(optPkt)))
	optPkt[20], optPkt[21], optPkt[22], optPkt[23] = 1, 1, 1, 1 // NOP options
	copy(optPkt[24:], baseQPkt[20:])
	require.True(t, bridge.maybeHandlePacket(optPkt))
	select {
	case reply := <-tunReplyCh:
		_, _, _, dstPort, wire := verifyIPv4AndUDPChecksums(t, reply)
		assert.Equal(t, uint16(42000), dstPort)
		resp := new(dns.Msg)
		require.NoError(t, resp.Unpack(wire))
		assert.Equal(t, uint16(0x1233), resp.Id)
		require.Len(t, resp.Answer, 1)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNS reply with IPv4 options")
	}

	// Matching packet to 100.64.250.53:53 -> intercepted & replied with valid checksums.
	qPkt := buildSyntheticDNSUDPPacket(t, clientIP, dnsIP, 42001, 53, "api.mesh", dns.TypeA, 0x1234)
	require.True(t, bridge.maybeHandlePacket(qPkt))

	select {
	case reply := <-tunReplyCh:
		srcIP, dstIP, srcPort, dstPort, wire := verifyIPv4AndUDPChecksums(t, reply)
		assert.Equal(t, dnsIP, srcIP)
		assert.Equal(t, clientIP, dstIP)
		assert.Equal(t, uint16(53), srcPort)
		assert.Equal(t, uint16(42001), dstPort)

		resp := new(dns.Msg)
		require.NoError(t, resp.Unpack(wire))
		assert.Equal(t, uint16(0x1234), resp.Id)
		assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
		require.Len(t, resp.Answer, 1)
		aRec, ok := resp.Answer[0].(*dns.A)
		require.True(t, ok)
		assert.Equal(t, "10.42.0.10", aRec.A.String())
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNS reply packet")
	}

	assert.Equal(t, int32(0), upstreamCalls.Load(), "*.mesh must never call upstream")
}

func TestMobileDNSBridge_MultiNetworkInternalMeshAndNXDOMAIN(t *testing.T) {
	tunReplyCh := make(chan []byte, 16)
	var upstreamCalls atomic.Int32

	bridge, err := newMobileDNSBridge([]dnsNetSpec{
		{id: "net-a", vpnIP: netip.MustParseAddr("10.42.0.2"), vpnIP4: [4]byte{10, 42, 0, 2}},
		{id: "net-b", vpnIP: netip.MustParseAddr("10.43.0.2"), vpnIP4: [4]byte{10, 43, 0, 2}},
	}, mobileDNSBridgeOpts{
		defaultNetFn: func() string { return "net-a" },
		writeToTun:   func(pkt []byte) { tunReplyCh <- pkt },
		exchangeOverride: func(_ context.Context, _ string, _ *dns.Msg, _ netip.Addr, _ []string) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			return nil, nil
		},
	})
	require.NoError(t, err)
	defer bridge.Close()

	m := &MultiNode{
		networks:         []*muxNetwork{{id: "net-a"}, {id: "net-b"}},
		networksByID:     map[string]*muxNetwork{"net-a": {id: "net-a"}, "net-b": {id: "net-b"}},
		defaultNetworkID: "net-a",
		nowFn:            time.Now,
	}
	m.dnsBridge.Store(bridge)

	require.NoError(t, m.UpdateMeshHosts("net-a", `{"api":"10.42.0.10"}`))
	require.NoError(t, m.UpdateMeshHosts("net-b", `{"db":["10.43.0.20","fd00:43::20"]}`))

	sendAndRead := func(qname string, qtype uint16, id uint16) *dns.Msg {
		t.Helper()
		pkt := buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 43000+id, 53, qname, qtype, id)
		require.True(t, bridge.maybeHandlePacket(pkt))
		select {
		case raw := <-tunReplyCh:
			_, _, _, _, wire := verifyIPv4AndUDPChecksums(t, raw)
			msg := new(dns.Msg)
			require.NoError(t, msg.Unpack(wire))
			return msg
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for reply to %s", qname)
			return nil
		}
	}

	// Host on default net-a
	r1 := sendAndRead("api.mesh", dns.TypeA, 1)
	assert.Equal(t, dns.RcodeSuccess, r1.Rcode)
	require.Len(t, r1.Answer, 1)
	assert.Equal(t, "10.42.0.10", r1.Answer[0].(*dns.A).A.String())

	// Host on secondary net-b still resolves across active networks!
	r2 := sendAndRead("db.mesh", dns.TypeA, 2)
	assert.Equal(t, dns.RcodeSuccess, r2.Rcode)
	require.Len(t, r2.Answer, 1)
	assert.Equal(t, "10.43.0.20", r2.Answer[0].(*dns.A).A.String())

	// Unknown *.mesh returns NXDOMAIN with zero upstream leak.
	r3 := sendAndRead("nope.mesh", dns.TypeA, 3)
	assert.Equal(t, dns.RcodeNameError, r3.Rcode)
	assert.Empty(t, r3.Answer)
	assert.Equal(t, int32(0), upstreamCalls.Load())

	// Toggle SetMeshDNSEnabled(false) stops interception; true re-enables.
	m.SetMeshDNSEnabled(false)
	assert.False(t, bridge.maybeHandlePacket(buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 43010, 53, "api.mesh", dns.TypeA, 10)))
	m.SetMeshDNSEnabled(true)
	r4 := sendAndRead("api.mesh", dns.TypeA, 11)
	assert.Equal(t, dns.RcodeSuccess, r4.Rcode)
}

func TestMobileDNSBridge_DomainRoutesHotReloadAndDynamicSplitInjection(t *testing.T) {
	tunReplyCh := make(chan []byte, 16)
	target := newMockDynamicTarget()

	type exCall struct {
		qname      string
		targetExit netip.Addr
	}
	var exMu sync.Mutex
	var exCalls []exCall

	answersByDomain := map[string]string{
		"sub.example.org":    "203.0.113.10",
		"direct.example.net": "203.0.113.20",
		"pinned.example.com": "203.0.113.30",
		"plain.example.info": "203.0.113.40",
	}

	bridge, err := newMobileDNSBridge([]dnsNetSpec{{
		id:     "net-a",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
		target: target,
	}}, mobileDNSBridgeOpts{
		defaultNetFn: func() string { return "net-a" },
		writeToTun:   func(pkt []byte) { tunReplyCh <- pkt },
		exchangeOverride: func(_ context.Context, _ string, req *dns.Msg, targetExit netip.Addr, _ []string) (*dns.Msg, error) {
			qn := normalizeDNSQname(req.Question[0].Name)
			exMu.Lock()
			exCalls = append(exCalls, exCall{qname: qn, targetExit: targetExit})
			exMu.Unlock()

			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Rcode = dns.RcodeSuccess
			if ipStr, ok := answersByDomain[qn]; ok {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
					A:   net.ParseIP(ipStr).To4(),
				})
			}
			return resp, nil
		},
	})
	require.NoError(t, err)
	defer bridge.Close()

	m := &MultiNode{
		networks:         []*muxNetwork{{id: "net-a"}},
		networksByID:     map[string]*muxNetwork{"net-a": {id: "net-a"}},
		defaultNetworkID: "net-a",
		nowFn:            time.Now,
	}
	m.dnsBridge.Store(bridge)

	// Reject unknown exit_group, self exit_ip, and malformed JSON.
	require.Error(t, m.SetDomainRoutes("net-a", `[{"pattern":"*.example.org","exit_group":"missing"}]`))
	require.Error(t, m.SetDomainRoutes("net-a", `[{"pattern":"self.example.org","exit_ip":"10.42.0.2"}]`))
	require.Error(t, m.SetDomainRoutes("net-a", `{bad`))
	require.Error(t, m.UpdateMeshHosts("net-a", `{"bad":"not-an-ip"}`))
	require.Error(t, m.UpdateExitGroups("net-a", `{"eu":[]}`))

	// Hot-reload exit groups & domain routes.
	require.NoError(t, m.UpdateExitGroups("net-a", `{"eu":["10.42.0.50","10.42.0.51"]}`))
	require.NoError(t, m.SetDomainRoutes("net-a", `[
		{"pattern":"*.example.org","exit_group":"eu"},
		{"pattern":"direct.example.net","action":"direct"},
		{"pattern":"pinned.example.com","exit_ip":"10.42.0.60"}
	]`))

	queryAndWait := func(qname string, id uint16) *dns.Msg {
		t.Helper()
		pkt := buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 44000+id, 53, qname, dns.TypeA, id)
		require.True(t, bridge.maybeHandlePacket(pkt))
		select {
		case raw := <-tunReplyCh:
			_, _, _, _, wire := verifyIPv4AndUDPChecksums(t, raw)
			msg := new(dns.Msg)
			require.NoError(t, msg.Unpack(wire))
			return msg
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for reply to %s", qname)
			return nil
		}
	}

	// 1. exit_group route -> targetExit 10.42.0.50 & dynamic split route Via 10.42.0.50.
	r1 := queryAndWait("sub.example.org", 1)
	require.Len(t, r1.Answer, 1)
	assert.Equal(t, "203.0.113.10", r1.Answer[0].(*dns.A).A.String())

	// 2. action=direct -> zero targetExit & dynamic split route Direct=true.
	r2 := queryAndWait("direct.example.net", 2)
	require.Len(t, r2.Answer, 1)
	assert.Equal(t, "203.0.113.20", r2.Answer[0].(*dns.A).A.String())

	// 3. exit_ip -> targetExit 10.42.0.60 & dynamic split route Via 10.42.0.60.
	r3 := queryAndWait("pinned.example.com", 3)
	require.Len(t, r3.Answer, 1)
	assert.Equal(t, "203.0.113.30", r3.Answer[0].(*dns.A).A.String())

	// 4. Unmatched with active default exit -> routed through active exit 10.42.0.99 (zero leak).
	target.mu.Lock()
	target.activeExit = netip.MustParseAddr("10.42.0.99")
	target.activeOn = true
	target.mu.Unlock()
	r4 := queryAndWait("plain.example.info", 4)
	require.Len(t, r4.Answer, 1)

	// 5. Unmatched with default exit disabled -> direct (zero targetExit).
	target.mu.Lock()
	target.activeOn = false
	target.mu.Unlock()
	r5 := queryAndWait("plain.example.info", 5)
	require.Len(t, r5.Answer, 1)

	exMu.Lock()
	require.Len(t, exCalls, 5)
	assert.Equal(t, exCall{"sub.example.org", netip.MustParseAddr("10.42.0.50")}, exCalls[0])
	assert.Equal(t, exCall{"direct.example.net", netip.Addr{}}, exCalls[1])
	assert.Equal(t, exCall{"pinned.example.com", netip.MustParseAddr("10.42.0.60")}, exCalls[2])
	assert.Equal(t, exCall{"plain.example.info", netip.MustParseAddr("10.42.0.99")}, exCalls[3])
	assert.Equal(t, exCall{"plain.example.info", netip.Addr{}}, exCalls[4])
	exMu.Unlock()

	upserted := target.snapshotUpserted()
	require.Len(t, upserted, 3)
	assert.Equal(t, netip.MustParsePrefix("203.0.113.10/32"), upserted[0].Prefix)
	assert.False(t, upserted[0].Route.Direct)
	assert.Equal(t, netip.MustParseAddr("10.42.0.50"), upserted[0].Route.Via)

	assert.Equal(t, netip.MustParsePrefix("203.0.113.20/32"), upserted[1].Prefix)
	assert.True(t, upserted[1].Route.Direct)
	assert.False(t, upserted[1].Route.Via.IsValid())

	assert.Equal(t, netip.MustParsePrefix("203.0.113.30/32"), upserted[2].Prefix)
	assert.False(t, upserted[2].Route.Direct)
	assert.Equal(t, netip.MustParseAddr("10.42.0.60"), upserted[2].Route.Via)

	var st meshDNSStatusJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetMeshDNSStatusJSON("")), &st))
	assert.True(t, st.Enabled)
	assert.Equal(t, MobileMeshDNSIP, st.ListenIP)
	assert.Equal(t, "mesh", st.Domain)
	assert.Equal(t, 0, st.HostCount)
	assert.Equal(t, 3, st.RouteCount)
	assert.Equal(t, 3, st.DynamicSplitCount)

	var cfgJSON meshDNSConfigJSON
	require.NoError(t, json.Unmarshal([]byte(m.GetMeshDNSConfigJSON("net-a")), &cfgJSON))
	assert.Len(t, cfgJSON.DomainRoutes, 3)
	assert.Equal(t, []string{"10.42.0.50", "10.42.0.51"}, cfgJSON.ExitGroups["eu"])
}

func TestMobileDNSBridge_DirectProtectSocketAndGvisorExitExchange(t *testing.T) {
	// 1. Direct ProtectSocket UDP exchange against a real loopback miekg/dns server.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()

	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			resp.Rcode = dns.RcodeSuccess
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 90},
				A:   net.ParseIP("198.51.100.42").To4(),
			})
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	<-started

	var protectFDs []int
	var protectMu sync.Mutex
	tunReplyCh := make(chan []byte, 8)
	target := newMockDynamicTarget()
	memDev := newMemDevice([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}, nil)
	defer memDev.Close()

	bridge, err := newMobileDNSBridge([]dnsNetSpec{{
		id:        "net-a",
		vpnIP:     netip.MustParseAddr("10.42.0.2"),
		vpnIP4:    [4]byte{10, 42, 0, 2},
		target:    target,
		probeCtrl: target,
		memDev:    memDev,
		upstreams: []string{pc.LocalAddr().String()},
	}}, mobileDNSBridgeOpts{
		defaultNetFn: func() string { return "net-a" },
		protectFn: func(fd int) bool {
			protectMu.Lock()
			protectFDs = append(protectFDs, fd)
			protectMu.Unlock()
			return fd > 0
		},
		writeToTun: func(pkt []byte) { tunReplyCh <- pkt },
	})
	require.NoError(t, err)
	defer bridge.Close()

	require.NoError(t, bridge.netsByID["net-a"].resolver.UpdateDomainRoutes([]nebula.MeshDomainRoute{
		{Pattern: "direct.example.org", Action: "direct"},
		{Pattern: "viaexit.example.org", ExitIP: netip.MustParseAddr("10.42.0.50")},
	}))

	// Direct query uses ProtectSocket-protected UDP socket.
	directPkt := buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 45001, 53, "direct.example.org", dns.TypeA, 0x2222)
	require.True(t, bridge.maybeHandlePacket(directPkt))

	select {
	case raw := <-tunReplyCh:
		_, _, _, _, wire := verifyIPv4AndUDPChecksums(t, raw)
		msg := new(dns.Msg)
		require.NoError(t, msg.Unpack(wire))
		require.Len(t, msg.Answer, 1)
		assert.Equal(t, "198.51.100.42", msg.Answer[0].(*dns.A).A.String())
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for direct ProtectSocket DNS reply")
	}
	protectMu.Lock()
	require.NotEmpty(t, protectFDs)
	assert.Greater(t, protectFDs[0], 0)
	protectMu.Unlock()

	// 2. Exit-routed query uses gVisor UDP + SetProbePortExit(59000..59999) + memDevice!
	// Use a public TEST-NET-2 upstream IP (198.51.100.53:53) so gVisor does not drop loopback source packets as martians.
	require.NoError(t, bridge.netsByID["net-a"].resolver.ReloadConfig(nebula.MeshDNSConfig{
		Domain:    "mesh",
		Upstreams: []string{"198.51.100.53:53"},
		DomainRoutes: []nebula.MeshDomainRoute{
			{Pattern: "viaexit.example.org", ExitIP: netip.MustParseAddr("10.42.0.50")},
		},
	}))
	exitPkt := buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 45002, 53, "viaexit.example.org", dns.TypeA, 0x3333)
	require.True(t, bridge.maybeHandlePacket(exitPkt))

	// Read outbound UDP DNS packet emitted by gVisor into memDev.
	outBuf := make([]byte, 4096)
	n, err := memDev.Read(outBuf)
	require.NoError(t, err)
	outPkt := outBuf[:n]
	srcIP, dstIP, srcPort, dstPort, qWire := verifyIPv4AndUDPChecksums(t, outPkt)
	assert.Equal(t, [4]byte{10, 42, 0, 2}, srcIP)
	assert.Equal(t, [4]byte{198, 51, 100, 53}, dstIP)
	assert.GreaterOrEqual(t, int(srcPort), dnsProbePortMin)
	assert.LessOrEqual(t, int(srcPort), dnsProbePortMax)
	assert.Equal(t, uint16(53), dstPort)

	// Verify SetProbePortExit is active on localPort -> 10.42.0.50 right now.
	target.mu.Lock()
	assert.Equal(t, netip.MustParseAddr("10.42.0.50"), target.probePorts[srcPort])
	target.mu.Unlock()

	// Inject DNS answer packet back from Nebula into bridge.maybeInterceptFromNebula.
	qMsg := new(dns.Msg)
	require.NoError(t, qMsg.Unpack(qWire))
	aMsg := new(dns.Msg)
	aMsg.SetReply(qMsg)
	aMsg.Rcode = dns.RcodeSuccess
	aMsg.Answer = append(aMsg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: qMsg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
		A:   net.ParseIP("198.51.100.77").To4(),
	})
	aWire, err := aMsg.Pack()
	require.NoError(t, err)

	inPkt := buildSyntheticIPv4UDPPacket(dstIP, srcIP, dstPort, srcPort, aWire)
	assert.True(t, bridge.maybeInterceptFromNebula("net-a", inPkt))

	select {
	case raw := <-tunReplyCh:
		_, _, _, _, wire := verifyIPv4AndUDPChecksums(t, raw)
		msg := new(dns.Msg)
		require.NoError(t, msg.Unpack(wire))
		assert.Equal(t, uint16(0x3333), msg.Id)
		require.Len(t, msg.Answer, 1)
		assert.Equal(t, "198.51.100.77", msg.Answer[0].(*dns.A).A.String())
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for gVisor exit-routed DNS reply")
	}

	// Verify probe port override was cleared after exchange completed.
	require.Eventually(t, func() bool {
		target.mu.Lock()
		defer target.mu.Unlock()
		_, exists := target.probePorts[srcPort]
		return !exists
	}, time.Second, 10*time.Millisecond)
}

func TestMobileDNSBridge_ConcurrentBurstAndClose(t *testing.T) {
	const burst = 32
	tunReplyCh := make(chan []byte, burst)
	target := newMockDynamicTarget()

	bridge, err := newMobileDNSBridge([]dnsNetSpec{{
		id:     "net-a",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
		target: target,
	}}, mobileDNSBridgeOpts{
		defaultNetFn: func() string { return "net-a" },
		writeToTun:   func(pkt []byte) { tunReplyCh <- pkt },
		exchangeOverride: func(_ context.Context, _ string, req *dns.Msg, _ netip.Addr, _ []string) (*dns.Msg, error) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Rcode = dns.RcodeSuccess
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.88").To4(),
			})
			return resp, nil
		},
	})
	require.NoError(t, err)

	m := &MultiNode{
		networks:         []*muxNetwork{{id: "net-a"}},
		networksByID:     map[string]*muxNetwork{"net-a": {id: "net-a"}},
		defaultNetworkID: "net-a",
		nowFn:            time.Now,
	}
	m.dnsBridge.Store(bridge)
	require.NoError(t, m.UpdateMeshHosts("net-a", `{"svc":"10.42.0.15"}`))
	require.NoError(t, m.UpdateExitGroups("net-a", `{"fast":["10.42.0.50"]}`))
	require.NoError(t, m.SetDomainRoutes("net-a", `[{"pattern":"*.example.org","exit_group":"fast"}]`))

	var wg sync.WaitGroup
	wg.Add(burst)
	for i := 0; i < burst; i++ {
		i := i
		go func() {
			defer wg.Done()
			qname := "svc.mesh"
			if i%2 == 1 {
				qname = "app.example.org"
			}
			pkt := buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, uint16(46000+i), 53, qname, dns.TypeA, uint16(100+i))
			assert.True(t, bridge.maybeHandlePacket(pkt))
		}()
	}
	wg.Wait()

	seenPorts := make(map[uint16]bool, burst)
	for i := 0; i < burst; i++ {
		select {
		case raw := <-tunReplyCh:
			_, _, _, dstPort, wire := verifyIPv4AndUDPChecksums(t, raw)
			msg := new(dns.Msg)
			require.NoError(t, msg.Unpack(wire))
			assert.Equal(t, dns.RcodeSuccess, msg.Rcode)
			require.Len(t, msg.Answer, 1)
			seenPorts[dstPort] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for burst reply %d/%d", i+1, burst)
		}
	}
	assert.Len(t, seenPorts, burst)

	require.NoError(t, bridge.Close())
	require.NoError(t, bridge.Close())
}

func TestMobileDNSBridge_FiveTupleInterceptFiltering(t *testing.T) {
	memDev := newMemDevice([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}, nil)
	defer memDev.Close()

	bridge, err := newMobileDNSBridge([]dnsNetSpec{{
		id:     "net-a",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
		memDev: memDev,
	}}, mobileDNSBridgeOpts{})
	require.NoError(t, err)
	defer bridge.Close()

	ns := bridge.netsByID["net-a"]
	_, _, err = ns.ensureGvisorStack()
	require.NoError(t, err)

	upstreamIP := [4]byte{198, 51, 100, 53}
	port, ok := ns.ports.alloc(ipProtoUDP, upstreamIP, 53)
	require.True(t, ok)
	defer ns.ports.release(port)

	// Unrelated remote IP, remote port, protocol, dst IP, and MF=1 fragment must all be ignored.
	assert.False(t, bridge.maybeInterceptFromNebula("net-a", buildSyntheticIPv4UDPPacket([4]byte{198, 51, 100, 99}, ns.vpnIP4, 53, port, []byte("x"))))
	assert.False(t, bridge.maybeInterceptFromNebula("net-a", buildSyntheticIPv4UDPPacket(upstreamIP, ns.vpnIP4, 5353, port, []byte("x"))))
	assert.False(t, bridge.maybeInterceptFromNebula("net-a", buildSyntheticIPv4UDPPacket(upstreamIP, [4]byte{10, 42, 0, 99}, 53, port, []byte("x"))))
	assert.False(t, bridge.maybeInterceptFromNebula("net-a", buildTestIPv4L4Packet(ipProtoTCP, upstreamIP, ns.vpnIP4, 53, port, 0)))

	mfPkt := buildSyntheticIPv4UDPPacket(upstreamIP, ns.vpnIP4, 53, port, []byte("x"))
	binary.BigEndian.PutUint16(mfPkt[6:8], 0x2000)
	assert.False(t, bridge.maybeInterceptFromNebula("net-a", mfPkt))

	// Exact 5-tuple matches.
	assert.True(t, bridge.maybeInterceptFromNebula("net-a", buildSyntheticIPv4UDPPacket(upstreamIP, ns.vpnIP4, 53, port, []byte("ok"))))
}

func TestMobileDNSBridge_EDNS0SizeCapTruncationAndProtectFalse(t *testing.T) {
	// 1. EDNS0 > 512 bytes (within 1232 cap) passes full answer through;
	//    EDNS0 > 1232 bytes clamps outbound OPT to 1232 and truncates reply to fit TUN MTU.
	tunReplyCh := make(chan []byte, 8)
	var observedEDNSSize uint16

	bridge, err := newMobileDNSBridge([]dnsNetSpec{{
		id:     "net-a",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
	}}, mobileDNSBridgeOpts{
		defaultNetFn: func() string { return "net-a" },
		writeToTun:   func(pkt []byte) { tunReplyCh <- pkt },
		exchangeOverride: func(_ context.Context, _ string, req *dns.Msg, _ netip.Addr, _ []string) (*dns.Msg, error) {
			if opt := req.IsEdns0(); opt != nil {
				observedEDNSSize = opt.UDPSize()
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.SetEdns0(maxMobileEDNSUDPPayload, false)
			resp.Rcode = dns.RcodeSuccess
			count := 20 // ~900 bytes (fits 1232, > 512)
			if req.Question[0].Name == "huge.example.org." {
				count = 100 // > 1232 bytes even compressed -> must truncate cleanly
			}
			for i := 0; i < count; i++ {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(203, 0, 113, byte(10+i)),
				})
			}
			return resp, nil
		},
	})
	require.NoError(t, err)
	defer bridge.Close()

	sendEDNS := func(qname string, udpSize uint16, id uint16) ([]byte, *dns.Msg) {
		t.Helper()
		q := new(dns.Msg)
		q.Id = id
		q.RecursionDesired = true
		q.Question = []dns.Question{{Name: dns.Fqdn(qname), Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		q.SetEdns0(udpSize, false)
		wire, err := q.Pack()
		require.NoError(t, err)
		pkt := buildSyntheticIPv4UDPPacket([4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 47000+id, 53, wire)
		require.True(t, bridge.maybeHandlePacket(pkt))

		select {
		case raw := <-tunReplyCh:
			_, _, _, _, rWire := verifyIPv4AndUDPChecksums(t, raw)
			resp := new(dns.Msg)
			require.NoError(t, resp.Unpack(rWire))
			return raw, resp
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for EDNS reply to %s", qname)
			return nil, nil
		}
	}

	rawMed, respMed := sendEDNS("med.example.org", 4096, 1)
	assert.LessOrEqual(t, observedEDNSSize, uint16(maxMobileEDNSUDPPayload))
	assert.False(t, respMed.Truncated)
	assert.Len(t, respMed.Answer, 20)
	assert.Greater(t, len(rawMed), 512)
	assert.LessOrEqual(t, len(rawMed), defaultMobileMTU)

	rawHuge, respHuge := sendEDNS("huge.example.org", 4096, 2)
	assert.True(t, respHuge.Truncated)
	assert.NotNil(t, respHuge.IsEdns0(), "OPT record must be preserved on truncation")
	assert.LessOrEqual(t, len(rawHuge), defaultMobileMTU)

	// 2. ProtectSocket returning false fails direct exchange cleanly (returns SERVFAIL, no unprotected leak).
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()

	tunFailCh := make(chan []byte, 4)
	bridgeFail, err := newMobileDNSBridge([]dnsNetSpec{{
		id:        "net-a",
		vpnIP:     netip.MustParseAddr("10.42.0.2"),
		vpnIP4:    [4]byte{10, 42, 0, 2},
		upstreams: []string{pc.LocalAddr().String()},
	}}, mobileDNSBridgeOpts{
		defaultNetFn: func() string { return "net-a" },
		protectFn:    func(int) bool { return false },
		writeToTun:   func(pkt []byte) { tunFailCh <- pkt },
	})
	require.NoError(t, err)
	defer bridgeFail.Close()

	failPkt := buildSyntheticDNSUDPPacket(t, [4]byte{100, 64, 250, 2}, mobileMeshDNSIP4, 47100, 53, "fail.example.org", dns.TypeA, 9)
	require.True(t, bridgeFail.maybeHandlePacket(failPkt))
	select {
	case raw := <-tunFailCh:
		_, _, _, _, rWire := verifyIPv4AndUDPChecksums(t, raw)
		resp := new(dns.Msg)
		require.NoError(t, resp.Unpack(rWire))
		assert.Equal(t, dns.RcodeServerFailure, resp.Rcode)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for SERVFAIL when ProtectSocket returns false")
	}
}
