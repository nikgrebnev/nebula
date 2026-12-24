package nebula

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

func makeMetricsTestUDPIPv4Packet(src, dst netip.Addr, payloadLen int) []byte {
	total := exitNatIPv4MinHdrLen + 8 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	setIPv4HeaderChecksum(pkt[:20])
	binary.BigEndian.PutUint16(pkt[20:22], 51000)
	binary.BigEndian.PutUint16(pkt[22:24], 5353)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+payloadLen))
	return pkt
}

func TestExitNat_AggregateAndPerClientBytesPacketsSessions(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("exit_nat:\n  enabled: true\n  deny_cidrs: []\n"))
	pol, err := parseExitNatPolicy(c)
	require.NoError(t, err)

	// Start local TCP + UDP echo servers.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpLn.Close()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(buf[:n], addr)
		}
	}()

	pn := newTestPeerNet(t, 1400, pol)
	defer pn.close()

	// Exercise real TCP session + check active session gauge per client.
	tcpPort := uint16(tcpLn.Addr().(*net.TCPAddr).Port)
	tcpClient, err := gonet.DialTCP(pn.clientS, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: tcpPort,
	}, 0x0800)
	require.NoError(t, err)

	msg := []byte("hello-exit-nat-tcp")
	_, err = tcpClient.Write(msg)
	require.NoError(t, err)
	reply := make([]byte, len(msg))
	_, err = io.ReadFull(tcpClient, reply)
	require.NoError(t, err)
	assert.Equal(t, msg, reply)

	require.Eventually(t, func() bool {
		st := pn.exitNat.Status()
		return st.TCPActive == 1 && len(st.Clients) == 1 && st.Clients[0].TCPActive == 1
	}, 2*time.Second, 5*time.Millisecond)

	require.NoError(t, tcpClient.Close())
	require.Eventually(t, func() bool {
		st := pn.exitNat.Status()
		return st.TCPActive == 0 && len(st.Clients) == 1 && st.Clients[0].TCPActive == 0
	}, 2*time.Second, 5*time.Millisecond)

	// Exercise real UDP session.
	udpPort := uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
	udpClient, err := gonet.DialUDP(pn.clientS, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
		Port: udpPort,
	}, 0x0800)
	require.NoError(t, err)

	uMsg := []byte("hello-exit-nat-udp")
	_, err = udpClient.Write(uMsg)
	require.NoError(t, err)
	uReply := make([]byte, 64)
	_ = udpClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := udpClient.Read(uReply)
	require.NoError(t, err)
	assert.Equal(t, uMsg, uReply[:n])

	st := pn.exitNat.Status()
	require.Len(t, st.Clients, 1)
	assert.Equal(t, int64(1), st.UDPActive)
	assert.Equal(t, int64(1), st.Clients[0].UDPActive)
	assert.Greater(t, st.RxBytes, int64(0))
	assert.Greater(t, st.TxBytes, int64(0))
	assert.Equal(t, st.RxPackets, st.Clients[0].RxPackets)
	assert.Equal(t, st.TxPackets, st.Clients[0].TxPackets)
	assert.Equal(t, st.RxBytes, st.Clients[0].RxBytes)
	assert.Equal(t, st.TxBytes, st.Clients[0].TxBytes)

	_ = udpClient.Close()
}

func TestExitNat_ClientStatsCapAndEviction(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("exit_nat:\n  enabled: true\n"))
	pol, err := parseExitNatPolicy(c)
	require.NoError(t, err)

	var nowUnix atomic.Int64
	nowUnix.Store(1_700_000_000)
	en, err := newExitNat(t.Context(), exitNatOptions{
		Policy:    pol,
		Logger:    l,
		SendReply: func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer en.Close()
	en.nowFn = func() time.Time { return time.Unix(nowUnix.Load(), 0) }

	dst := netip.MustParseAddr("1.1.1.1")
	pkt := makeMetricsTestUDPIPv4Packet(netip.MustParseAddr("10.50.0.1"), dst, 16)
	pkt[9] = 253 // avoid spawning async proxyUDP goroutines during deterministic eviction test

	// Fill cap with 256 idle clients, oldest is 10.50.0.1 (t=1_700_000_001).
	for i := 1; i <= maxExitNatClientStats; i++ {
		nowUnix.Store(1_700_000_000 + int64(i))
		ip := netip.AddrFrom4([4]byte{10, 50, byte(i >> 8), byte(i)})
		assert.True(t, en.HandleInbound(pkt, ip, dst))
	}
	assert.Len(t, en.snapshotClients(), maxExitNatClientStats)

	// 257th client must evict the oldest idle entry (10.50.0.1).
	nowUnix.Store(1_700_001_000)
	ip257 := netip.MustParseAddr("10.51.0.1")
	assert.True(t, en.HandleInbound(pkt, ip257, dst))

	snap := en.snapshotClients()
	assert.Len(t, snap, maxExitNatClientStats)
	seen := make(map[netip.Addr]bool, len(snap))
	for _, cs := range snap {
		seen[cs.ip] = true
		cs.tcpActive.Store(1) // mark all 256 as having an active session
	}
	assert.False(t, seen[netip.MustParseAddr("10.50.0.1")], "oldest idle entry should be evicted")
	assert.True(t, seen[ip257], "new entry should be inserted")

	// When all 256 entries have active sessions, a new IP is NOT added, but aggregate stats still count.
	prevRxPkts := en.rxPackets.Load()
	prevRxBytes := en.rxBytes.Load()
	ip258 := netip.MustParseAddr("10.51.0.2")
	assert.True(t, en.HandleInbound(pkt, ip258, dst))

	assert.Equal(t, prevRxPkts+1, en.rxPackets.Load())
	assert.Equal(t, prevRxBytes+int64(len(pkt)), en.rxBytes.Load())
	assert.Len(t, en.snapshotClients(), maxExitNatClientStats)
	for _, cs := range en.snapshotClients() {
		assert.NotEqual(t, ip258, cs.ip)
		cs.tcpActive.Store(0)
	}

	// enterClientSession must create/mark a new session active under lock so it is
	// immediately protected from eviction under 256-client saturation.
	for _, cs := range en.snapshotClients() {
		if cs.ip != ip257 {
			cs.tcpActive.Store(1)
		}
	}
	ip259 := netip.MustParseAddr("10.51.0.3")
	cs259 := en.enterClientSession(ip259, true)
	require.NotNil(t, cs259)
	assert.Equal(t, int64(1), cs259.udpActive.Load())
	// With all 256 entries (including cs259) active, another client cannot evict cs259.
	assert.Nil(t, en.enterClientSession(netip.MustParseAddr("10.51.0.4"), false))
	cs259.udpActive.Store(0)
	for _, cs := range en.snapshotClients() {
		cs.tcpActive.Store(0)
	}
}

func TestExitNat_InterfaceResolverAndRenamePromMetrics(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)
	root, rootPriv, subCA, subPriv, pool := makeSubCATestChain(t, now)

	phoneIP := netip.MustParseAddr("10.99.0.174")
	phoneCert, phoneFp := signPhoneLeafCert(t, subCA, subPriv, "phone-174", phoneIP, now.Add(-time.Minute), now.Add(24*time.Hour))
	phoneCC, err := pool.VerifyCertificateChain(now, phoneCert, subCA)
	require.NoError(t, err)

	isoNodeIP := netip.MustParseAddr("10.99.0.175")
	isoCert := signRootLeafCert(t, root, rootPriv, "tablet-175", isoNodeIP, []string{"phones"}, now)
	isoCC, err := pool.VerifyCertificateChain(now, isoCert, nil)
	require.NoError(t, err)

	srvIP := netip.MustParseAddr("10.99.0.20")
	srvCert := signRootLeafCert(t, root, rootPriv, "srv-alpha", srvIP, []string{"servers"}, now)
	srvCC, err := pool.VerifyCertificateChain(now, srvCert, nil)
	require.NoError(t, err)

	unknownIP := netip.MustParseAddr("10.99.0.50")

	hm := NewHostMapFromConfig(l, config.NewC(l))
	hm.Lock()
	hm.Hosts[phoneIP] = &HostInfo{vpnAddrs: []netip.Addr{phoneIP}, ConnectionState: &ConnectionState{peerCert: phoneCC}}
	hm.Hosts[isoNodeIP] = &HostInfo{vpnAddrs: []netip.Addr{isoNodeIP}, ConnectionState: &ConnectionState{peerCert: isoCC}}
	hm.Hosts[srvIP] = &HostInfo{vpnAddrs: []netip.Addr{srvIP}, ConnectionState: &ConnectionState{peerCert: srvCC}}
	hm.Unlock()

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	require.NoError(t, reg.RegisterPhone(PhoneRecord{
		Fingerprint: strings.ToLower(phoneFp),
		Name:        "phone-174",
		IP:          phoneIP.String(),
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Add(24 * time.Hour).Unix(),
	}))

	isoPol := mustIsolatedPolicy(t, "isolated_exit_cidrs:\n  - 10.99.0.128/25\n")

	c := config.NewC(l)
	require.NoError(t, c.LoadString("exit_nat:\n  enabled: true\n  icmp_enabled: false\n"))
	pol, err := parseExitNatPolicy(c)
	require.NoError(t, err)

	ifceClean := &Interface{
		hostMap:       hm,
		phoneRegistry: reg,
		isolatedExit:  isoPol,
		l:             l,
	}
	en, err := newExitNatForInterface(t.Context(), l, c, ifceClean, pol)
	require.NoError(t, err)
	defer en.Close()
	en.sendReply = func(netip.Addr, []byte) {}

	dst := netip.MustParseAddr("1.1.1.1")
	smallPkt := makeMetricsTestUDPIPv4Packet(phoneIP, dst, 10)
	smallPkt[9] = 253
	bigPkt := makeMetricsTestUDPIPv4Packet(srvIP, dst, 200)
	bigPkt[9] = 253
	unkPkt := makeMetricsTestUDPIPv4Packet(unknownIP, dst, 4)
	unkPkt[9] = 253

	// Send unequal traffic so sort order is deterministic: srvIP > phoneIP > isoNodeIP > unknownIP.
	assert.True(t, en.HandleInbound(bigPkt, srvIP, dst))
	assert.True(t, en.HandleInbound(bigPkt, srvIP, dst))
	assert.True(t, en.HandleInboundIsolated(smallPkt, phoneIP, dst))
	assert.True(t, en.HandleInboundIsolated(smallPkt, isoNodeIP, dst))
	assert.True(t, en.HandleInbound(unkPkt, unknownIP, dst))
	// Simulate an outbound packet for phoneIP via sendReplyPacket.
	en.sendReplyPacket(phoneIP, smallPkt)

	st := en.Status()
	assert.Equal(t, int64(5), st.RxPackets)
	assert.Equal(t, int64(1), st.TxPackets)
	assert.Equal(t, int64(len(bigPkt)*2+len(smallPkt)*2+(exitNatIPv4MinHdrLen+8+4)), st.RxBytes)
	assert.Equal(t, int64(len(smallPkt)), st.TxBytes)
	require.Len(t, st.Clients, 4)

	// Verify sorted order by (txBytes + rxBytes) desc, then ip asc.
	assert.Equal(t, srvIP.String(), st.Clients[0].IP)
	assert.Equal(t, "srv-alpha", st.Clients[0].Name)
	assert.Equal(t, "node", st.Clients[0].Kind)

	assert.Equal(t, phoneIP.String(), st.Clients[1].IP)
	assert.Equal(t, "phone-174", st.Clients[1].Name)
	assert.Equal(t, "phone", st.Clients[1].Kind)
	assert.Equal(t, int64(len(smallPkt)), st.Clients[1].RxBytes)
	assert.Equal(t, int64(len(smallPkt)), st.Clients[1].TxBytes)

	assert.Equal(t, isoNodeIP.String(), st.Clients[2].IP)
	assert.Equal(t, "tablet-175", st.Clients[2].Name)
	assert.Equal(t, "phone", st.Clients[2].Kind)

	assert.Equal(t, unknownIP.String(), st.Clients[3].IP)
	assert.Equal(t, unknownIP.String(), st.Clients[3].Name)
	assert.Equal(t, "node", st.Clients[3].Kind)

	// Verify JSON serialization round-trips rxBytes, txBytes, and clients.
	rawJSON, err := json.Marshal(st)
	require.NoError(t, err)
	assert.Contains(t, string(rawJSON), `"rxBytes"`)
	assert.Contains(t, string(rawJSON), `"txBytes"`)
	assert.Contains(t, string(rawJSON), `"clients"`)

	// Scrape via prometheus.NewRegistry() + promhttp.HandlerFor.
	pr := prometheus.NewRegistry()
	pr.MustRegister(newExitNatPromCollector(en, "nebula", "host"))
	handler := promhttp.HandlerFor(pr, promhttp.HandlerOpts{})

	scrape := func() string {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	body1 := scrape()
	for _, metric := range []string{
		"nebula_host_exit_nat_client_rx_bytes_total",
		"nebula_host_exit_nat_client_tx_bytes_total",
		"nebula_host_exit_nat_client_rx_packets_total",
		"nebula_host_exit_nat_client_tx_packets_total",
		"nebula_host_exit_nat_client_tcp_active",
		"nebula_host_exit_nat_client_udp_active",
		"nebula_host_exit_nat_client_info",
	} {
		assert.Contains(t, body1, metric)
	}
	// Verify nameVersion hierarchy: IP fallback (1) < hostMap cert CN (2) < unrenamed phone (3) < renamed phone (ts > 3).
	assert.Contains(t, body1, fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="node",client_name=%q} 1`, unknownIP.String(), unknownIP.String()))
	assert.Contains(t, body1, fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="node",client_name="srv-alpha"} 2`, srvIP.String()))
	assert.Contains(t, body1, fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="phone",client_name="tablet-175"} 2`, isoNodeIP.String()))
	assert.Contains(t, body1, fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="phone",client_name="phone-174"} 3`, phoneIP.String()))

	// Rename phone and verify updated client_name + strictly higher nameVersion (> 3).
	renamed, err := reg.RenamePhone(phoneFp, "Travel Phone")
	require.NoError(t, err)
	require.Greater(t, renamed.NameUpdatedAt, int64(3))

	body2 := scrape()
	assert.Contains(t, body2, fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="phone",client_name="Travel Phone"} `, phoneIP.String()))
	assert.NotContains(t, body2, `client_name="phone-174"`)

	// Parse numeric value of renamed info metric and ensure > 3.
	prefix := fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="phone",client_name="Travel Phone"} `, phoneIP.String())
	idx := strings.Index(body2, prefix)
	require.NotEqual(t, -1, idx)
	rest := body2[idx+len(prefix):]
	lineEnd := strings.IndexByte(rest, '\n')
	if lineEnd >= 0 {
		rest = rest[:lineEnd]
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
	require.NoError(t, err)
	assert.Greater(t, v, 3.0)
	assert.Equal(t, float64(renamed.NameUpdatedAt), v)
}

func TestStatsServer_ExitNatPromCollectorAndSIGHUP(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore, goleak.IgnoreTopFunction("github.com/rcrowley/go-metrics.(*meterArbiter).tick"))

	l := test.NewLogger()
	c := config.NewC(l)
	port := freeTCPPort(t)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
stats:
  type: prometheus
  interval: 20ms
  listen: 127.0.0.1:%s
  path: /metrics
  namespace: nebula
  subsystem: host
exit_nat:
  enabled: true
  icmp_enabled: false
`, port)))

	pol, err := parseExitNatPolicy(c)
	require.NoError(t, err)
	en, err := newExitNat(t.Context(), exitNatOptions{
		Policy:    pol,
		Logger:    l,
		SendReply: func(netip.Addr, []byte) {},
	})
	require.NoError(t, err)
	defer en.Close()

	phoneIP := netip.MustParseAddr("10.88.0.10")
	pkt := makeMetricsTestUDPIPv4Packet(phoneIP, netip.MustParseAddr("1.1.1.1"), 24)
	assert.True(t, en.HandleInboundIsolated(pkt, phoneIP, netip.MustParseAddr("1.1.1.1")))
	en.sendReplyPacket(phoneIP, pkt)

	var s *statsServer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err = newStatsServerFromConfig(ctx, l, c, "test-ver", false, en.EmitStats, func(ns, subsys string) []prometheus.Collector {
		return []prometheus.Collector{newExitNatPromCollector(en, ns, subsys)}
	})
	require.NoError(t, err)
	defer s.Stop()

	go s.Start()
	waitForListening(t, "127.0.0.1:"+port)

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	fetchMetrics := func() string {
		resp, err := client.Get("http://127.0.0.1:" + port + "/metrics")
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(b)
	}

	body := fetchMetrics()
	assert.Contains(t, body, "nebula_host_exit_nat_rx_bytes")
	assert.Contains(t, body, "nebula_host_exit_nat_tx_bytes")
	assert.Contains(t, body, fmt.Sprintf(`nebula_host_exit_nat_client_rx_bytes_total{client_ip=%q,client_kind="phone"} %d`, phoneIP.String(), len(pkt)))
	assert.Contains(t, body, fmt.Sprintf(`nebula_host_exit_nat_client_tx_bytes_total{client_ip=%q,client_kind="phone"} %d`, phoneIP.String(), len(pkt)))

	// Simulate SIGHUP reload with updated interval; rebuilt Prometheus registry must retain the custom collector.
	setStatsConfig(c, map[string]any{
		"type":      "prometheus",
		"interval":  "30ms",
		"listen":    "127.0.0.1:" + port,
		"path":      "/metrics",
		"namespace": "nebula",
		"subsystem": "host",
	})
	require.NoError(t, s.reload(c, false))
	waitForListening(t, "127.0.0.1:"+port)

	bodyAfterReload := fetchMetrics()
	assert.Contains(t, bodyAfterReload, fmt.Sprintf(`nebula_host_exit_nat_client_rx_bytes_total{client_ip=%q,client_kind="phone"} %d`, phoneIP.String(), len(pkt)))
	assert.Contains(t, bodyAfterReload, fmt.Sprintf(`nebula_host_exit_nat_client_info{client_ip=%q,client_kind="phone",client_name=%q} 1`, phoneIP.String(), phoneIP.String()))
}
