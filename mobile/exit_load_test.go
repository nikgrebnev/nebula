package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type captureDispatcher struct {
	mu      sync.Mutex
	packets [][]byte
}

func (d *captureDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	v := pkt.ToView()
	defer v.Release()
	d.mu.Lock()
	d.packets = append(d.packets, append([]byte(nil), v.AsSlice()...))
	d.mu.Unlock()
}

func (d *captureDispatcher) DeliverLinkPacket(_ tcpip.NetworkProtocolNumber, _ *stack.PacketBuffer) {}

func (d *captureDispatcher) popAll() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.packets
	d.packets = nil
	return out
}

func buildTestIPv4L4Packet(proto uint8, srcIP, dstIP [4]byte, srcPort, dstPort uint16, fragOff uint16) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	binary.BigEndian.PutUint16(pkt[6:8], fragOff)
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	return pkt
}

func TestExitLoadTestConfigParsingAndClamping(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := parseExitLoadTestConfig(nil)
		require.NoError(t, err)
		assert.Equal(t, defaultLoadTestBytes, cfg.Bytes)
		assert.Equal(t, 0, cfg.DurationSec)
		assert.Equal(t, defaultLoadTestConcurrency, cfg.Concurrency)
		assert.True(t, cfg.wantCheckIP())
		assert.Equal(t, defaultLoadTestTimeoutSec, cfg.TimeoutSec)
		assert.Equal(t, "https://speed.cloudflare.com/__down?bytes=1048576", cfg.DownloadURL)
	})

	t.Run("clamping and check_ip explicit false", func(t *testing.T) {
		raw := []byte(`{
			"network_id": "  net-a ",
			"exits": ["10.0.0.1"],
			"bytes": 100,
			"duration_sec": 999,
			"concurrency": 20,
			"check_ip": false,
			"timeout_sec": 1,
			"download_url": "https://example.test/down?size=%d"
		}`)
		cfg, err := parseExitLoadTestConfig(raw)
		require.NoError(t, err)
		assert.Equal(t, "net-a", cfg.NetworkID)
		assert.Equal(t, minLoadTestBytes, cfg.Bytes)
		assert.Equal(t, maxLoadTestDurationSec, cfg.DurationSec)
		assert.Equal(t, maxLoadTestConcurrency, cfg.Concurrency)
		assert.False(t, cfg.wantCheckIP())
		assert.Equal(t, minLoadTestTimeoutSec, cfg.TimeoutSec)
		assert.Equal(t, "https://example.test/down?size=65536", cfg.DownloadURL)
	})

	t.Run("upper clamps", func(t *testing.T) {
		raw := []byte(`{"bytes":999999999,"duration_sec":-5,"concurrency":0,"timeout_sec":500}`)
		cfg, err := parseExitLoadTestConfig(raw)
		require.NoError(t, err)
		assert.Equal(t, maxLoadTestBytes, cfg.Bytes)
		assert.Equal(t, 0, cfg.DurationSec)
		assert.Equal(t, 1, cfg.Concurrency)
		assert.Equal(t, maxLoadTestTimeoutSec, cfg.TimeoutSec)
	})

	t.Run("rejects unknown fields and invalid download_url", func(t *testing.T) {
		_, err := parseExitLoadTestConfig([]byte(`{"unknown":1}`))
		require.Error(t, err)

		_, err = parseExitLoadTestConfig([]byte(`{"download_url":"ftp://example.test/file"}`))
		require.Error(t, err)
	})
}

func TestProbeInterceptorFilteringAndPortAllocation(t *testing.T) {
	ep := channel.New(16, defaultMobileMTU, "")
	defer ep.Close()
	disp := &captureDispatcher{}
	ep.Attach(disp)
	hook := newProbeInterceptor(ep)

	tunIP := netip.MustParseAddr("100.64.250.2")
	mn := &muxNetwork{
		id:     "net1",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
	}
	mn.probeHook.Store(hook)

	m := &MultiNode{
		tunIP:   tunIP,
		tunIP4:  tunIP.As4(),
		toTunCh: make(chan []byte, 16),
		stopCh:  make(chan struct{}),
	}

	// Register TCP port 58010 and UDP port 58011.
	hook.activePorts[58010-probePortMin].Store(true)
	hook.activePorts[58011-probePortMin].Store(true)

	// 1. Registered TCP probe port -> intercepted to gVisor, NOT sent to TUN.
	tcpProbe := buildTestIPv4L4Packet(ipProtoTCP, [4]byte{1, 1, 1, 1}, mn.vpnIP4, 443, 58010, 0)
	m.onFromNebulaNet(mn, tcpProbe)
	assert.Empty(t, m.toTunCh)
	assert.Len(t, disp.popAll(), 1)

	// 2. Registered UDP probe port -> intercepted to gVisor, NOT sent to TUN.
	udpProbe := buildTestIPv4L4Packet(ipProtoUDP, [4]byte{1, 1, 1, 1}, mn.vpnIP4, 53, 58011, 0)
	m.onFromNebulaNet(mn, udpProbe)
	assert.Empty(t, m.toTunCh)
	assert.Len(t, disp.popAll(), 1)

	// 3. Unregistered port inside probe range -> passes straight to TUN.
	unregProbe := buildTestIPv4L4Packet(ipProtoTCP, [4]byte{1, 1, 1, 1}, mn.vpnIP4, 443, 58012, 0)
	m.onFromNebulaNet(mn, unregProbe)
	require.Len(t, m.toTunCh, 1)
	<-m.toTunCh
	assert.Empty(t, disp.popAll())

	// 4. Non-probe port (443) -> passes straight to TUN.
	normalPkt := buildTestIPv4L4Packet(ipProtoTCP, [4]byte{1, 1, 1, 1}, mn.vpnIP4, 443, 44321, 0)
	m.onFromNebulaNet(mn, normalPkt)
	require.Len(t, m.toTunCh, 1)
	<-m.toTunCh
	assert.Empty(t, disp.popAll())

	// 5. Fragmented packet targeting probe port -> passes straight to TUN.
	fragPkt := buildTestIPv4L4Packet(ipProtoTCP, [4]byte{1, 1, 1, 1}, mn.vpnIP4, 443, 58010, 10)
	m.onFromNebulaNet(mn, fragPkt)
	require.Len(t, m.toTunCh, 1)
	<-m.toTunCh

	// 6. ICMP packet -> passes straight to TUN.
	icmpPkt := buildTestIPv4L4Packet(ipProtoICMPv4, [4]byte{1, 1, 1, 1}, mn.vpnIP4, 0, 58010, 0)
	m.onFromNebulaNet(mn, icmpPkt)
	require.Len(t, m.toTunCh, 1)
	<-m.toTunCh

	// 7. Port allocation & release uniqueness.
	hook2 := newProbeInterceptor(ep)
	seen := make(map[uint16]struct{}, probePortCount)
	for i := 0; i < probePortCount; i++ {
		p, ok := hook2.allocPort()
		require.True(t, ok)
		require.GreaterOrEqual(t, int(p), probePortMin)
		require.LessOrEqual(t, int(p), probePortMax)
		_, dup := seen[p]
		require.False(t, dup)
		seen[p] = struct{}{}
	}
	_, ok := hook2.allocPort()
	assert.False(t, ok)
	hook2.releasePort(58123)
	p, ok := hook2.allocPort()
	require.True(t, ok)
	assert.Equal(t, uint16(58123), p)
}

func TestRunExitLoadTest_SingleFlightAndCleanup(t *testing.T) {
	dev := newMemDevice([]netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}, nil)
	defer dev.Close()

	ctrl := &nebula.Control{}
	mn := &muxNetwork{
		id:     "net1",
		vpnIP:  netip.MustParseAddr("10.42.0.2"),
		vpnIP4: [4]byte{10, 42, 0, 2},
		ctrl:   ctrl,
		memDev: dev,
	}
	m := &MultiNode{
		networks:     []*muxNetwork{mn},
		networksByID: map[string]*muxNetwork{"net1": mn},
		stopCh:       make(chan struct{}),
		nowFn:        time.Now,
	}

	// Canceled context exits promptly and leaves probeHook nil and all ports cleared.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cfg, err := parseExitLoadTestConfig([]byte(`{"exits":["10.42.0.10"],"check_ip":false}`))
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			res := m.runExitLoadTest(ctx, mn, cfg)
			assert.Equal(t, "net1", res.NetworkID)
		}()
	}
	wg.Wait()

	assert.Nil(t, mn.probeHook.Load())

	// Invalid exit returns cleanly in JSON result without panic.
	badJSON, err := m.RunExitLoadTest("net1", `{"exits":["not-an-ip"]}`)
	require.NoError(t, err)
	var badRes exitLoadTestResult
	require.NoError(t, json.Unmarshal([]byte(badJSON), &badRes))
	assert.Contains(t, badRes.Error, "invalid IP")
	assert.Nil(t, mn.probeHook.Load())
}

func TestParseExternalIPResponse(t *testing.T) {
	assert.Equal(t, "https://1.1.1.1/cdn-cgi/trace", checkIPPrimaryURL)
	assert.Equal(t, "https://api.ipify.org", checkIPFallbackURL)

	t.Run("cloudflare cdn-cgi trace ipv4", func(t *testing.T) {
		trace := "fl=21f42\nh=1.1.1.1\nip=203.0.113.42\nts=1735000000.123\nvisit_scheme=https\nuag=Go-http-client/1.1\ncolo=AMS\n"
		ip, err := parseExternalIPResponse([]byte(trace))
		require.NoError(t, err)
		assert.Equal(t, "203.0.113.42", ip)
	})

	t.Run("cloudflare cdn-cgi trace crlf and mapped ipv6", func(t *testing.T) {
		trace := "fl=21f42\r\nip=::ffff:198.51.100.7\r\ncolo=FRA\r\n"
		ip, err := parseExternalIPResponse([]byte(trace))
		require.NoError(t, err)
		assert.Equal(t, "198.51.100.7", ip)
	})

	t.Run("plain ip fallback", func(t *testing.T) {
		ip, err := parseExternalIPResponse([]byte("  198.51.100.99\n"))
		require.NoError(t, err)
		assert.Equal(t, "198.51.100.99", ip)
	})

	t.Run("invalid inputs", func(t *testing.T) {
		cases := []string{
			"",
			"   \n",
			"<html><body>502 Bad Gateway</body></html>",
			"fl=21f42\nh=1.1.1.1\ncolo=AMS\n",
			"fl=21f42\nip=\ncolo=AMS\n",
			"fl=21f42\nip=not-an-ip\ncolo=AMS\n",
			"fl=21f42\nip=999.999.999.999\n",
		}
		for _, tc := range cases {
			_, err := parseExternalIPResponse([]byte(tc))
			require.Error(t, err, "expected error for %q", tc)
		}
	})
}

func TestFetchProbeExternalIPFromURLs_Fallback(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	}))
	defer primary.Close()

	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.55\n"))
	}))
	defer fallback.Close()

	ip, err := fetchProbeExternalIPFromURLs(context.Background(), primary.Client(), []string{primary.URL, fallback.URL})
	require.NoError(t, err)
	assert.Equal(t, "198.51.100.55", ip)

	traceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fl=1\nh=1.1.1.1\nip=203.0.113.10\ncolo=FRA\n"))
	}))
	defer traceSrv.Close()

	ip, err = fetchProbeExternalIPFromURLs(context.Background(), traceSrv.Client(), []string{traceSrv.URL, fallback.URL})
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.10", ip)
}

func TestResolveExitResultName_ColdExitFallback(t *testing.T) {
	exitNames := map[string]string{
		"10.42.0.10": "exit-fi-1",
		"10.42.0.11": "exit-de-2",
	}

	// Preserves before.Name when cold exit times out with no tunnel (after.Name == "").
	assert.Equal(t, "exit-before", resolveExitResultName(
		"10.42.0.10",
		&exitTelemetrySnapshot{IP: "10.42.0.10", Name: "exit-before"},
		&exitTelemetrySnapshot{IP: "10.42.0.10", Name: "", HasTunnel: false},
		exitNames,
	))

	// Falls back to MobileStatus().Exits name map when both before.Name and after.Name are empty.
	assert.Equal(t, "exit-fi-1", resolveExitResultName(
		"10.42.0.10",
		&exitTelemetrySnapshot{IP: "10.42.0.10", Name: ""},
		&exitTelemetrySnapshot{IP: "10.42.0.10", Name: "", HasTunnel: false},
		exitNames,
	))

	// Falls back to MobileStatus().Exits name map even if before/after are nil.
	assert.Equal(t, "exit-de-2", resolveExitResultName("10.42.0.11", nil, nil, exitNames))

	// Uses after.Name when neither before nor initial map had a name.
	assert.Equal(t, "exit-late", resolveExitResultName(
		"10.42.0.12",
		&exitTelemetrySnapshot{IP: "10.42.0.12", Name: ""},
		&exitTelemetrySnapshot{IP: "10.42.0.12", Name: "exit-late", HasTunnel: true},
		exitNames,
	))
}
