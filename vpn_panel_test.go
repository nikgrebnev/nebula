package nebula

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

type mockVpnOSDriver struct {
	mu           sync.Mutex
	caps         vpnOSCapabilities
	applyCalls   []vpnOSApplyRequest
	restoreCalls int
	recoverCalls int
	applyErr     error
	status       vpnOSStatus
	probeGW      string
	probeIface   string
	probeOK      bool
	extIP        vpnExternalIPResult
	onApply      chan vpnOSApplyRequest
}

func newMockVpnOSDriver() *mockVpnOSDriver {
	return &mockVpnOSDriver{
		caps: vpnOSCapabilities{
			Supported:           true,
			KillswitchSupported: true,
			DNSSupported:        true,
			RouteSupported:      true,
		},
		status: vpnOSStatus{
			Supported:           true,
			KillswitchSupported: true,
			DNSSupported:        true,
			ActiveGW:            "192.168.0.1",
			ActiveIface:         "en0",
			ActiveService:       "Wi-Fi",
			AppliedDNS:          []string{},
		},
		probeGW:    "192.168.0.1",
		probeIface: "en0",
		probeOK:    true,
		extIP:      vpnExternalIPResult{IP: "198.51.100.7", ElapsedMs: 42},
	}
}

func (m *mockVpnOSDriver) Capabilities() vpnOSCapabilities {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.caps
}

func (m *mockVpnOSDriver) Recover() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recoverCalls++
	return nil
}

func (m *mockVpnOSDriver) Apply(req vpnOSApplyRequest) error {
	m.mu.Lock()
	m.applyCalls = append(m.applyCalls, req)
	err := m.applyErr
	ch := m.onApply
	if err == nil {
		if m.probeOK {
			m.status.ActiveGW = m.probeGW
			m.status.ActiveIface = m.probeIface
		}
		m.status.KillswitchActive = req.Killswitch
		m.status.IPv6Blocked = req.BlockIPv6
		m.status.DNSActive = req.ManageDNS
		m.status.AppliedDNS = addrsToStrings(req.DNSServers)
	}
	m.mu.Unlock()
	if ch != nil {
		select {
		case ch <- req:
		default:
		}
	}
	return err
}

func (m *mockVpnOSDriver) Restore() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restoreCalls++
	m.status.KillswitchActive = false
	m.status.IPv6Blocked = false
	m.status.DNSActive = false
	m.status.AppliedDNS = []string{}
	return nil
}

func (m *mockVpnOSDriver) Status() vpnOSStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *mockVpnOSDriver) ProbePhysicalGateway() (string, string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.probeGW, m.probeIface, m.probeOK
}

func (m *mockVpnOSDriver) setProbeGateway(gw, iface string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probeGW = gw
	m.probeIface = iface
	m.probeOK = ok
}

func (m *mockVpnOSDriver) CheckExternalIP(_ context.Context) vpnExternalIPResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.extIP
}

func newTestVpnPanel(t *testing.T, driver vpnOSDriver) (*vpnPanel, *exitClient) {
	t.Helper()
	l := test.NewLogger()
	exit1 := netip.MustParseAddr("10.42.0.10")
	exit2 := netip.MustParseAddr("10.42.0.11")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			Exits: []netip.Addr{exit1, exit2},
		},
		Logger: l,
		MapNodes: func(time.Time) []exitNatMapNode {
			return []exitNatMapNode{
				{VPNAddr: exit1, Name: "fi4", AmRelay: true},
				{VPNAddr: exit2, Name: "g1", LowMTU: true},
			}
		},
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			return exitPeerHealth{Reachable: true, Direct: true, RTTMs: 24.5, HasTunnel: true}
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ec.Close() })

	hm := NewHostMapFromConfig(l, config.NewC(l))
	hiDirect := &HostInfo{
		vpnAddrs: []netip.Addr{exit1},
	}
	hiDirect.remotes.Store(NewRemoteList([]netip.Addr{exit1}, nil))
	hiDirect.SetRemoteVia(netip.MustParseAddrPort("135.181.91.94:4242"), 1)
	hm.unlockedAddHostInfo(hiDirect, &Interface{})

	ctrl := &Control{
		f: &Interface{
			hostMap:       hm,
			exitClient:    ec,
			myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.42.0.99")},
			myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
			l:             l,
		},
		l: l,
	}

	cfg := defaultVpnPanelConfig()
	cfg.Enabled = true
	cfg.Listen = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()
	p, err := newVpnPanelFromConfig(context.Background(), l, nil, ctrl, cfg, driver)
	require.NoError(t, err)
	return p, ec
}

func TestVpnPanel_ListenValidation(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		wantErr bool
	}{
		{name: "ipv4 loopback default", addr: "127.0.0.1:4288", wantErr: false},
		{name: "ipv4 loopback alternate ephemeral", addr: "127.0.0.2:0", wantErr: false},
		{name: "ipv6 loopback", addr: "[::1]:4288", wantErr: false},
		{name: "localhost", addr: "localhost:4288", wantErr: false},
		{name: "wildcard ipv4 rejected", addr: "0.0.0.0:4288", wantErr: true},
		{name: "wildcard ipv6 rejected", addr: "[::]:4288", wantErr: true},
		{name: "empty host wildcard rejected", addr: ":4288", wantErr: true},
		{name: "lan ip rejected", addr: "192.168.1.10:4288", wantErr: true},
		{name: "public ip rejected", addr: "8.8.8.8:4288", wantErr: true},
		{name: "non-loopback hostname rejected", addr: "example.com:4288", wantErr: true},
		{name: "missing port rejected", addr: "127.0.0.1", wantErr: true},
		{name: "invalid port rejected", addr: "127.0.0.1:70000", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLoopbackListen(tc.addr)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}

	// Verify parseVpnPanelConfig enforces loopback even when enabled: false (-test safety).
	c := config.NewC(test.NewLogger())
	require.NoError(t, c.LoadString("vpn_panel:\n  enabled: false\n  listen: 0.0.0.0:4288\n"))
	_, err := parseVpnPanelConfig(c)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "loopback")
}

func TestVpnPanel_SecurityMiddleware(t *testing.T) {
	p, _ := newTestVpnPanel(t, newMockVpnOSDriver())
	h := p.handler()

	t.Run("GET index sets security headers and embeds token without external CDN", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4288/", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"))
		assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		body := rec.Body.String()
		assert.Contains(t, body, p.csrfToken)
		assert.NotContains(t, body, "https://")
		assert.NotContains(t, body, "http://")
	})

	secCases := []struct {
		name     string
		method   string
		path     string
		host     string
		token    string
		origin   string
		body     string
		wantCode int
	}{
		{name: "dns rebinding evil host on GET", method: http.MethodGet, path: "/api/state", host: "evil.com:4288", wantCode: http.StatusForbidden},
		{name: "non-loopback LAN host on GET", method: http.MethodGet, path: "/api/state", host: "192.168.1.2:4288", wantCode: http.StatusForbidden},
		{name: "spoofed loopback prefix domain", method: http.MethodGet, path: "/api/state", host: "127.0.0.1.evil.com:4288", wantCode: http.StatusForbidden},
		{name: "ipv6 loopback host allowed", method: http.MethodGet, path: "/api/state", host: "[::1]:4288", wantCode: http.StatusOK},
		{name: "localhost host allowed", method: http.MethodGet, path: "/api/state", host: "localhost:4288", wantCode: http.StatusOK},
		{name: "POST missing token rejected", method: http.MethodPost, path: "/api/vpn", host: "127.0.0.1:4288", body: `{}`, wantCode: http.StatusForbidden},
		{name: "POST wrong token rejected", method: http.MethodPost, path: "/api/vpn", host: "127.0.0.1:4288", token: "deadbeef", body: `{}`, wantCode: http.StatusForbidden},
		{name: "POST cross-origin rejected", method: http.MethodPost, path: "/api/vpn", host: "127.0.0.1:4288", token: p.csrfToken, origin: "https://attacker.example", body: `{}`, wantCode: http.StatusForbidden},
		{name: "POST null origin rejected", method: http.MethodPost, path: "/api/vpn", host: "127.0.0.1:4288", token: p.csrfToken, origin: "null", body: `{}`, wantCode: http.StatusForbidden},
		{name: "POST matching loopback origin and valid token allowed", method: http.MethodPost, path: "/api/vpn", host: "127.0.0.1:4288", token: p.csrfToken, origin: "http://127.0.0.1:4288", body: `{}`, wantCode: http.StatusOK},
	}

	for _, tc := range secCases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, "http://127.0.0.1:4288"+tc.path, bodyReader)
			req.Host = tc.host
			if tc.token != "" {
				req.Header.Set("X-Nebula-Token", tc.token)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assert.Equal(t, tc.wantCode, rec.Code)
		})
	}
}

func TestVpnPanel_APIFlowsAndRollback(t *testing.T) {
	drv := newMockVpnOSDriver()
	p, ec := newTestVpnPanel(t, drv)
	h := p.handler()

	doReq := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body io.Reader
		if payload != nil {
			b, err := json.Marshal(payload)
			require.NoError(t, err)
			body = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1:4288"+path, body)
		req.Host = "127.0.0.1:4288"
		if method == http.MethodPost {
			req.Header.Set("X-Nebula-Token", p.csrfToken)
			req.Header.Set("Origin", "http://127.0.0.1:4288")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Initial GET /api/state includes peers, available exits, and direct bypass routes.
	rec := doReq(http.MethodGet, "/api/state", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var st vpnPanelState
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	assert.Equal(t, 1, st.PeerSummary.Total)
	assert.Equal(t, 1, st.PeerSummary.Direct)
	assert.Len(t, st.DirectPeers, 1)
	assert.Len(t, st.ExitClient.AvailableExits, 2)
	assert.Equal(t, "192.168.0.1", st.OSStatus.ActiveGW)
	assert.NotEmpty(t, st.DirectBypassRoutes)

	// 2. POST /api/vpn turns VPN ON + killswitch + DNS.
	rec = doReq(http.MethodPost, "/api/vpn", map[string]any{
		"defaultEnabled": true,
		"killswitch":     true,
		"blockIPv6":      true,
		"manageDNS":      true,
		"dnsServers":     []string{"1.1.1.1", "9.9.9.9"},
		"bypassCIDRs":    []string{"192.168.0.0/24"},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	assert.True(t, st.ExitClient.DefaultEnabled)
	assert.True(t, st.Killswitch)
	assert.True(t, st.OSStatus.KillswitchActive)
	assert.Equal(t, []string{"1.1.1.1", "9.9.9.9"}, st.OSStatus.AppliedDNS)
	require.Len(t, drv.applyCalls, 1)
	assert.True(t, drv.applyCalls[0].DefaultViaTunnel)
	assert.Contains(t, drv.applyCalls[0].UnderlayPeers, netip.MustParsePrefix("135.181.91.94/32"))

	// 3. POST /api/exit/select switches active exit without re-applying OS rules.
	rec = doReq(http.MethodPost, "/api/exit/select", map[string]any{"exit": "10.42.0.11"})
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	assert.Equal(t, "10.42.0.11", st.ExitClient.ActiveExit)
	assert.Len(t, drv.applyCalls, 1) // OS routes/PF untouched

	// 4. POST /api/split updates both direct and tunnel split routes.
	rec = doReq(http.MethodPost, "/api/split", map[string]any{
		"splitRoutes": []map[string]any{
			{"cidr": "203.0.113.0/24", "via": "10.42.0.10", "comment": "pin-fi4"},
			{"cidr": "10.99.0.0/16", "direct": true, "comment": "office-direct"},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, drv.applyCalls, 2)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, drv.applyCalls[1].SplitTunnelCIDRs)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")}, drv.applyCalls[1].SplitDirectCIDRs)

	// 5. OS Apply failure rolls back exitClient and keeps previous protection flags.
	drv.mu.Lock()
	drv.applyErr = errors.New("pfctl failed")
	drv.mu.Unlock()
	rec = doReq(http.MethodPost, "/api/vpn", map[string]any{
		"exits":      []string{"10.42.0.10"},
		"activeExit": "10.42.0.10",
		"manageDNS":  false,
	})
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	snap := ec.Snapshot(time.Now())
	assert.Equal(t, netip.MustParseAddr("10.42.0.11"), snap.ActiveExit)
	assert.Len(t, snap.Exits, 2)
	p.mu.Lock()
	assert.True(t, p.manageDNS)
	p.mu.Unlock()

	// Clear error and turn VPN + protection OFF -> triggers Restore().
	drv.mu.Lock()
	drv.applyErr = nil
	drv.mu.Unlock()
	rec = doReq(http.MethodPost, "/api/split", map[string]any{"splitRoutes": []any{}})
	require.Equal(t, http.StatusOK, rec.Code)
	rec = doReq(http.MethodPost, "/api/vpn", map[string]any{
		"defaultEnabled": false,
		"killswitch":     false,
		"blockIPv6":      false,
		"manageDNS":      false,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 1, drv.restoreCalls)

	// 6. POST /api/external-ip returns driver probe result.
	rec = doReq(http.MethodPost, "/api/external-ip", map[string]any{})
	require.Equal(t, http.StatusOK, rec.Code)
	var ipRes vpnExternalIPResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ipRes))
	assert.Equal(t, "198.51.100.7", ipRes.IP)
	assert.Equal(t, int64(42), ipRes.ElapsedMs)
}

func TestVpnPanel_LifecycleAndReload(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(`
vpn_panel:
  enabled: true
  listen: 127.0.0.1:0
  dns:
    - 1.1.1.1
  bypass_cidrs:
    - 192.168.0.0/24
`))
	cfg, err := parseVpnPanelConfig(c)
	require.NoError(t, err)
	cfg.StateDir = t.TempDir()

	drv := newMockVpnOSDriver()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p, err := newVpnPanelFromConfig(ctx, l, c, nil, cfg, drv)
	require.NoError(t, err)
	p.Start()

	p.mu.Lock()
	addr := p.boundAddr
	p.mu.Unlock()
	require.NotEmpty(t, addr)

	// Real loopback request using DisableKeepAlives so no client idle goroutines remain.
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}

	resp, err := client.Get("http://" + addr + "/api/state")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	// Live reload updates always_on, dns, and bypass_cidrs, and flags listen as restart-required.
	res := c.ReloadConfigString(`
vpn_panel:
  enabled: true
  always_on: true
  listen: 127.0.0.1:4299
  dns:
    - 9.9.9.9
  bypass_cidrs:
    - 10.10.0.0/16
`)
	require.NoError(t, res.Err)
	assert.True(t, res.RestartRequired)
	p.mu.Lock()
	assert.True(t, p.alwaysOn)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, p.dnsServers)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}, p.bypassCIDRs)
	p.mu.Unlock()

	// Close shuts down server cleanly and calls driver.Restore().
	require.NoError(t, p.Close())
	require.NoError(t, p.Close()) // idempotent
	assert.Equal(t, 1, drv.restoreCalls)
}

func TestVpnPanel_PFAndUnderlayCollection(t *testing.T) {
	t.Run("fail-closed killswitch PF conf with IPv6 block", func(t *testing.T) {
		conf, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:     "utun100",
			Killswitch: true,
			BlockIPv6:  true,
			UnderlayGW: netip.MustParseAddr("192.168.0.1"),
			BypassCIDRs: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.0/24"),
				netip.MustParsePrefix("172.20.0.0/16"),
				netip.MustParsePrefix("2001:db8::/32"), // IPv6 filtered from IPv4 table
			},
			PeerCIDRs: []netip.Prefix{
				netip.MustParsePrefix("185.51.63.89/32"),
				netip.MustParsePrefix("135.181.91.94/32"),
				netip.MustParsePrefix("185.51.63.89/32"), // duplicate
			},
		})
		require.NoError(t, err)
		assert.Contains(t, conf, "set skip on lo0")
		assert.Contains(t, conf, "table <bypass_nets> const { 172.20.0.0/16, 192.168.0.0/24, 192.168.0.1/32 }")
		assert.Contains(t, conf, "table <nebula_peers> const { 135.181.91.94/32, 185.51.63.89/32 }")
		assert.Contains(t, conf, "pass quick on utun100 inet all keep state")
		assert.Contains(t, conf, "block drop quick on utun100 inet6 all")
		assert.Contains(t, conf, "pass out quick inet proto udp from any port 68 to any port 67")
		assert.Contains(t, conf, "block drop out quick all")
	})

	t.Run("rejects unsafe tun device name", func(t *testing.T) {
		_, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:     "utun0\npass all",
			Killswitch: true,
		})
		require.Error(t, err)
	})

	t.Run("collectUnderlayPrefixesFromAddrs filters and sorts", func(t *testing.T) {
		got := collectUnderlayPrefixesFromAddrs([]netip.AddrPort{
			netip.MustParseAddrPort("127.0.0.1:4242"),
			netip.MustParseAddrPort("0.0.0.0:4242"),
			netip.MustParseAddrPort("224.0.0.1:4242"),
			netip.MustParseAddrPort("169.254.1.2:4242"),
			netip.MustParseAddrPort("192.168.110.3:4242"), // overlay subnet -> excluded
			netip.MustParseAddrPort("[2001:db8::1]:4242"), // ipv6 -> excluded
			netip.MustParseAddrPort("[::ffff:185.51.63.89]:4242"),
			netip.MustParseAddrPort("135.181.91.94:4242"),
			netip.MustParseAddrPort("135.181.91.94:4243"), // duplicate IP
		}, []netip.Prefix{netip.MustParsePrefix("192.168.110.0/24")})

		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("135.181.91.94/32"),
			netip.MustParsePrefix("185.51.63.89/32"),
		}, got)
	})

	t.Run("darwin command output parsers", func(t *testing.T) {
		gw, iface := parseDarwinRouteGetDefault("   route to: default\n    gateway: 192.168.0.1\n  interface: en0\n")
		assert.Equal(t, netip.MustParseAddr("192.168.0.1"), gw)
		assert.Equal(t, "en0", iface)

		svc := parseDarwinServiceForIface("(1) USB 10/100/1000 LAN\n(Hardware Port: USB LAN, Device: en7)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n", "en0")
		assert.Equal(t, "Wi-Fi", svc)

		disabledOut := "An asterisk (*) denotes that a network service is disabled.\n" +
			"(1) USB 10/100/1000 LAN\n(Hardware Port: USB LAN, Device: en8)\n\n" +
			"(*) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n" +
			"(2) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n"
		assert.Equal(t, "", parseDarwinServiceForIface(disabledOut, "en0"), "disabled (*) service must never be attributed to preceding enabled service")
		assert.Equal(t, "USB 10/100/1000 LAN", parseDarwinServiceForIface(disabledOut, "en8"))
		assert.Equal(t, "Thunderbolt Bridge", parseDarwinServiceForIface(disabledOut, "bridge0"))

		assert.Equal(t, "1482934928374928374", parseDarwinPFToken("pf enabled\nToken : 1482934928374928374\n"))

		links := parseDarwinDirectLinkNets("192.168.0/24       link#14            UCS            en0\n10/8               link#15            UCS            en1\n8.8.8.8/32         192.168.0.1        UGSc           en0\n")
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.168.0.0/24"),
		}, links)
		assert.True(t, isPrefixCoveredByDirectLinks(links, netip.MustParsePrefix("192.168.0.0/24")))
		assert.True(t, isPrefixCoveredByDirectLinks(links, netip.MustParsePrefix("192.168.0.50/32")), "/32 peer inside connected /24 LAN must be covered")
		assert.True(t, isPrefixCoveredByDirectLinks(links, netip.MustParsePrefix("10.1.2.3/32")))
		assert.False(t, isPrefixCoveredByDirectLinks(links, netip.MustParsePrefix("192.168.0.0/16")), "broader supernet must not be suppressed by /24 link route")
		assert.False(t, isPrefixCoveredByDirectLinks(links, netip.MustParsePrefix("8.8.8.8/32")))

		snap := parseDarwinRoutes(
			"0/1                utun100            UScg              utun100\n" +
				"default            172.20.1.1         UGScg                 en8\n" +
				"127                127.0.0.1          UCS                   lo0\n" +
				"169.254            link#23            UCS                   en8\n" +
				"172.20             172.20.1.1         UGSc                  en8\n" +
				"172.20.1/24        link#23            UCS                   en8\n" +
				"172.20.1.1/32      link#23            UCS                   en8\n" +
				"172.20.1.1         52:ff:20:40:14:f0  UHLWIi                en8\n" +
				"192.168.0          172.20.1.1         UGSc                  en8\n" +
				"192.168.15         utun100            USc               utun100\n",
		)
		assert.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("169.254.0.0/16"),
			netip.MustParsePrefix("172.20.1.0/24"),
			netip.MustParsePrefix("172.20.1.1/32"),
		}, snap.directLinks)
		assert.Equal(t, "link#23", snap.prefixGWs[netip.MustParsePrefix("172.20.1.1/32")], "ARP MAC row must never overwrite link#23")
		assert.Equal(t, "172.20.1.1", snap.prefixGWs[netip.MustParsePrefix("192.168.0.0/24")])
		assert.Equal(t, "172.20.1.1", snap.prefixGWs[netip.MustParsePrefix("172.20.0.0/16")])
		assert.Equal(t, "utun100", snap.prefixGWs[netip.MustParsePrefix("192.168.15.0/24")])
		assert.Equal(t, "utun100", snap.prefixGWs[netip.MustParsePrefix("0.0.0.0/1")])
	})

	t.Run("bypass_cidrs rejects Is4In6 and /0 prefixes and PF guards /0 and Is4In6", func(t *testing.T) {
		badCases := []struct {
			name string
			raw  []string
		}{
			{name: "ipv4 default /0", raw: []string{"0.0.0.0/0"}},
			{name: "ipv6 default /0", raw: []string{"::/0"}},
			{name: "ipv4-mapped ipv6 /120", raw: []string{"::ffff:192.168.1.0/120"}},
			{name: "ipv4-mapped ipv6 /96", raw: []string{"::ffff:0.0.0.0/96"}},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseBypassPrefixStrings("vpn_panel.bypass_cidrs", tc.raw)
				require.Error(t, err)
			})
		}

		// PF generator refuses /0 bypass or peer prefixes directly.
		_, err := generateDarwinPFConf(vpnPFConfig{
			TunDev:      "utun0",
			Killswitch:  true,
			BypassCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		})
		require.Error(t, err)

		_, err = generateDarwinPFConf(vpnPFConfig{
			TunDev:      "utun0",
			Killswitch:  true,
			BypassCIDRs: []netip.Prefix{netip.MustParsePrefix("::/0")},
		})
		require.Error(t, err)

		// normalizeIPv4Prefixes ignores IPv4-mapped IPv6 prefixes instead of clamping bits.
		got := normalizeIPv4Prefixes([]netip.Prefix{
			netip.MustParsePrefix("::ffff:192.168.1.0/120"),
			netip.MustParsePrefix("192.168.2.0/24"),
		}, netip.Addr{})
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")}, got)
	})

	t.Run("parseDarwinDNSOutput explicit empty vs valid vs error", func(t *testing.T) {
		cases := []struct {
			name      string
			out       string
			wantIPs   []string
			wantEmpty bool
			wantErr   bool
		}{
			{name: "explicit empty exact", out: "There aren't any DNS Servers set on Wi-Fi.\n", wantEmpty: true},
			{name: "explicit empty case-insensitive", out: "there aren't any dns servers set on Ethernet.\n", wantEmpty: true},
			{name: "valid ipv4 and ipv6 list", out: "1.1.1.1\n8.8.8.8\n2606:4700:4700::1111\n", wantIPs: []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}},
			{name: "networksetup error message", out: "** Error: Wi-Fi is not a recognized network service.\n", wantErr: true},
			{name: "unexpected non-empty output", out: "Permission denied\n", wantErr: true},
			{name: "blank output rejected", out: "   \n", wantErr: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ips, isEmpty, err := parseDarwinDNSOutput(tc.out)
				if tc.wantErr {
					require.Error(t, err)
					assert.False(t, isEmpty)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, tc.wantEmpty, isEmpty)
				assert.Equal(t, tc.wantIPs, ips)
			})
		}
	})

	t.Run("isLoopbackHostHeader enforces exact boundPort when set", func(t *testing.T) {
		assert.True(t, isLoopbackHostHeader("127.0.0.1:4288", "4288"))
		assert.True(t, isLoopbackHostHeader("[::1]:4288", "4288"))
		assert.True(t, isLoopbackHostHeader("localhost:4288", "4288"))
		assert.False(t, isLoopbackHostHeader("127.0.0.1", "4288"))
		assert.False(t, isLoopbackHostHeader("localhost", "4288"))
		assert.False(t, isLoopbackHostHeader("[::1]", "4288"))
		assert.False(t, isLoopbackHostHeader("127.0.0.1:9999", "4288"))
		assert.True(t, isLoopbackHostHeader("127.0.0.1", ""))
	})
}

func TestVpnPanel_AlwaysOnRestartAndRestore(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	stateDir := t.TempDir()
	newPanelWithStateDir := func(drv vpnOSDriver) (*vpnPanel, *exitClient) {
		p, ec := newTestVpnPanel(t, drv)
		p.cfg.StateDir = stateDir
		p.netChangeDebounce = 0
		return p, ec
	}
	postJSON := func(p *vpnPanel, path string, payload any) *httptest.ResponseRecorder {
		p.mu.Lock()
		host := p.boundAddr
		p.mu.Unlock()
		if host == "" {
			host = "127.0.0.1:4288"
		}
		b, err := json.Marshal(payload)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "http://"+host+path, bytes.NewReader(b))
		req.Host = host
		req.Header.Set("X-Nebula-Token", p.csrfToken)
		req.Header.Set("Origin", "http://"+host)
		rec := httptest.NewRecorder()
		p.handler().ServeHTTP(rec, req)
		return rec
	}

	// Run #1: enable Always-On + VPN + Killswitch + DNS + select exit + split route.
	drv1 := newMockVpnOSDriver()
	p1, _ := newPanelWithStateDir(drv1)
	p1.Start()
	defer func() { _ = p1.Close() }()
	assert.Equal(t, 1, drv1.recoverCalls, "initial startup without desired.json should call Recover")

	rec := postJSON(p1, "/api/vpn", map[string]any{
		"alwaysOn":       true,
		"defaultEnabled": true,
		"killswitch":     true,
		"blockIPv6":      true,
		"manageDNS":      true,
		"dnsServers":     []string{"1.1.1.1"},
		"bypassCIDRs":    []string{"192.168.0.0/24"},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	rec = postJSON(p1, "/api/exit/select", map[string]any{"exit": "10.42.0.11"})
	require.Equal(t, http.StatusOK, rec.Code)

	rec = postJSON(p1, "/api/split", map[string]any{
		"splitRoutes": []map[string]any{
			{"cidr": "203.0.113.0/24", "via": "10.42.0.10", "comment": "pin"},
		},
	})
	require.Equal(t, http.StatusOK, rec.Code)

	// Verify desired.json persisted atomically with mode 0600.
	info, err := os.Stat(filepath.Join(stateDir, vpnPanelDesiredStateFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Close with AlwaysOn && Killswitch MUST NOT call Restore() (zero-leak restart).
	require.NoError(t, p1.Close())
	assert.Equal(t, 0, drv1.restoreCalls)

	// Run #2: fresh panel sees desired.json with AlwaysOn=true -> skips Recover(),
	// restores exitClient state, and calls Apply() in-place.
	drv2 := newMockVpnOSDriver()
	p2, ec2 := newPanelWithStateDir(drv2)
	p2.Start()
	defer func() { _ = p2.Close() }()
	assert.Equal(t, 0, drv2.recoverCalls, "Always-On startup must skip destructive Recover")
	require.Len(t, drv2.applyCalls, 1)
	assert.True(t, drv2.applyCalls[0].DefaultViaTunnel)
	assert.True(t, drv2.applyCalls[0].Killswitch)
	assert.True(t, drv2.applyCalls[0].BlockIPv6)
	assert.True(t, drv2.applyCalls[0].ManageDNS)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, drv2.applyCalls[0].SplitTunnelCIDRs)

	snap2 := ec2.Snapshot(time.Now())
	assert.True(t, snap2.DefaultEnabled)
	assert.Equal(t, netip.MustParseAddr("10.42.0.11"), snap2.ActiveExit)
	require.Len(t, snap2.SplitRoutes, 1)

	// Explicit disable clears AlwaysOn + Killswitch + routes and calls Restore().
	rec = postJSON(p2, "/api/split", map[string]any{"splitRoutes": []any{}})
	require.Equal(t, http.StatusOK, rec.Code)
	rec = postJSON(p2, "/api/vpn", map[string]any{
		"alwaysOn":       false,
		"defaultEnabled": false,
		"killswitch":     false,
		"blockIPv6":      false,
		"manageDNS":      false,
	})
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, 1, drv2.restoreCalls)
	assert.False(t, hasActiveAlwaysOnDesiredState(stateDir))

	require.NoError(t, p2.Close())
	assert.Equal(t, 2, drv2.restoreCalls)

	// Run #3: AlwaysOn is now false -> startup runs Recover() and does not Apply().
	drv3 := newMockVpnOSDriver()
	p3, _ := newPanelWithStateDir(drv3)
	p3.Start()
	assert.Equal(t, 1, drv3.recoverCalls)
	assert.Empty(t, drv3.applyCalls)
	require.NoError(t, p3.Close())
}

func TestVpnPanel_RestoreVpnPanelState(t *testing.T) {
	stateDir := t.TempDir()
	require.NoError(t, saveVpnPanelDesiredState(stateDir, vpnPanelDesiredState{
		AlwaysOn:       true,
		DefaultEnabled: true,
		Killswitch:     true,
	}))
	require.True(t, hasActiveAlwaysOnDesiredState(stateDir))

	drv := newMockVpnOSDriver()
	require.NoError(t, restoreVpnPanelStateWithDriver(test.NewLogger(), stateDir, drv))
	assert.Equal(t, 1, drv.recoverCalls)
	_, err := os.Stat(vpnPanelDesiredPath(stateDir))
	assert.True(t, errors.Is(err, os.ErrNotExist), "desired.json must be removed by RestoreVpnPanelState")

	// Second invocation when already clean succeeds cleanly.
	require.NoError(t, restoreVpnPanelStateWithDriver(test.NewLogger(), stateDir, drv))
	assert.Equal(t, 2, drv.recoverCalls)
}

func TestVpnPanel_OnNetworkChange(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	drv := newMockVpnOSDriver()
	drv.onApply = make(chan vpnOSApplyRequest, 4)
	p, _ := newTestVpnPanel(t, drv)
	p.netChangeDebounce = 0
	p.Start()
	defer func() { require.NoError(t, p.Close()) }()

	// Turn VPN + killswitch ON.
	p.mu.Lock()
	host := p.boundAddr
	p.mu.Unlock()
	body := `{"defaultEnabled":true,"killswitch":true}`
	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/vpn", strings.NewReader(body))
	req.Host = host
	req.Header.Set("X-Nebula-Token", p.csrfToken)
	req.Header.Set("Origin", "http://"+host)
	rec := httptest.NewRecorder()
	p.handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	select {
	case <-drv.onApply:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial Apply")
	}

	// Burst of network-change signals triggers in-place re-apply without Restore().
	p.OnNetworkChange()
	p.OnNetworkChange()

	select {
	case got := <-drv.onApply:
		assert.True(t, got.DefaultViaTunnel)
		assert.True(t, got.Killswitch)
		assert.Contains(t, got.UnderlayPeers, netip.MustParsePrefix("135.181.91.94/32"))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnNetworkChange re-apply")
	}

	drv.mu.Lock()
	assert.Equal(t, 0, drv.restoreCalls, "network change must never drop PF killswitch via Restore")
	drv.mu.Unlock()
}

func TestVpnPanel_FastCloseAndCorruptDesiredFailClosed(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	t.Run("Close before Start preserves persisted Always-On killswitch", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, saveVpnPanelDesiredState(stateDir, vpnPanelDesiredState{
			AlwaysOn:       true,
			DefaultEnabled: true,
			Killswitch:     true,
		}))

		drv := newMockVpnOSDriver()
		p, _ := newTestVpnPanel(t, drv)
		p.cfg.StateDir = stateDir

		// Simulate shutdown before Start()/restoreDesiredOrRecover() runs.
		require.NoError(t, p.Close())
		assert.Equal(t, 0, drv.restoreCalls, "Close must preserve persisted Always-On killswitch")
	})

	t.Run("corrupt desired.json with pf.token fails closed on startup and Close", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, os.WriteFile(vpnPanelDesiredPath(stateDir), []byte("{corrupt"), 0o600))
		assert.False(t, hasActiveAlwaysOnDesiredState(stateDir), "corrupt desired.json without pf.token does not block Recover")

		require.NoError(t, os.WriteFile(filepath.Join(stateDir, vpnPanelPFTokenFile), []byte("123456\n"), 0o600))
		assert.True(t, hasActiveAlwaysOnDesiredState(stateDir), "corrupt desired.json with pf.token must fail closed")

		drv := newMockVpnOSDriver()
		p, _ := newTestVpnPanel(t, drv)
		p.cfg.StateDir = stateDir
		p.Start()
		assert.Equal(t, 0, drv.recoverCalls, "Start must skip Recover when desired.json is corrupt and pf.token exists")
		require.NoError(t, p.Close())
		assert.Equal(t, 0, drv.restoreCalls, "Close must preserve PF killswitch when desired.json is corrupt and pf.token exists")
	})
}

func TestVpnPanel_GatewayWatcherAndReappliedCallback(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	drv := newMockVpnOSDriver()
	drv.setProbeGateway("192.168.8.1", "en8", true)
	drv.mu.Lock()
	drv.status.ActiveGW = "192.168.8.1"
	drv.status.ActiveIface = "en8"
	drv.mu.Unlock()
	drv.onApply = make(chan vpnOSApplyRequest, 8)

	reappliedCh := make(chan struct{}, 4)

	p, _ := newTestVpnPanel(t, drv)
	p.netChangeDebounce = 0
	p.gwPollInterval = 15 * time.Millisecond
	p.onNetworkReapplied = func() {
		select {
		case reappliedCh <- struct{}{}:
		default:
		}
	}
	p.Start()
	defer func() { require.NoError(t, p.Close()) }()

	// Enable VPN + killswitch on en8 (192.168.8.1).
	p.mu.Lock()
	host := p.boundAddr
	p.mu.Unlock()
	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/vpn", strings.NewReader(`{"defaultEnabled":true,"killswitch":true}`))
	req.Host = host
	req.Header.Set("X-Nebula-Token", p.csrfToken)
	req.Header.Set("Origin", "http://"+host)
	rec := httptest.NewRecorder()
	p.handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	select {
	case <-drv.onApply:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial Apply")
	}

	// 1. Simulate en8 unplug -> already-connected en0 Wi-Fi WITHOUT calling OnNetworkChange().
	drv.setProbeGateway("192.168.0.1", "en0", true)
	select {
	case got := <-drv.onApply:
		assert.True(t, got.DefaultViaTunnel)
		assert.True(t, got.Killswitch)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for gateway watcher to detect en8 -> en0 switch")
	}
	select {
	case <-reappliedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for onNetworkReapplied callback after en8 -> en0 switch")
	}

	// 2. Simulate transient errNoPhysicalGateway on OnNetworkChange, then gateway returns on same en0 IP.
	drv.mu.Lock()
	drv.applyErr = errNoPhysicalGateway
	drv.mu.Unlock()
	drv.setProbeGateway("", "", false)

	p.OnNetworkChange()
	select {
	case <-drv.onApply:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for failing Apply during gateway loss")
	}
	select {
	case <-reappliedCh:
		t.Fatal("onNetworkReapplied must not fire when Apply fails with errNoPhysicalGateway")
	default:
	}

	// Gateway returns (even with the same GW/iface): pendingNetReapply must trigger automatic retry.
	drv.mu.Lock()
	drv.applyErr = nil
	drv.mu.Unlock()
	drv.setProbeGateway("192.168.0.1", "en0", true)

	select {
	case got := <-drv.onApply:
		assert.True(t, got.DefaultViaTunnel)
		assert.True(t, got.Killswitch)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for automatic retry after errNoPhysicalGateway cleared")
	}
	select {
	case <-reappliedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for onNetworkReapplied callback after recovery")
	}

	drv.mu.Lock()
	assert.Equal(t, 0, drv.restoreCalls, "gateway loss/switch must never call Restore")
	drv.mu.Unlock()
}

func TestVpnPanel_UIEnglishOnlyAndKillswitchContract(t *testing.T) {
	p, _ := newTestVpnPanel(t, newMockVpnOSDriver())
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4288/", nil)
	rec := httptest.NewRecorder()
	p.handler().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()

	cases := []struct {
		name     string
		needle   string
		wantHave bool
	}{
		{name: "html lang en", needle: `<html lang="en">`, wantHave: true},
		{name: "english title", needle: "Nebula VPN — Local Control Panel", wantHave: true},
		{name: "no language switcher button", needle: `id="langToggleBtn"`, wantHave: false},
		{name: "no language localStorage key", needle: "nebula_vpn_panel_lang", wantHave: false},
		{name: "no EN switcher option", needle: `data-lang-opt="en"`, wantHave: false},
		{name: "no RU switcher option", needle: `data-lang-opt="ru"`, wantHave: false},
		{name: "no data-i18n attributes", needle: `data-i18n`, wantHave: false},
		{name: "no I18N dictionary", needle: `I18N`, wantHave: false},
		{name: "explicit killswitch toggle button", needle: `id="ksToggleBtn"`, wantHave: true},
		{name: "explicit killswitch toggle payload", needle: `{ killswitch: nextKS }`, wantHave: true},
		{name: "vpn on honors dirty protect edits", needle: `if (nextOn && protectDirty)`, wantHave: true},
		{name: "fail-closed vpn off toast en", needle: "Killswitch stays active until turned off explicitly", wantHave: true},
		{name: "must not auto-disable killswitch on vpn off", needle: "payload.killswitch = false", wantHave: false},
		{name: "must not silently clear killswitch when turning off", needle: "!nextOn && state.killswitch", wantHave: false},
		{name: "no external https CDN", needle: "https://", wantHave: false},
		{name: "no external http CDN", needle: "http://", wantHave: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantHave {
				assert.Contains(t, body, tc.needle)
			} else {
				assert.NotContains(t, body, tc.needle)
			}
		})
	}

	t.Run("zero cyrillic characters", func(t *testing.T) {
		for _, r := range body {
			if unicode.Is(unicode.Cyrillic, r) || (r >= 0x0400 && r <= 0x04ff) {
				t.Fatalf("unexpected Cyrillic rune %q (U+%04X) in rendered HTML", r, r)
			}
		}
	})
}

func TestVpnPanel_AuditLogAndFailClosedVpnOff(t *testing.T) {
	drv := newMockVpnOSDriver()
	p, _ := newTestVpnPanel(t, drv)
	var logBuf bytes.Buffer
	p.l = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	on, off := true, false
	st, err := p.ApplyUpdate(vpnPanelUpdateRequest{DefaultEnabled: &on, Killswitch: &on})
	require.NoError(t, err)
	assert.True(t, st.ExitClient.DefaultEnabled)
	assert.True(t, st.Killswitch)

	// Turning VPN OFF without setting Killswitch must keep Killswitch active (fail-closed).
	st, err = p.ApplyUpdate(vpnPanelUpdateRequest{DefaultEnabled: &off})
	require.NoError(t, err)
	assert.False(t, st.ExitClient.DefaultEnabled)
	assert.True(t, st.Killswitch)
	assert.Equal(t, 0, drv.restoreCalls)

	_, err = p.SelectExit(netip.MustParseAddr("10.42.0.11"))
	require.NoError(t, err)

	_, _, err = p.UpsertSplitRoute(ExitSplitRoute{
		CIDR:    netip.MustParsePrefix("192.168.15.0/24"),
		Via:     netip.MustParseAddr("10.42.0.10"),
		Comment: "lan",
	})
	require.NoError(t, err)

	_, err = p.DeleteSplitRoute(netip.MustParsePrefix("192.168.15.0/24"))
	require.NoError(t, err)

	_, err = p.DisableVpn(false)
	require.NoError(t, err)

	logs := logBuf.String()
	for _, want := range []string{
		`msg="vpn_panel state updated"`,
		"action=apply_update",
		"action=select_exit",
		"action=upsert_split_route",
		"action=delete_split_route",
		"action=disable_vpn",
		"defaultEnabled=",
		"killswitch=",
		"alwaysOn=",
		"blockIPv6=",
		"manageDNS=",
		"activeExit=",
		"splitCount=",
	} {
		assert.Contains(t, logs, want)
	}
}

func TestCollectUnderlayPrefixes_IncludesCachedExitNodes(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	l := test.NewLogger()
	exit1 := netip.MustParseAddr("10.42.0.10")
	exit2 := netip.MustParseAddr("10.42.0.11")
	splitExit := netip.MustParseAddr("10.42.0.12")
	discExit := netip.MustParseAddr("10.42.0.13")

	ec, err := newExitClient(exitClientOptions{
		Logger: l,
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exit1, exit2},
			SplitRoutes: []ExitSplitRoute{
				{CIDR: netip.MustParsePrefix("192.168.15.0/24"), Via: splitExit},
			},
		},
		MapNodes: func(_ time.Time) []exitNatMapNode {
			return []exitNatMapNode{
				{VPNAddr: discExit, Name: "f5"},
			}
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ec.Close() })

	lh := &LightHouse{
		l:       l,
		addrMap: make(map[netip.Addr]*RemoteList),
	}
	lhIP := netip.MustParseAddr("10.42.0.1")
	addCached := func(vpnIP netip.Addr, underlay string, markBad bool) {
		rl := lh.QueryCache([]netip.Addr{vpnIP})
		ap := netip.MustParseAddrPort(underlay)
		rl.LearnRemote(lhIP, ap)
		if markBad {
			rl.BlockRemote(ViaSender{UdpAddr: ap})
		}
	}
	addCached(exit1, "135.181.91.94:4242", false)
	addCached(exit2, "185.51.63.89:4242", true) // still included from CopyCache even if temporarily marked bad
	addCached(splitExit, "188.243.53.138:4242", false)
	addCached(discExit, "95.217.10.20:4242", false)

	// Empty hostMap: no exit tunnels established yet (e.g. mid-interface-switch).
	hm := NewHostMapFromConfig(l, config.NewC(l))
	ctrl := &Control{
		f: &Interface{
			hostMap:       hm,
			lightHouse:    lh,
			exitClient:    ec,
			myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.42.0.99")},
			myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
			l:             l,
		},
		l: l,
	}

	got := collectUnderlayPrefixes(ctrl)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("95.217.10.20/32"),
		netip.MustParsePrefix("135.181.91.94/32"),
		netip.MustParsePrefix("185.51.63.89/32"),
		netip.MustParsePrefix("188.243.53.138/32"),
	}, got)
}

func TestVpnPanel_CollectUnderlayPrefixes_ExcludesReportedAliasesAndDockerBridges(t *testing.T) {
	l := test.NewLogger()
	allowAll := func(netip.Addr, *V4AddrPort) bool { return true }

	lhVPN := netip.MustParseAddr("10.42.0.1")
	relayVPN := netip.MustParseAddr("10.42.0.2")
	exitVPN := netip.MustParseAddr("10.42.0.3")
	webServerVPN := netip.MustParseAddr("10.42.0.50")
	relayedPeerVPN := netip.MustParseAddr("10.42.0.51")

	lh := newTestLighthouse()
	lh.myVpnNetworks = []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")}
	configLH := []netip.Addr{lhVPN}
	lh.configLighthouses.Store(&configLH)
	lh.lighthouses.Store(&configLH)
	relays := []netip.Addr{relayVPN}
	lh.relaysForMe.Store(&relays)
	staticSet := map[netip.Addr]struct{}{
		lhVPN:    {},
		relayVPN: {},
	}
	lh.staticList.Store(&staticSet)

	// Static lighthouse & static relay entries in addrMap.
	lhRL := lh.QueryCache([]netip.Addr{lhVPN})
	lhRL.unlockedPrependV4(netip.MustParseAddr("10.42.0.99"), netAddrToProtoV4AddrPort(netip.MustParseAddr("203.0.113.10"), 4242))
	relayRL := lh.QueryCache([]netip.Addr{relayVPN})
	relayRL.unlockedPrependV4(netip.MustParseAddr("10.42.0.99"), netAddrToProtoV4AddrPort(netip.MustParseAddr("203.0.113.11"), 4242))

	// Exit node has one Learned public UDP endpoint AND Reported web VIPs / Docker bridges.
	exitRL := lh.QueryCache([]netip.Addr{exitVPN})
	exitRL.LearnRemote(lhVPN, netip.MustParseAddrPort("135.181.91.94:4242"))
	exitRL.unlockedSetV4(lhVPN, exitVPN, []*V4AddrPort{
		newIp4AndPortFromString("77.234.200.4:4242"),
		newIp4AndPortFromString("172.17.0.1:4242"),
	}, allowAll)

	// Non-essential web server peer has Reported public VIPs & Docker bridges in addrMap.
	webRL := lh.QueryCache([]netip.Addr{webServerVPN})
	webRL.LearnRemote(lhVPN, netip.MustParseAddrPort("198.51.100.77:4242"))
	webRL.unlockedSetV4(lhVPN, webServerVPN, []*V4AddrPort{
		newIp4AndPortFromString("77.234.200.5:4242"),
		newIp4AndPortFromString("172.18.0.1:4242"),
	}, allowAll)

	ec, err := newExitClient(exitClientOptions{
		Logger: l,
		Config: ExitClientConfig{
			Exits: []netip.Addr{exitVPN},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ec.Close() })

	hm := NewHostMapFromConfig(l, config.NewC(l))

	// Active direct peer (e.g. web server tunnel): only CurrentRemote is included, never RemoteAddrs.
	directRL := NewRemoteList([]netip.Addr{webServerVPN}, nil)
	directRL.unlockedSetV4(lhVPN, webServerVPN, []*V4AddrPort{
		newIp4AndPortFromString("77.234.200.4:4242"),
		newIp4AndPortFromString("77.234.200.6:4242"),
		newIp4AndPortFromString("172.17.0.1:4242"),
	}, allowAll)
	directHI := &HostInfo{
		vpnAddrs: []netip.Addr{webServerVPN},
	}
	directHI.SetRemotes(directRL)
	directHI.SetRemote(netip.MustParseAddrPort("198.51.100.88:4242"))
	hm.Hosts[webServerVPN] = directHI

	// Peer pinned to a relay: CurrentRemote must NOT be included as an active direct endpoint.
	pinnedRL := NewRemoteList([]netip.Addr{relayedPeerVPN}, nil)
	pinnedRL.unlockedSetV4(lhVPN, relayedPeerVPN, []*V4AddrPort{
		newIp4AndPortFromString("77.234.200.9:4242"),
	}, allowAll)
	pinnedHI := &HostInfo{
		vpnAddrs: []netip.Addr{relayedPeerVPN},
	}
	pinnedHI.SetRemotes(pinnedRL)
	pinnedHI.SetRemote(netip.MustParseAddrPort("198.51.100.99:4242"))
	pinnedHI.pinRelay(relayVPN)
	hm.Hosts[relayedPeerVPN] = pinnedHI

	ctrl := &Control{
		f: &Interface{
			hostMap:       hm,
			lightHouse:    lh,
			exitClient:    ec,
			myVpnAddrs:    []netip.Addr{netip.MustParseAddr("10.42.0.99")},
			myVpnNetworks: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/24")},
			l:             l,
		},
		l: l,
	}

	got := collectUnderlayPrefixes(ctrl)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("135.181.91.94/32"), // exit Learned endpoint
		netip.MustParsePrefix("198.51.100.88/32"), // active direct CurrentRemote
		netip.MustParsePrefix("203.0.113.10/32"),  // lighthouse static_host_map
		netip.MustParsePrefix("203.0.113.11/32"),  // static_host_map relay
	}, got)
}

func TestVpnPanel_PollGatewayDrainsStaleNetChangeSignal(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	drv := newMockVpnOSDriver()
	drv.setProbeGateway("192.168.0.1", "en8", true)
	p, _ := newTestVpnPanel(t, drv)
	p.mu.Lock()
	p.killswitch = true
	p.lastAppliedGW = "172.20.1.1"
	p.lastAppliedIface = "en0"
	p.mu.Unlock()

	// Queue a stale network-change signal before gateway poll triggers reapply.
	p.OnNetworkChange()
	require.Len(t, p.netChangeCh, 1)

	reapplied := p.pollPhysicalGateway()
	assert.True(t, reapplied)
	p.drainNetChangeCh()
	assert.Empty(t, p.netChangeCh, "stale netChangeCh signal must be drained after pollPhysicalGateway reapply")
}

func TestVpnPanel_PhoneQRZoomUIContract(t *testing.T) {
	html := renderVpnPanelHTML("test-token")

	for _, want := range []string{
		`id="phoneQrImg"`,
		`id="enlargePhoneQrBtn"`,
		`id="phoneQrZoomDialog"`,
		`id="phoneQrZoomCard"`,
		`id="phoneQrZoomImg"`,
		`id="phoneQrZoomCloseBtn"`,
		`data-reissue-phone`,
		`/api/phones/reissue`,
		`#phoneQrImg{background:#fff;padding:16px;border-radius:10px;display:block;max-width:420px;width:100%;height:auto;cursor:zoom-in}`,
		`width:min(85vmin,640px)`,
	} {
		assert.Contains(t, html, want)
	}

	assert.NotContains(t, html, `image-rendering:pixelated`)
	assert.NotContains(t, html, `max-width:280px`)
}

func TestVpnPanel_LoadTestEndpoint(t *testing.T) {
	p, _ := newTestVpnPanel(t, newMockVpnOSDriver())
	h := p.handler()

	// Missing token is rejected by loopback security middleware.
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4288/api/load-test", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Unconfigured runner returns 503.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4288/api/load-test", strings.NewReader(`{}`))
	req.Header.Set("X-Nebula-Token", p.csrfToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	// Wire runner via Control.SetExitLoadRunner.
	p.ctrl.SetExitLoadRunner(func(_ context.Context, body []byte) ([]byte, error) {
		return []byte(`{"network_id":"net1","bytes":` + strings.TrimSpace(string(body)) + `}`), nil
	})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4288/api/load-test", strings.NewReader(`{"bytes":1024}`))
	req.Header.Set("X-Nebula-Token", p.csrfToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "application/json")
	assert.JSONEq(t, `{"network_id":"net1","bytes":{"bytes":1024}}`, rec.Body.String())
}
