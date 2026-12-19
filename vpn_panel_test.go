package nebula

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
		extIP: vpnExternalIPResult{IP: "198.51.100.7", ElapsedMs: 42},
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
