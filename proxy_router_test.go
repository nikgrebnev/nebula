package nebula

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingEgressResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	looked  []string
	err     error
}

func (r *recordingEgressResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.looked = append(r.looked, host)
	if r.err != nil {
		return nil, r.err
	}
	addrs, ok := r.records[host]
	if !ok {
		return nil, fmt.Errorf("no such host: %s", host)
	}
	out := make([]netip.Addr, len(addrs))
	copy(out, addrs)
	return out, nil
}

func (r *recordingEgressResolver) lookedUpHosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.looked))
	copy(out, r.looked)
	return out
}

func startTaggedEchoServer(t *testing.T, tag string) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err != nil && n == 0 {
					return
				}
				_, _ = io.WriteString(conn, tag+":"+string(buf[:n]))
				closeWrite(conn)
			}(c)
		}
	}()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	var port int
	_, err = fmt.Sscanf(portStr, "%d", &port)
	require.NoError(t, err)
	return ln, port
}

func startTestEgressProxy(t *testing.T, resolver egressProxyResolver, allowLoopback bool, denyCIDRs []string) (*egressProxy, string) {
	t.Helper()
	l := test.NewLogger()
	pol := &egressProxyPolicy{
		allowSocks5:      true,
		allowHTTPConnect: true,
		maxConns:         64,
		dialTimeout:      2 * time.Second,
		idleTimeout:      2 * time.Second,
		denyTable:        exitNatDefaultDenyTable,
	}
	if denyCIDRs != nil {
		tbl, err := parseExitNatPrefixTable("test.deny_cidrs", denyCIDRs)
		require.NoError(t, err)
		pol.denyTable = tbl
	}
	p, err := newEgressProxy(context.Background(), egressProxyOptions{
		Listen:               "127.0.0.1:0",
		Policy:               pol,
		Logger:               l,
		Resolver:             resolver,
		allowLoopbackForTest: allowLoopback,
	})
	require.NoError(t, err)
	require.NoError(t, p.Start())
	t.Cleanup(func() { _ = p.Close() })
	return p, p.Addr()
}

func allocateLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestProxyRouterConfigValidationAndDomainMatching(t *testing.T) {
	l := test.NewLogger()
	ownIPs := []netip.Addr{
		netip.MustParseAddr("100.64.10.21"),
		netip.MustParseAddr("192.168.110.21"),
	}

	t.Run("disabled by default ignores missing listeners", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString("{}"))
		cfg, err := parseProxyRouterConfig(c, ownIPs)
		require.NoError(t, err)
		assert.False(t, cfg.Enabled)
	})

	t.Run("accepts loopback, RFC1918, ULA, and own overlay IP", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
proxy_router:
  enabled: true
  mark: "0x1b"
  pools:
    f:
      upstreams: ["192.168.110.11:4289", "192.168.110.12:4289"]
    c2:
      upstreams: ["192.168.110.21:4289"]
      strategy: ordered
      warm_standby: false
  listeners:
    - listen: "127.0.0.1:4290"
      default_pool: f
    - listen: "[::1]:4291"
      default_action: direct
    - listen: "172.18.0.1:4292"
      default_action: deny
      rules:
        - pool: c2
          domains: ["VK.COM.", "max.ru"]
        - action: direct
          domains: ["example.org"]
    - listen: "[fd00:10::1]:4293"
    - listen: "100.64.10.21:4294"
      default_pool: f
`))
		cfg, err := parseProxyRouterConfig(c, ownIPs)
		require.NoError(t, err)
		assert.True(t, cfg.Enabled)
		assert.Equal(t, 0x1b, cfg.Policy.mark)
		assert.Equal(t, defaultProxyRouterMaxConns, cfg.Policy.maxConns)
		assert.Equal(t, defaultProxyRouterDialTimeout, cfg.Policy.dialTimeout)
		assert.Equal(t, defaultProxyRouterIdleTimeout, cfg.Policy.idleTimeout)
		assert.Equal(t, defaultProxyRouterFailureCooldown, cfg.Policy.failureCooldown)
		assert.Equal(t, proxyRouterStrategyLowestRTT, cfg.Policy.pools["f"].strategy)
		assert.True(t, cfg.Policy.pools["f"].warmStandby)
		assert.Equal(t, proxyRouterStrategyOrdered, cfg.Policy.pools["c2"].strategy)
		assert.False(t, cfg.Policy.pools["c2"].warmStandby)
		// Default action when neither default_pool nor default_action set is deny.
		assert.Equal(t, proxyRouterActionDeny, cfg.Policy.listeners["[fd00:10::1]:4293"].defaultTarget.action)

		// Domain suffix boundary checks on 172.18.0.1:4292
		lp := cfg.Policy.listeners["172.18.0.1:4292"]
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionPool, pool: "c2"}, lp.route("vk.com", true))
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionPool, pool: "c2"}, lp.route("api.vk.com", true))
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionPool, pool: "c2"}, lp.route("API.VK.COM.", true))
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionDeny}, lp.route("evilvk.com", true))
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionDeny}, lp.route("vk.com.evil.net", true))
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionDirect}, lp.route("sub.example.org", true))
		// IP literal falls through to default
		assert.Equal(t, proxyRouterRouteTarget{action: proxyRouterActionDeny}, lp.route("", false))
	})

	badCases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "rejects wildcard 0.0.0.0",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"0.0.0.0:4290\"\n",
			want: "wildcard",
		},
		{
			name: "rejects wildcard ::",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"[::]:4290\"\n",
			want: "wildcard",
		},
		{
			name: "rejects public IP",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"1.1.1.1:4290\"\n",
			want: "public/non-private",
		},
		{
			name: "rejects port 0",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:0\"\n",
			want: "invalid port",
		},
		{
			name: "rejects duplicate listen",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n    - listen: \"127.0.0.1:4290\"\n",
			want: "duplicates listen",
		},
		{
			name: "rejects unknown default_pool",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      default_pool: missing\n",
			want: "unknown pool",
		},
		{
			name: "rejects ambiguous default_pool and default_action",
			yaml: "proxy_router:\n  enabled: true\n  pools:\n    f:\n      upstreams: [\"192.168.110.11:4289\"]\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      default_pool: f\n      default_action: direct\n",
			want: "mutually exclusive",
		},
		{
			name: "rejects unknown rule pool",
			yaml: "proxy_router:\n  enabled: true\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      rules:\n        - pool: nope\n          domains: [\"vk.com\"]\n",
			want: "unknown pool",
		},
		{
			name: "rejects rule with both pool and action",
			yaml: "proxy_router:\n  enabled: true\n  pools:\n    f:\n      upstreams: [\"192.168.110.11:4289\"]\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      rules:\n        - pool: f\n          action: direct\n          domains: [\"vk.com\"]\n",
			want: "exactly one of pool or action",
		},
		{
			name: "rejects empty pool upstreams",
			yaml: "proxy_router:\n  enabled: true\n  pools:\n    f:\n      upstreams: []\n  listeners:\n    - listen: \"127.0.0.1:4290\"\n      default_pool: f\n",
			want: "must not be empty",
		},
		{
			name: "rejects empty listeners",
			yaml: "proxy_router:\n  enabled: true\n  listeners: []\n",
			want: "must not be empty",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.NewC(l)
			require.NoError(t, c.LoadString(tc.yaml))
			_, err := parseProxyRouterConfig(c, ownIPs)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestProxyRouterEndToEndDedicatedAndDomainRouting(t *testing.T) {
	l := test.NewLogger()

	// Spin up three tagged echo targets so we know which path/exit handled each request.
	_, portExitF := startTaggedEchoServer(t, "exit-f")
	_, portExitC2 := startTaggedEchoServer(t, "exit-c2")
	_, portDirect := startTaggedEchoServer(t, "direct")

	// Exit F and Exit C2 resolve domains on the exit node!
	resF := &recordingEgressResolver{
		records: map[string][]netip.Addr{
			"telegram.org":     {netip.MustParseAddr("127.0.0.1")},
			"api.telegram.org": {netip.MustParseAddr("127.0.0.1")},
			"only-exit-f.test": {netip.MustParseAddr("127.0.0.1")},
		},
	}
	resC2 := &recordingEgressResolver{
		records: map[string][]netip.Addr{
			"vk.com":     {netip.MustParseAddr("127.0.0.1")},
			"api.vk.com": {netip.MustParseAddr("127.0.0.1")},
		},
	}
	resDirect := &recordingEgressResolver{
		records: map[string][]netip.Addr{
			"direct.test": {netip.MustParseAddr("127.0.0.1")},
			"evilvk.com":  {netip.MustParseAddr("127.0.0.1")},
		},
	}

	_, addrExitF := startTestEgressProxy(t, resF, true, []string{})
	_, addrExitC2 := startTestEgressProxy(t, resC2, true, []string{})

	listenDedicated := allocateLoopbackAddr(t)
	listenDomain := allocateLoopbackAddr(t)
	listenDenyDefault := allocateLoopbackAddr(t)

	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  pools:
    f:
      upstreams: ["%s"]
      warm_standby: false
    c2:
      upstreams: ["%s"]
      warm_standby: false
  listeners:
    - listen: "%s"
      default_pool: f
    - listen: "%s"
      default_action: direct
      rules:
        - pool: c2
          domains: ["vk.com"]
        - pool: f
          domains: ["telegram.org"]
    - listen: "%s"
      default_action: deny
      rules:
        - pool: f
          domains: ["telegram.org"]
`, addrExitF, addrExitC2, listenDedicated, listenDomain, listenDenyDefault)))

	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)

	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		Logger:               l,
		Resolver:             resDirect,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// 1. Dedicated pool listener via SOCKS5 ATYP=0x03 domain -> exit F resolves DNS!
	domain := "only-exit-f.test"
	dst := append([]byte{byte(len(domain))}, []byte(domain)...)
	conn, rep := socks5ConnectRaw(t, listenDedicated, socks5CmdConnect, socks5AtypDomain, dst, uint16(portExitF))
	require.Equal(t, byte(socks5RepSucceeded), rep)
	_, err = io.WriteString(conn, "hi-socks5")
	require.NoError(t, err)
	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	_ = conn.Close()
	assert.Equal(t, "exit-f:hi-socks5", string(got))
	assert.Contains(t, resF.lookedUpHosts(), "only-exit-f.test")
	assert.NotContains(t, resDirect.lookedUpHosts(), "only-exit-f.test")

	// 2. Dedicated pool listener via HTTP CONNECT -> exit F resolves DNS via SOCKS5 ATYP 0x03!
	hconn, br, resp := httpConnectRaw(t, listenDedicated, fmt.Sprintf("CONNECT api.telegram.org:%d HTTP/1.1\r\nHost: api.telegram.org:%d\r\n\r\n", portExitF, portExitF))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "hi-http")
	require.NoError(t, err)
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "exit-f:hi-http", string(got))
	assert.Contains(t, resF.lookedUpHosts(), "api.telegram.org")
	assert.NotContains(t, resDirect.lookedUpHosts(), "api.telegram.org")

	// 3. Domain router listener: api.vk.com -> pool c2, telegram.org -> pool f, evilvk.com -> direct!
	hconn, br, resp = httpConnectRaw(t, listenDomain, fmt.Sprintf("CONNECT api.vk.com:%d HTTP/1.1\r\nHost: api.vk.com:%d\r\n\r\n", portExitC2, portExitC2))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "vk")
	require.NoError(t, err)
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "exit-c2:vk", string(got))

	hconn, br, resp = httpConnectRaw(t, listenDomain, fmt.Sprintf("CONNECT evilvk.com:%d HTTP/1.1\r\nHost: evilvk.com:%d\r\n\r\n", portDirect, portDirect))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "direct-ok")
	require.NoError(t, err)
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "direct:direct-ok", string(got))

	// 4. Deny-default listener rejects unmatched domains & IP literals with SOCKS5 0x02 / HTTP 403.
	hconn, _, resp = httpConnectRaw(t, listenDenyDefault, fmt.Sprintf("CONNECT blocked.example:%d HTTP/1.1\r\nHost: blocked.example:%d\r\n\r\n", portDirect, portDirect))
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = hconn.Close()

	sconn, rep := socks5ConnectRaw(t, listenDenyDefault, socks5CmdConnect, socks5AtypIPv4, []byte{127, 0, 0, 1}, uint16(portDirect))
	assert.Equal(t, byte(socks5RepNotAllowed), rep)
	_ = sconn.Close()

	st := pr.Status()
	require.NotNil(t, st)
	assert.True(t, st.Enabled)
	assert.Len(t, st.Listeners, 3)
	assert.Len(t, st.Pools, 2)
	assert.GreaterOrEqual(t, st.PoolConns, int64(3))
	assert.GreaterOrEqual(t, st.DirectConns, int64(1))
	assert.GreaterOrEqual(t, st.Denied, int64(2))
}

func TestProxyRouterSelfPoolShortCircuitAndDirectSSRF(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startTaggedEchoServer(t, "local-direct")

	// Start a sentinel upstream that MUST NOT be dialed when self-pool short-circuits.
	var remoteHits atomic.Int64
	sentinelLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = sentinelLn.Close() })
	go func() {
		for {
			c, err := sentinelLn.Accept()
			if err != nil {
				return
			}
			remoteHits.Add(1)
			_ = c.Close()
		}
	}()

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  deny_cidrs: []
  pools:
    c2:
      upstreams: ["%s", "192.168.110.21:4289"]
      warm_standby: false
  listeners:
    - listen: "%s"
      default_pool: c2
`, sentinelLn.Addr().String(), listenAddr)))

	// Node owns 192.168.110.21, which is a member of pool c2!
	ownIPs := []netip.Addr{netip.MustParseAddr("192.168.110.21")}
	cfg, err := parseProxyRouterConfig(c, ownIPs)
	require.NoError(t, err)

	res := &recordingEgressResolver{
		records: map[string][]netip.Addr{
			"vk.com": {netip.MustParseAddr("127.0.0.1")},
		},
	}
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfg,
		OwnOverlayIPs:        ownIPs,
		Logger:               l,
		Resolver:             res,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT vk.com:%d HTTP/1.1\r\nHost: vk.com:%d\r\n\r\n", echoPort, echoPort))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "no-hairpin")
	require.NoError(t, err)
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()

	assert.Equal(t, "local-direct:no-hairpin", string(got))
	assert.Zero(t, remoteHits.Load(), "self-pool must short-circuit locally without dialing remote upstream")
	st := pr.Status()
	assert.Equal(t, int64(1), st.SelfShortCircuits)
	assert.Equal(t, int64(1), st.DirectConns)
	assert.Equal(t, int64(0), st.PoolConns)
	require.Len(t, st.Pools, 1)
	assert.True(t, st.Pools[0].SelfLocal)

	// Now verify direct-path SSRF denial (default deny_cidrs blocks RFC1918 and loopback).
	listenSSRF := allocateLoopbackAddr(t)
	cSSRF := config.NewC(l)
	require.NoError(t, cSSRF.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  pools:
    c2:
      upstreams: ["192.168.110.21:4289"]
      warm_standby: false
  listeners:
    - listen: "%s"
      default_pool: c2
`, listenSSRF)))
	cfgSSRF, err := parseProxyRouterConfig(cSSRF, ownIPs)
	require.NoError(t, err)

	vpnNet := &bart.Lite{}
	vpnNet.Insert(netip.MustParsePrefix("192.168.110.0/24"))

	prSSRF, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:               cfgSSRF,
		OwnOverlayIPs:        ownIPs,
		VpnNetworks:          vpnNet,
		Logger:               l,
		Resolver:             &recordingEgressResolver{records: map[string][]netip.Addr{"lan.local": {netip.MustParseAddr("10.0.0.5")}}},
		allowLoopbackForTest: false,
	})
	require.NoError(t, err)
	require.NoError(t, prSSRF.Start())
	t.Cleanup(func() { _ = prSSRF.Close() })

	// Loopback denied
	sconn, rep := socks5ConnectRaw(t, listenSSRF, socks5CmdConnect, socks5AtypIPv4, []byte{127, 0, 0, 1}, uint16(echoPort))
	assert.Equal(t, byte(socks5RepNotAllowed), rep)
	_ = sconn.Close()

	// RFC1918 via DNS denied
	hconn, _, resp = httpConnectRaw(t, listenSSRF, "CONNECT lan.local:80 HTTP/1.1\r\nHost: lan.local:80\r\n\r\n")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = hconn.Close()

	// Own overlay network denied
	sconn, rep = socks5ConnectRaw(t, listenSSRF, socks5CmdConnect, socks5AtypIPv4, []byte{192, 168, 110, 11}, 4289)
	assert.Equal(t, byte(socks5RepNotAllowed), rep)
	_ = sconn.Close()
}

func TestProxyRouterFailoverCooldownAndExplicitDenialNoFailover(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startTaggedEchoServer(t, "secondary")

	// Primary upstream is closed (connection refused).
	deadAddr := allocateLoopbackAddr(t)

	// Secondary upstream is a live egress_proxy.
	resSec := &recordingEgressResolver{
		records: map[string][]netip.Addr{
			"ok.test":  {netip.MustParseAddr("127.0.0.1")},
			"lan.test": {netip.MustParseAddr("10.1.2.3")},
		},
	}
	_, addrSec := startTestEgressProxy(t, resSec, true, []string{"10.0.0.0/8"})

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  failure_cooldown: 30s
  pools:
    f:
      upstreams: ["%s", "%s"]
      strategy: ordered
      warm_standby: false
  listeners:
    - listen: "%s"
      default_pool: f
`, deadAddr, addrSec, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)

	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config: cfg,
		Logger: l,
		Now:    nowFn,
	})
	require.NoError(t, err)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { _ = pr.Close() })

	// First request hits dead primary -> fails over to secondary!
	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT ok.test:%d HTTP/1.1\r\nHost: ok.test:%d\r\n\r\n", echoPort, echoPort))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "first")
	require.NoError(t, err)
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "secondary:first", string(got))
	assert.Equal(t, int64(1), pr.Status().Failovers)

	// Second request while primary is in cooldown -> goes straight to secondary (Failovers stays 1!).
	hconn, br, resp = httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT ok.test:%d HTTP/1.1\r\nHost: ok.test:%d\r\n\r\n", echoPort, echoPort))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "second")
	require.NoError(t, err)
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "secondary:second", string(got))
	assert.Equal(t, int64(1), pr.Status().Failovers)

	// Upstream explicit 0x02 denial MUST NOT trigger failover or cooldown!
	hconn, _, resp = httpConnectRaw(t, listenAddr, "CONNECT lan.test:80 HTTP/1.1\r\nHost: lan.test:80\r\n\r\n")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = hconn.Close()
	assert.Equal(t, int64(1), pr.Status().Failovers)
	secAP := netip.MustParseAddrPort(addrSec)
	assert.False(t, pr.isInCooldown(secAP, nowFn()))

	// Advance clock past failure_cooldown -> primary is tried again and fails over (Failovers becomes 2).
	clockMu.Lock()
	curTime = curTime.Add(31 * time.Second)
	clockMu.Unlock()

	hconn, br, resp = httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT ok.test:%d HTTP/1.1\r\nHost: ok.test:%d\r\n\r\n", echoPort, echoPort))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "third")
	require.NoError(t, err)
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "secondary:third", string(got))
	assert.Equal(t, int64(2), pr.Status().Failovers)
}

func TestProxyRouterLowestRTTAndWarmStandby(t *testing.T) {
	l := test.NewLogger()
	_, portSlow := startTaggedEchoServer(t, "slow")
	_, portFast := startTaggedEchoServer(t, "fast")

	// Bind two egress_proxy servers on distinct loopback IPs (127.0.0.1 and 127.0.0.2? Note: macOS loopback only has 127.0.0.1 by default!).
	// We test ranking directly with distinct IPs via rankUpstreams + E2E with real proxies via IP/port probing!
	// Even better: test both rankUpstreams (distinct overlay IPs + warm_standby) AND E2E lowest-RTT preference!
	resSlow := &recordingEgressResolver{records: map[string][]netip.Addr{"target.test": {netip.MustParseAddr("127.0.0.1")}}}
	resFast := &recordingEgressResolver{records: map[string][]netip.Addr{"target.test": {netip.MustParseAddr("127.0.0.1")}}}
	_, addrSlow := startTestEgressProxy(t, resSlow, true, []string{})
	_, addrFast := startTestEgressProxy(t, resFast, true, []string{})

	// First: deterministic unit test of rankUpstreams with distinct overlay IPs + WarmPeer.
	c := config.NewC(l)
	listenAddr := allocateLoopbackAddr(t)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  pools:
    f:
      upstreams: ["192.168.110.11:4289", "192.168.110.12:4289", "192.168.110.13:4289", "192.168.110.14:4289"]
      strategy: lowest_rtt
      warm_standby: true
    c2:
      upstreams: ["192.168.110.21:4289", "192.168.110.22:4289"]
      warm_standby: true
  listeners:
    - listen: "%s"
      default_pool: f
`, listenAddr)))
	ownIPs := []netip.Addr{netip.MustParseAddr("192.168.110.21")}
	cfg, err := parseProxyRouterConfig(c, ownIPs)
	require.NoError(t, err)

	healthByIP := map[netip.Addr]exitPeerHealth{
		netip.MustParseAddr("192.168.110.11"): {HasTunnel: true, Reachable: true, RTTMs: 85},
		netip.MustParseAddr("192.168.110.12"): {HasTunnel: true, Reachable: true, RTTMs: 14},
		netip.MustParseAddr("192.168.110.13"): {HasTunnel: true, Reachable: false, BulkState: "cut", RTTMs: 5},
		netip.MustParseAddr("192.168.110.14"): {HasTunnel: true, Reachable: true, RTTMs: 42},
	}
	var warmMu sync.Mutex
	var warmed []netip.Addr
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:        cfg,
		OwnOverlayIPs: ownIPs,
		Logger:        l,
		Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
			return healthByIP[ip]
		},
		WarmPeer: func(ip netip.Addr) {
			warmMu.Lock()
			warmed = append(warmed, ip)
			warmMu.Unlock()
		},
	})
	require.NoError(t, err)

	ranked := pr.rankUpstreams(cfg.Policy.pools["f"], time.Now())
	require.Len(t, ranked, 4)
	// Healthy ordered by lowest RTT: .12 (14ms), .14 (42ms), .11 (85ms); unhealthy .13 last!
	assert.Equal(t, "192.168.110.12:4289", ranked[0].upstream.addr)
	assert.Equal(t, "192.168.110.14:4289", ranked[1].upstream.addr)
	assert.Equal(t, "192.168.110.11:4289", ranked[2].upstream.addr)
	assert.Equal(t, "192.168.110.13:4289", ranked[3].upstream.addr)

	// warmStandbyPools skips primary (.12, already warm) and self-pool (c2), warms top 2 standbys (.14 and .11).
	pr.warmStandbyPools()
	warmMu.Lock()
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("192.168.110.14"),
		netip.MustParseAddr("192.168.110.11"),
	}, warmed)
	warmMu.Unlock()

	// Second: E2E lowest-RTT preference using IPv4 127.0.0.1 (slow) vs IPv6 [::1] (fast) if IPv6 loopback available.
	if ln6, err6 := net.Listen("tcp6", "[::1]:0"); err6 == nil {
		_ = ln6.Close()
		pol6 := &egressProxyPolicy{
			allowSocks5:      true,
			allowHTTPConnect: true,
			maxConns:         32,
			dialTimeout:      2 * time.Second,
			idleTimeout:      2 * time.Second,
			denyTable:        &bart.Lite{},
		}
		p6, err := newEgressProxy(context.Background(), egressProxyOptions{
			Listen:               "[::1]:0",
			Policy:               pol6,
			Logger:               l,
			Resolver:             resFast,
			allowLoopbackForTest: true,
		})
		require.NoError(t, err)
		require.NoError(t, p6.Start())
		t.Cleanup(func() { _ = p6.Close() })

		listenRTT := allocateLoopbackAddr(t)
		cRTT := config.NewC(l)
		require.NoError(t, cRTT.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  pools:
    f:
      upstreams: ["%s", "%s"]
      strategy: lowest_rtt
      warm_standby: false
  listeners:
    - listen: "%s"
      default_pool: f
`, addrSlow, p6.Addr(), listenRTT)))
		cfgRTT, err := parseProxyRouterConfig(cRTT, nil)
		require.NoError(t, err)

		prRTT, err := newProxyRouter(context.Background(), proxyRouterOptions{
			Config: cfgRTT,
			Logger: l,
			Probe: func(ip netip.Addr, _ time.Time) exitPeerHealth {
				if ip == netip.MustParseAddr("::1") {
					return exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 9}
				}
				return exitPeerHealth{HasTunnel: true, Reachable: true, RTTMs: 95}
			},
		})
		require.NoError(t, err)
		require.NoError(t, prRTT.Start())
		t.Cleanup(func() { _ = prRTT.Close() })

		hconn, br, resp := httpConnectRaw(t, listenRTT, fmt.Sprintf("CONNECT target.test:%d HTTP/1.1\r\nHost: target.test:%d\r\n\r\n", portFast, portFast))
		require.Equal(t, http.StatusOK, resp.StatusCode)
		_, err = io.WriteString(hconn, "rtt")
		require.NoError(t, err)
		got, err := io.ReadAll(br)
		require.NoError(t, err)
		_ = hconn.Close()
		assert.Equal(t, "fast:rtt", string(got))
		assert.NotContains(t, resSlow.lookedUpHosts(), "target.test")
		assert.Contains(t, resFast.lookedUpHosts(), "target.test")
	}
	_ = addrFast
	_ = portSlow
}

func TestProxyRouterSIGHUPReloadAndCleanClose(t *testing.T) {
	l := test.NewLogger()
	_, portA := startTaggedEchoServer(t, "pool-a")
	_, portB := startTaggedEchoServer(t, "pool-b")

	resA := &recordingEgressResolver{records: map[string][]netip.Addr{"app.test": {netip.MustParseAddr("127.0.0.1")}}}
	resB := &recordingEgressResolver{records: map[string][]netip.Addr{"app.test": {netip.MustParseAddr("127.0.0.1")}}}
	_, addrA := startTestEgressProxy(t, resA, true, []string{})
	_, addrB := startTestEgressProxy(t, resB, true, []string{})

	listenAddr := allocateLoopbackAddr(t)
	c := config.NewC(l)
	require.NoError(t, c.LoadString(fmt.Sprintf(`
proxy_router:
  enabled: true
  pools:
    p1:
      upstreams: ["%s"]
      warm_standby: true
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - pool: p1
          domains: ["app.test"]
`, addrA, listenAddr)))
	cfg, err := parseProxyRouterConfig(c, nil)
	require.NoError(t, err)

	baseGoroutines := runtime.NumGoroutine()
	pr, err := newProxyRouter(context.Background(), proxyRouterOptions{
		Config:       cfg,
		Logger:       l,
		WarmPeer:     func(netip.Addr) {},
		WarmInterval: 20 * time.Millisecond,
	})
	require.NoError(t, err)
	c.RegisterReloadCallback(pr.ReloadConfig)
	require.NoError(t, pr.Start())

	// Before reload: app.test -> addrA
	hconn, br, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT app.test:%d HTTP/1.1\r\nHost: app.test:%d\r\n\r\n", portA, portA))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "v1")
	require.NoError(t, err)
	got, err := io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "pool-a:v1", string(got))

	// Live SIGHUP reload: switch pool p1 upstream to addrB and add a deny rule -> NO restart required!
	res := c.ReloadConfigString(fmt.Sprintf(`
proxy_router:
  enabled: true
  pools:
    p1:
      upstreams: ["%s"]
      warm_standby: true
  listeners:
    - listen: "%s"
      default_action: deny
      rules:
        - action: deny
          domains: ["blocked.test"]
        - pool: p1
          domains: ["app.test"]
`, addrB, listenAddr))
	assert.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.False(t, res.RestartRequired)

	// After reload: app.test -> addrB, blocked.test -> 403
	hconn, br, resp = httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT app.test:%d HTTP/1.1\r\nHost: app.test:%d\r\n\r\n", portB, portB))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_, err = io.WriteString(hconn, "v2")
	require.NoError(t, err)
	got, err = io.ReadAll(br)
	require.NoError(t, err)
	_ = hconn.Close()
	assert.Equal(t, "pool-b:v2", string(got))

	hconn, _, resp = httpConnectRaw(t, listenAddr, "CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	_ = hconn.Close()

	// Invalid reload fails cleanly and retains working policy.
	badRes := c.ReloadConfigString(fmt.Sprintf(`
proxy_router:
  enabled: true
  listeners:
    - listen: "%s"
      default_pool: nonexistent
`, listenAddr))
	assert.True(t, badRes.Failed)

	// Changing listener bind address marks RestartRequired.
	newListen := allocateLoopbackAddr(t)
	restartRes := c.ReloadConfigString(fmt.Sprintf(`
proxy_router:
  enabled: true
  pools:
    p1:
      upstreams: ["%s"]
      warm_standby: true
  listeners:
    - listen: "%s"
      default_pool: p1
`, addrB, newListen))
	assert.False(t, restartRes.Failed)
	assert.True(t, restartRes.RestartRequired)

	// Open an idle relayed connection and verify Close() tears down everything cleanly with zero leaks.
	holdLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = holdLn.Close() })
	var holdPort int
	_, hpStr, _ := net.SplitHostPort(holdLn.Addr().String())
	_, _ = fmt.Sscanf(hpStr, "%d", &holdPort)
	go func() {
		c, err := holdLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	}()

	idleConn, _, resp := httpConnectRaw(t, listenAddr, fmt.Sprintf("CONNECT app.test:%d HTTP/1.1\r\nHost: app.test:%d\r\n\r\n", holdPort, holdPort))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	done := make(chan error, 1)
	go func() { done <- pr.Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("proxyRouter.Close() timed out waiting for goroutines")
	}
	_ = idleConn.Close()

	// Allow runtime scheduler a brief moment to reap closed accept/relay goroutines.
	require.Eventually(t, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	}, 2*time.Second, 20*time.Millisecond)
}
