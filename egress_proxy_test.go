package nebula

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubEgressResolver struct {
	mu      sync.RWMutex
	records map[string][]netip.Addr
	err     error
}

func (r *stubEgressResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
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

func startLocalEchoServer(t *testing.T, network, addr string) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen(network, addr)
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
				_, _ = io.Copy(conn, conn)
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

func socks5ConnectRaw(t *testing.T, proxyAddr string, cmd byte, atyp byte, dst []byte, port uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Method greeting: VER=5, NMETHODS=1, NO AUTH=0
	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	var methodRep [2]byte
	_, err = io.ReadFull(conn, methodRep[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x05), methodRep[0])
	require.Equal(t, byte(0x00), methodRep[1])

	// Request
	req := make([]byte, 0, 4+len(dst)+2)
	req = append(req, 0x05, cmd, 0x00, atyp)
	req = append(req, dst...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	req = append(req, pb[:]...)
	_, err = conn.Write(req)
	require.NoError(t, err)

	var repHdr [4]byte
	_, err = io.ReadFull(conn, repHdr[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x05), repHdr[0])
	switch repHdr[3] {
	case 0x01:
		var skip [6]byte
		_, err = io.ReadFull(conn, skip[:])
	case 0x04:
		var skip [18]byte
		_, err = io.ReadFull(conn, skip[:])
	case 0x03:
		var dlen [1]byte
		_, err = io.ReadFull(conn, dlen[:])
		if err == nil {
			skip := make([]byte, int(dlen[0])+2)
			_, err = io.ReadFull(conn, skip)
		}
	}
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Time{})
	return conn, repHdr[1]
}

func httpConnectRaw(t *testing.T, proxyAddr, rawReq string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	_, err = io.WriteString(conn, rawReq)
	require.NoError(t, err)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Time{})
	return conn, br, resp
}

func TestEgressProxyConfigValidationAndReload(t *testing.T) {
	l := test.NewLogger()
	ownIPs := []netip.Addr{
		netip.MustParseAddr("192.168.110.11"),
		netip.MustParseAddr("fd00:110::11"),
	}

	t.Run("disabled by default ignores missing listen", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString("{}"))
		cfg, err := parseEgressProxyConfig(c, ownIPs)
		require.NoError(t, err)
		assert.False(t, cfg.Enabled)
	})

	t.Run("accepts own overlay IPv4 and IPv6 and defaults", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
egress_proxy:
  enabled: true
  listen: "192.168.110.11:4289"
  mark: "0x2a"
`))
		cfg, err := parseEgressProxyConfig(c, ownIPs)
		require.NoError(t, err)
		assert.True(t, cfg.Enabled)
		assert.Equal(t, "192.168.110.11:4289", cfg.Listen)
		assert.True(t, cfg.Policy.allowSocks5)
		assert.True(t, cfg.Policy.allowHTTPConnect)
		assert.Equal(t, 0x2a, cfg.Policy.mark)
		assert.Equal(t, defaultEgressProxyMaxConns, cfg.Policy.maxConns)
		assert.Equal(t, defaultEgressProxyDialTimeout, cfg.Policy.dialTimeout)
		assert.Equal(t, defaultEgressProxyIdleTimeout, cfg.Policy.idleTimeout)
		assert.Equal(t, exitNatDefaultDenyTable, cfg.Policy.denyTable)

		c6 := config.NewC(l)
		require.NoError(t, c6.LoadString(`
egress_proxy:
  enabled: true
  listen: "[fd00:110::11]:4289"
  deny_cidrs: []
`))
		cfg6, err := parseEgressProxyConfig(c6, ownIPs)
		require.NoError(t, err)
		assert.Equal(t, "[fd00:110::11]:4289", cfg6.Listen)
		assert.NotNil(t, cfg6.Policy.denyTable)
		assert.False(t, cfg6.Policy.denyTable.Contains(netip.MustParseAddr("10.0.0.1")))
	})

	t.Run("rejects wildcard, non-overlay, malformed listen, and both protocols disabled", func(t *testing.T) {
		cases := []struct {
			name string
			yaml string
		}{
			{"missing listen", "egress_proxy:\n  enabled: true\n"},
			{"empty listen", "egress_proxy:\n  enabled: true\n  listen: \"\"\n"},
			{"wildcard ipv4", "egress_proxy:\n  enabled: true\n  listen: \"0.0.0.0:4289\"\n"},
			{"wildcard ipv6", "egress_proxy:\n  enabled: true\n  listen: \"[::]:4289\"\n"},
			{"empty host", "egress_proxy:\n  enabled: true\n  listen: \":4289\"\n"},
			{"loopback non-overlay", "egress_proxy:\n  enabled: true\n  listen: \"127.0.0.1:4289\"\n"},
			{"other overlay ip", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.12:4289\"\n"},
			{"ipv4 mapped ipv6", "egress_proxy:\n  enabled: true\n  listen: \"[::ffff:192.168.110.11]:4289\"\n"},
			{"hostname not ip", "egress_proxy:\n  enabled: true\n  listen: \"localhost:4289\"\n"},
			{"port zero", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:0\"\n"},
			{"port too high", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:70000\"\n"},
			{"both protocols false", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  allow_socks5: false\n  allow_http_connect: false\n"},
			{"zero max_conns", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  max_conns: 0\n"},
			{"negative mark", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  mark: -1\n"},
			{"bad allow_cidrs", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  allow_cidrs: [\"bad-cidr\"]\n"},
			{"bad deny_cidrs", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  deny_cidrs: [\"bad-cidr\"]\n"},
			{"zero dial_timeout", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  dial_timeout: \"0s\"\n"},
			{"bad idle_timeout", "egress_proxy:\n  enabled: true\n  listen: \"192.168.110.11:4289\"\n  idle_timeout: \"notaduration\"\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := config.NewC(l)
				require.NoError(t, c.LoadString(tc.yaml))
				_, err := parseEgressProxyConfig(c, ownIPs)
				assert.Error(t, err)
			})
		}
	})

	t.Run("SIGHUP reload updates reloadable fields and flags startup-only changes", func(t *testing.T) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
egress_proxy:
  enabled: true
  listen: "192.168.110.11:4289"
  mark: 10
  max_conns: 100
`))
		cfg, err := parseEgressProxyConfig(c, ownIPs)
		require.NoError(t, err)

		vpnNets := new(bart.Lite)
		vpnNets.Insert(netip.MustParsePrefix("192.168.110.0/24"))

		proxy, err := newEgressProxy(context.Background(), egressProxyOptions{
			Listen:      cfg.Listen,
			Policy:      cfg.Policy,
			VpnNetworks: vpnNets,
			Logger:      l,
		})
		require.NoError(t, err)
		defer proxy.Close()
		c.RegisterReloadCallback(proxy.ReloadConfig)

		// Default deny_cidrs blocks RFC1918; unconditional denies always block loopback/overlay.
		pol := proxy.policy.Load()
		assert.False(t, proxy.isIPAllowed(pol, netip.MustParseAddr("10.1.2.3")))
		assert.False(t, proxy.isIPAllowed(pol, netip.MustParseAddr("192.168.110.22")))
		assert.False(t, proxy.isIPAllowed(pol, netip.MustParseAddr("127.0.0.1")))
		assert.True(t, proxy.isIPAllowed(pol, netip.MustParseAddr("1.1.1.1")))

		// Reload deny_cidrs, allow_cidrs, mark, max_conns.
		res := c.ReloadConfigString(`
egress_proxy:
  enabled: true
  listen: "192.168.110.11:4289"
  allow_cidrs:
    - "10.0.0.0/8"
    - "1.1.1.0/24"
  deny_cidrs: []
  mark: "0x100"
  max_conns: 256
  dial_timeout: "5s"
  idle_timeout: "2m"
`)
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.False(t, res.RestartRequired)

		pol2 := proxy.policy.Load()
		assert.Equal(t, 0x100, pol2.mark)
		assert.Equal(t, 256, pol2.maxConns)
		assert.Equal(t, 5*time.Second, pol2.dialTimeout)
		assert.Equal(t, 2*time.Minute, pol2.idleTimeout)
		assert.True(t, proxy.isIPAllowed(pol2, netip.MustParseAddr("10.1.2.3")))
		assert.True(t, proxy.isIPAllowed(pol2, netip.MustParseAddr("1.1.1.1")))
		assert.False(t, proxy.isIPAllowed(pol2, netip.MustParseAddr("8.8.8.8")))
		// Unconditional denies STILL apply even with deny_cidrs: [] and broad allow_cidrs.
		for _, ip := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "192.168.110.22"} {
			assert.False(t, proxy.isIPAllowed(pol2, netip.MustParseAddr(ip)), "expected %s unconditionally denied", ip)
		}

		// Invalid reload fails cleanly and keeps previous policy.
		res = c.ReloadConfigString(`
egress_proxy:
  enabled: true
  listen: "192.168.110.11:4289"
  allow_socks5: false
  allow_http_connect: false
`)
		require.NoError(t, res.Err)
		assert.True(t, res.Failed)
		assert.Equal(t, 256, proxy.policy.Load().maxConns)

		// Changing startup-only listen flags RestartRequired.
		res = c.ReloadConfigString(`
egress_proxy:
  enabled: true
  listen: "192.168.110.11:9999"
  max_conns: 512
`)
		require.NoError(t, res.Err)
		assert.False(t, res.Failed)
		assert.True(t, res.RestartRequired)
		assert.Equal(t, 512, proxy.policy.Load().maxConns)
	})
}

func TestEgressProxyEndToEndSocks5AndHTTPConnect(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startLocalEchoServer(t, "tcp4", "127.0.0.1:0")

	resolver := &stubEgressResolver{
		records: map[string][]netip.Addr{
			"echo.example.test": {netip.MustParseAddr("127.0.0.1")},
			// Mixed denied + allowed: proxy must skip 10.0.0.1 (denied) and connect to 127.0.0.1 (allowed in test mode).
			"mixed.example.test": {
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("127.0.0.1"),
			},
			// All denied: proxy must return 403 / 0x02 without dialing.
			"blocked.example.test": {
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("192.168.110.50"),
			},
		},
	}

	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("192.168.110.0/24"))

	pol := &egressProxyPolicy{
		allowSocks5:      true,
		allowHTTPConnect: true,
		denyTable:        exitNatDefaultDenyTable,
		maxConns:         64,
		dialTimeout:      3 * time.Second,
		idleTimeout:      30 * time.Second,
	}

	proxy, err := newEgressProxy(context.Background(), egressProxyOptions{
		Listen:               "127.0.0.1:0",
		Policy:               pol,
		VpnNetworks:          vpnNets,
		Logger:               l,
		Resolver:             resolver,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, proxy.Start())
	defer proxy.Close()

	proxyAddr := proxy.Addr()

	t.Run("SOCKS5 IPv4 CONNECT", func(t *testing.T) {
		conn, rep := socks5ConnectRaw(t, proxyAddr, socks5CmdConnect, socks5AtypIPv4, []byte{127, 0, 0, 1}, uint16(echoPort))
		defer conn.Close()
		require.Equal(t, byte(socks5RepSucceeded), rep)

		payload := "hello-socks5-ipv4"
		_, err := io.WriteString(conn, payload)
		require.NoError(t, err)
		closeWrite(conn)

		got, err := io.ReadAll(conn)
		require.NoError(t, err)
		assert.Equal(t, payload, string(got))
	})

	t.Run("SOCKS5 Domain CONNECT", func(t *testing.T) {
		domain := "echo.example.test"
		dst := append([]byte{byte(len(domain))}, []byte(domain)...)
		conn, rep := socks5ConnectRaw(t, proxyAddr, socks5CmdConnect, socks5AtypDomain, dst, uint16(echoPort))
		defer conn.Close()
		require.Equal(t, byte(socks5RepSucceeded), rep)

		payload := "hello-socks5-domain"
		_, err := io.WriteString(conn, payload)
		require.NoError(t, err)
		closeWrite(conn)

		got, err := io.ReadAll(conn)
		require.NoError(t, err)
		assert.Equal(t, payload, string(got))
	})

	t.Run("SOCKS5 Domain mixed denied and allowed IPs succeeds", func(t *testing.T) {
		domain := "mixed.example.test"
		dst := append([]byte{byte(len(domain))}, []byte(domain)...)
		conn, rep := socks5ConnectRaw(t, proxyAddr, socks5CmdConnect, socks5AtypDomain, dst, uint16(echoPort))
		defer conn.Close()
		require.Equal(t, byte(socks5RepSucceeded), rep)

		_, err := io.WriteString(conn, "mixed-ok")
		require.NoError(t, err)
		closeWrite(conn)
		got, err := io.ReadAll(conn)
		require.NoError(t, err)
		assert.Equal(t, "mixed-ok", string(got))
	})

	t.Run("HTTP CONNECT on same listener port with pipelined data", func(t *testing.T) {
		req := fmt.Sprintf("CONNECT echo.example.test:%d HTTP/1.1\r\nHost: echo.example.test:%d\r\nUser-Agent: test\r\n\r\npipelined-bytes", echoPort, echoPort)
		conn, br, resp := httpConnectRaw(t, proxyAddr, req)
		defer conn.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		_, err := io.WriteString(conn, "+more")
		require.NoError(t, err)
		closeWrite(conn)

		got, err := io.ReadAll(br)
		require.NoError(t, err)
		assert.Equal(t, "pipelined-bytes+more", string(got))
	})

	t.Run("SOCKS5 UDP ASSOCIATE returns 0x07 Command not supported", func(t *testing.T) {
		conn, rep := socks5ConnectRaw(t, proxyAddr, 0x03, socks5AtypIPv4, []byte{0, 0, 0, 0}, 0)
		defer conn.Close()
		assert.Equal(t, byte(socks5RepCmdNotSupported), rep)
	})

	t.Run("HTTP non-CONNECT returns 405 and malformed returns 400", func(t *testing.T) {
		conn, _, resp := httpConnectRaw(t, proxyAddr, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
		conn.Close()
		assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)

		conn2, _, resp2 := httpConnectRaw(t, proxyAddr, "GARBAGE\r\n\r\n")
		conn2.Close()
		assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	})

	t.Run("SSRF all-denied domain and overlay IP rejected with 403 and 0x02", func(t *testing.T) {
		beforeDenied := proxy.Status().Denied

		// HTTP CONNECT -> blocked domain
		conn, _, resp := httpConnectRaw(t, proxyAddr, "CONNECT blocked.example.test:443 HTTP/1.1\r\nHost: blocked.example.test:443\r\n\r\n")
		conn.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)

		// HTTP CONNECT -> overlay IP literal
		conn2, _, resp2 := httpConnectRaw(t, proxyAddr, "CONNECT 192.168.110.22:443 HTTP/1.1\r\nHost: 192.168.110.22:443\r\n\r\n")
		conn2.Close()
		assert.Equal(t, http.StatusForbidden, resp2.StatusCode)

		// SOCKS5 -> blocked domain
		domain := "blocked.example.test"
		dst := append([]byte{byte(len(domain))}, []byte(domain)...)
		conn3, rep := socks5ConnectRaw(t, proxyAddr, socks5CmdConnect, socks5AtypDomain, dst, 443)
		conn3.Close()
		assert.Equal(t, byte(socks5RepNotAllowed), rep)

		// SOCKS5 -> RFC1918 literal
		conn4, rep4 := socks5ConnectRaw(t, proxyAddr, socks5CmdConnect, socks5AtypIPv4, []byte{10, 0, 0, 5}, 443)
		conn4.Close()
		assert.Equal(t, byte(socks5RepNotAllowed), rep4)

		assert.Equal(t, beforeDenied+4, proxy.Status().Denied)
	})

	st := proxy.Status()
	assert.True(t, st.Enabled)
	assert.Equal(t, proxyAddr, st.Listen)
	assert.GreaterOrEqual(t, st.Socks5Conns, int64(5))
	assert.GreaterOrEqual(t, st.HTTPConnectConns, int64(3))
}

func TestEgressProxySSRFAndAllowCIDRsAndDialControl(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startLocalEchoServer(t, "tcp4", "127.0.0.1:0")

	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("192.168.110.0/24"))

	t.Run("loopback denied without test flag", func(t *testing.T) {
		pol := &egressProxyPolicy{
			allowSocks5:      true,
			allowHTTPConnect: true,
			denyTable:        new(bart.Lite), // even with deny_cidrs: []
			maxConns:         16,
			dialTimeout:      2 * time.Second,
			idleTimeout:      10 * time.Second,
		}
		proxy, err := newEgressProxy(context.Background(), egressProxyOptions{
			Listen:      "127.0.0.1:0",
			Policy:      pol,
			VpnNetworks: vpnNets,
			Logger:      l,
			Resolver: &stubEgressResolver{
				records: map[string][]netip.Addr{
					"rebind.example.test": {netip.MustParseAddr("127.0.0.1")},
				},
			},
			allowLoopbackForTest: false,
		})
		require.NoError(t, err)
		require.NoError(t, proxy.Start())
		defer proxy.Close()

		// HTTP CONNECT to 127.0.0.1 -> 403
		conn, _, resp := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort))
		conn.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode)

		// HTTP CONNECT to domain resolving to 127.0.0.1 -> 403
		conn2, _, resp2 := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT rebind.example.test:%d HTTP/1.1\r\nHost: rebind.example.test:%d\r\n\r\n", echoPort, echoPort))
		conn2.Close()
		assert.Equal(t, http.StatusForbidden, resp2.StatusCode)

		// SOCKS5 to 127.0.0.1 -> 0x02
		conn3, rep := socks5ConnectRaw(t, proxy.Addr(), socks5CmdConnect, socks5AtypIPv4, []byte{127, 0, 0, 1}, uint16(echoPort))
		conn3.Close()
		assert.Equal(t, byte(socks5RepNotAllowed), rep)

		// Direct dialControl check (proves connect-time DNS-rebinding defense).
		ctrl := proxy.dialControl(pol)
		assert.True(t, errors.Is(ctrl("tcp4", "127.0.0.1:80", nil), errEgressProxyDenied))
		assert.True(t, errors.Is(ctrl("tcp6", "[::1]:80", nil), errEgressProxyDenied))
		assert.True(t, errors.Is(ctrl("tcp4", "192.168.110.5:80", nil), errEgressProxyDenied))
		assert.NoError(t, ctrl("tcp4", "1.1.1.1:443", nil))
	})

	t.Run("allow_cidrs restricts destinations", func(t *testing.T) {
		allowTbl, _, err := parseExitNatAllowTable("test", []string{"127.0.0.1/32"})
		require.NoError(t, err)
		pol := &egressProxyPolicy{
			allowSocks5:      true,
			allowHTTPConnect: true,
			hasAllowList:     true,
			allowTable:       allowTbl,
			denyTable:        exitNatDefaultDenyTable,
			maxConns:         16,
			dialTimeout:      2 * time.Second,
			idleTimeout:      10 * time.Second,
		}
		proxy, err := newEgressProxy(context.Background(), egressProxyOptions{
			Listen:               "127.0.0.1:0",
			Policy:               pol,
			VpnNetworks:          vpnNets,
			Logger:               l,
			allowLoopbackForTest: true,
		})
		require.NoError(t, err)
		require.NoError(t, proxy.Start())
		defer proxy.Close()

		// Allowed IP succeeds
		conn, _, resp := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort))
		conn.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)

		// Non-matching IP is denied (403)
		conn2, _, resp2 := httpConnectRaw(t, proxy.Addr(), "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n")
		conn2.Close()
		assert.Equal(t, http.StatusForbidden, resp2.StatusCode)

		// Non-matching IP via SOCKS5 is denied (0x02)
		conn3, rep := socks5ConnectRaw(t, proxy.Addr(), socks5CmdConnect, socks5AtypIPv4, []byte{1, 1, 1, 1}, 443)
		conn3.Close()
		assert.Equal(t, byte(socks5RepNotAllowed), rep)
	})
}

func TestEgressProxyMaxConnsAndCleanShutdown(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startLocalEchoServer(t, "tcp4", "127.0.0.1:0")

	pol := &egressProxyPolicy{
		allowSocks5:      true,
		allowHTTPConnect: true,
		denyTable:        exitNatDefaultDenyTable,
		maxConns:         1,
		dialTimeout:      2 * time.Second,
		idleTimeout:      30 * time.Second,
	}

	baseGoroutines := runtime.NumGoroutine()

	proxy, err := newEgressProxy(context.Background(), egressProxyOptions{
		Listen:               "127.0.0.1:0",
		Policy:               pol,
		Logger:               l,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, proxy.Start())

	// Hold 1 active connection (fills max_conns=1).
	heldConn, _, resp := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort))
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Second HTTP CONNECT must be rejected with 503 Service Unavailable.
	connHTTP, _, respHTTP := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort))
	connHTTP.Close()
	assert.Equal(t, http.StatusServiceUnavailable, respHTTP.StatusCode)

	// Second SOCKS5 CONNECT must be rejected with 0x01 General failure.
	connS5, repS5 := socks5ConnectRaw(t, proxy.Addr(), socks5CmdConnect, socks5AtypIPv4, []byte{127, 0, 0, 1}, uint16(echoPort))
	connS5.Close()
	assert.Equal(t, byte(socks5RepGeneralFailure), repS5)

	assert.Equal(t, int64(2), proxy.Status().Rejected)
	assert.Equal(t, int64(1), proxy.Status().ActiveConns)

	// Close() while an active tunnel is still open must tear everything down cleanly without hanging.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- proxy.Close()
	}()

	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("egressProxy.Close() hung with active connection")
	}
	_ = heldConn.Close()

	// Listener must no longer accept connections.
	_, dialErr := net.DialTimeout("tcp", proxy.Addr(), 200*time.Millisecond)
	assert.Error(t, dialErr)

	// Active connection counter must return to 0 and goroutines should not leak.
	assert.Equal(t, int64(0), proxy.Status().ActiveConns)
	assert.Eventually(t, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	}, 2*time.Second, 20*time.Millisecond)
}

func TestEgressProxyProtocolToggle(t *testing.T) {
	l := test.NewLogger()
	_, echoPort := startLocalEchoServer(t, "tcp4", "127.0.0.1:0")

	pol := &egressProxyPolicy{
		allowSocks5:      false,
		allowHTTPConnect: true,
		denyTable:        exitNatDefaultDenyTable,
		maxConns:         16,
		dialTimeout:      2 * time.Second,
		idleTimeout:      10 * time.Second,
	}
	proxy, err := newEgressProxy(context.Background(), egressProxyOptions{
		Listen:               "127.0.0.1:0",
		Policy:               pol,
		Logger:               l,
		allowLoopbackForTest: true,
	})
	require.NoError(t, err)
	require.NoError(t, proxy.Start())
	defer proxy.Close()

	// SOCKS5 disabled -> method reply 0x05 0xff
	conn, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
	require.NoError(t, err)
	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	var rep [2]byte
	_, err = io.ReadFull(conn, rep[:])
	require.NoError(t, err)
	conn.Close()
	assert.Equal(t, [2]byte{0x05, 0xff}, rep)

	// HTTP CONNECT still works
	c2, _, resp := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort))
	c2.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Swap policy to SOCKS5-only
	pol2 := *pol
	pol2.allowSocks5 = true
	pol2.allowHTTPConnect = false
	proxy.policy.Store(&pol2)

	c3, _, resp3 := httpConnectRaw(t, proxy.Addr(), fmt.Sprintf("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoPort, echoPort))
	c3.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp3.StatusCode)

	c4, rep4 := socks5ConnectRaw(t, proxy.Addr(), socks5CmdConnect, socks5AtypIPv4, []byte{127, 0, 0, 1}, uint16(echoPort))
	c4.Close()
	assert.Equal(t, byte(socks5RepSucceeded), rep4)
	assert.True(t, strings.HasPrefix(proxy.Addr(), "127.0.0.1:"))
}

func TestEgressProxyHTTPConnectHeaderLimit(t *testing.T) {
	buildReq := func(count int) string {
		var b strings.Builder
		b.WriteString("CONNECT echo.example.test:443 HTTP/1.1\r\n")
		for i := 0; i < count; i++ {
			fmt.Fprintf(&b, "X-H-%d: v\r\n", i)
		}
		b.WriteString("\r\n")
		return b.String()
	}

	method, target, err := readHTTPConnectRequest(bufio.NewReader(strings.NewReader(buildReq(egressProxyMaxHeaders))))
	require.NoError(t, err)
	assert.Equal(t, "CONNECT", method)
	assert.Equal(t, "echo.example.test:443", target)

	_, _, err = readHTTPConnectRequest(bufio.NewReader(strings.NewReader(buildReq(egressProxyMaxHeaders + 1))))
	assert.ErrorIs(t, err, errEgressProxyBadReq)
}
