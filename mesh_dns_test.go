package nebula

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/slackhq/nebula/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMeshDNS_ParseConfigValidation(t *testing.T) {
	t.Run("defaults when absent", func(t *testing.T) {
		c := config.NewC(nil)
		cfg, err := parseMeshDNSConfig(c)
		require.NoError(t, err)
		assert.False(t, cfg.Enabled)
		assert.Equal(t, "127.0.0.1:5353", cfg.Listen)
		assert.Equal(t, "mesh", cfg.Domain)
		assert.Equal(t, []string{"1.1.1.1:53", "8.8.8.8:53"}, cfg.Upstreams)
		assert.Equal(t, 60*time.Second, cfg.MinTTL)
		assert.Equal(t, time.Hour, cfg.MaxTTL)
		assert.Equal(t, 30*time.Second, cfg.HostTTL)
	})

	t.Run("valid full yaml config with single string and list hosts", func(t *testing.T) {
		c := config.NewC(nil)
		require.NoError(t, c.LoadString(`
mesh_dns:
  enabled: true
  listen: "127.0.0.1:5353"
  domain: "mesh"
  upstreams: ["1.1.1.1:53", "8.8.8.8:53"]
  hosts:
    gw-eu-1: "10.100.0.3"
    db.dc1.mesh: ["10.100.0.4", "fd00:100::4"]
  exit_groups:
    eu_fast: ["10.100.0.3", "10.100.0.4"]
  domain_routes:
    - pattern: "*.example-work.org"
      exit_group: "eu_fast"
    - pattern: "*.local-bank.example"
      action: "direct"
    - pattern: "specific.example.org"
      exit_ip: "10.100.0.3"
  min_ttl: 60s
  max_ttl: 1h
  host_ttl: 30s
`))
		cfg, err := parseMeshDNSConfig(c)
		require.NoError(t, err)
		assert.True(t, cfg.Enabled)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.100.0.3")}, cfg.Hosts["gw-eu-1"])
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.100.0.4"), netip.MustParseAddr("fd00:100::4")}, cfg.Hosts["db.dc1.mesh"])
		assert.Len(t, cfg.ExitGroups["eu_fast"], 2)
		assert.Len(t, cfg.DomainRoutes, 3)
	})

	invalidCases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid pattern",
			yaml: `
mesh_dns:
  domain_routes:
    - pattern: "bad.*.example.org"
      action: "direct"
`,
		},
		{
			name: "conflicting action direct and exit_group",
			yaml: `
mesh_dns:
  exit_groups:
    eu_fast: ["10.100.0.3"]
  domain_routes:
    - pattern: "*.example.org"
      action: "direct"
      exit_group: "eu_fast"
`,
		},
		{
			name: "conflicting action direct and exit_ip",
			yaml: `
mesh_dns:
  domain_routes:
    - pattern: "*.example.org"
      action: "direct"
      exit_ip: "10.100.0.3"
`,
		},
		{
			name: "unknown exit_group",
			yaml: `
mesh_dns:
  domain_routes:
    - pattern: "*.example.org"
      exit_group: "missing_group"
`,
		},
		{
			name: "invalid exit_ip",
			yaml: `
mesh_dns:
  domain_routes:
    - pattern: "*.example.org"
      exit_ip: "not-an-ip"
`,
		},
		{
			name: "invalid upstream addr",
			yaml: `
mesh_dns:
  upstreams: ["invalid-upstream"]
`,
		},
		{
			name: "min_ttl greater than max_ttl",
			yaml: `
mesh_dns:
  min_ttl: 2m
  max_ttl: 1m
`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.NewC(nil)
			require.NoError(t, c.LoadString(tc.yaml))
			_, err := parseMeshDNSConfig(c)
			assert.Error(t, err)
		})
	}
}

func TestMeshDNS_InternalMeshDomainResolutionNoUpstreamLeak(t *testing.T) {
	var upstreamCalls atomic.Int32
	m, err := NewMeshDNS(MeshDNSConfig{
		Enabled: true,
		Domain:  "mesh",
		HostTTL: 30 * time.Second,
		Hosts: map[string][]netip.Addr{
			"gw-eu-1":     {netip.MustParseAddr("10.100.0.3")},
			"dual":        {netip.MustParseAddr("10.100.0.4"), netip.MustParseAddr("fd00:100::4")},
			"db.dc1.mesh": {netip.MustParseAddr("10.100.0.5")},
		},
	}, MeshDNSOptions{
		UpstreamExchange: func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			return nil, nil
		},
	})
	require.NoError(t, err)

	// 1. A query for short host under .mesh
	req := new(dns.Msg)
	req.SetQuestion("GW-EU-1.MESH.", dns.TypeA)
	resp := m.HandleQuery(context.Background(), req)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.True(t, resp.Authoritative)
	require.Len(t, resp.Answer, 1)
	aRR := resp.Answer[0].(*dns.A)
	assert.Equal(t, "10.100.0.3", aRR.A.String())
	assert.Equal(t, uint32(30), aRR.Hdr.Ttl)

	// 2. IPv4-only host queried for AAAA -> NODATA (NOERROR + empty answer, not NXDOMAIN)
	req = new(dns.Msg)
	req.SetQuestion("gw-eu-1.mesh.", dns.TypeAAAA)
	resp = m.HandleQuery(context.Background(), req)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.True(t, resp.Authoritative)
	assert.Empty(t, resp.Answer)

	// 3. Multi-label host db.dc1.mesh
	req = new(dns.Msg)
	req.SetQuestion("db.dc1.mesh.", dns.TypeA)
	resp = m.HandleQuery(context.Background(), req)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "10.100.0.5", resp.Answer[0].(*dns.A).A.String())

	// 4. Dual-stack AAAA and ANY
	req = new(dns.Msg)
	req.SetQuestion("dual.mesh.", dns.TypeAAAA)
	resp = m.HandleQuery(context.Background(), req)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "fd00:100::4", resp.Answer[0].(*dns.AAAA).AAAA.String())

	req = new(dns.Msg)
	req.SetQuestion("dual.mesh.", dns.TypeANY)
	resp = m.HandleQuery(context.Background(), req)
	assert.Len(t, resp.Answer, 2)

	// 5. Unknown *.mesh name -> NXDOMAIN immediately, NEVER forwarded upstream
	req = new(dns.Msg)
	req.SetQuestion("missing-node.mesh.", dns.TypeA)
	resp = m.HandleQuery(context.Background(), req)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeNameError, resp.Rcode)
	assert.True(t, resp.Authoritative)
	assert.Empty(t, resp.Answer)

	assert.Equal(t, int32(0), upstreamCalls.Load(), "internal *.mesh queries must never reach upstream DNS")
}

func TestMeshDNS_PatternMatchingPrecedence(t *testing.T) {
	exit1 := netip.MustParseAddr("10.100.0.3")
	exit2 := netip.MustParseAddr("10.100.0.4")
	m, err := NewMeshDNS(MeshDNSConfig{
		ExitGroups: map[string][]netip.Addr{
			"eu_fast": {exit1},
		},
		DomainRoutes: []MeshDomainRoute{
			// Deliberately put broader wildcard first to verify precedence is order-independent.
			{Pattern: "*.example.org", ExitGroup: "eu_fast"},
			{Pattern: ".sub.example.org", ExitIP: exit2},
			{Pattern: "api.sub.example.org", Action: "direct"},
		},
	}, MeshDNSOptions{})
	require.NoError(t, err)

	// Exact match beats both wildcards.
	r, ok := m.MatchDomainRoute("API.SUB.EXAMPLE.ORG.")
	require.True(t, ok)
	assert.Equal(t, "direct", r.Action)

	// Longer wildcard (.sub.example.org) beats shorter wildcard (*.example.org), including apex sub.example.org.
	r, ok = m.MatchDomainRoute("v1.sub.example.org.")
	require.True(t, ok)
	assert.Equal(t, exit2, r.ExitIP)

	r, ok = m.MatchDomainRoute("sub.example.org.")
	require.True(t, ok)
	assert.Equal(t, exit2, r.ExitIP)

	// Wildcard *.example.org matches both subdomains and apex example.org.
	r, ok = m.MatchDomainRoute("www.example.org.")
	require.True(t, ok)
	assert.Equal(t, "eu_fast", r.ExitGroup)

	r, ok = m.MatchDomainRoute("example.org")
	require.True(t, ok)
	assert.Equal(t, "eu_fast", r.ExitGroup)

	// Partial suffix does NOT match.
	_, ok = m.MatchDomainRoute("notexample.org")
	assert.False(t, ok)
}

func TestMeshDNS_DomainRoutingAndSplitTableInjection(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	exitDefault := netip.MustParseAddr("10.100.0.1")
	exitEU1 := netip.MustParseAddr("10.100.0.3")
	exitEU2 := netip.MustParseAddr("10.100.0.4")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitDefault},
		},
		Now: getNow,
	})
	require.NoError(t, err)

	type call struct {
		qname      string
		targetExit netip.Addr
	}
	var calls []call

	m, err := NewMeshDNS(MeshDNSConfig{
		Enabled: true,
		MinTTL:  60 * time.Second,
		MaxTTL:  1 * time.Hour,
		ExitGroups: map[string][]netip.Addr{
			"eu_fast": {exitEU1, exitEU2},
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "*.example-work.org", ExitGroup: "eu_fast"},
			{Pattern: "*.local-bank.example", Action: "direct"},
			{Pattern: "specific.example.org", ExitIP: exitEU2},
		},
	}, MeshDNSOptions{
		ExitClient: ec,
		Now:        getNow,
		UpstreamExchange: func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
			q := req.Question[0]
			calls = append(calls, call{qname: normalizeDNSName(q.Name), targetExit: targetExit})
			resp := new(dns.Msg)
			resp.SetReply(req)
			switch normalizeDNSName(q.Name) {
			case "portal.example-work.org":
				// TTL 10s should be clamped up to MinTTL (60s).
				resp.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: net.ParseIP("198.51.100.50")},
					&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 86400}, AAAA: net.ParseIP("2001:db8:1::50")},
				}
			case "auth.local-bank.example":
				resp.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("203.0.113.80")},
				}
			case "specific.example.org":
				resp.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("198.51.100.77")},
				}
			case "unmatched.example.net":
				resp.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.44")},
				}
			}
			return resp, nil
		},
	})
	require.NoError(t, err)

	// 1. exit_group route: UpstreamExchange receives exitEU1 and IPs route via exitEU1.
	q := new(dns.Msg)
	q.SetQuestion("portal.example-work.org.", dns.TypeA)
	resp := m.HandleQuery(context.Background(), q)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	require.Len(t, calls, 1)
	assert.Equal(t, exitEU1, calls[0].targetExit)

	gw, handled := ec.RouteFor(netip.MustParseAddr("198.51.100.50"))
	assert.True(t, handled)
	assert.Equal(t, exitEU1, gw)
	gw, handled = ec.RouteFor(netip.MustParseAddr("2001:db8:1::50"))
	assert.True(t, handled)
	assert.Equal(t, exitEU1, gw)

	// 2. direct route: UpstreamExchange receives zero targetExit and RouteFor returns (zero, true) bypassing default exit.
	q = new(dns.Msg)
	q.SetQuestion("auth.local-bank.example.", dns.TypeA)
	resp = m.HandleQuery(context.Background(), q)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.False(t, calls[1].targetExit.IsValid())

	gw, handled = ec.RouteFor(netip.MustParseAddr("203.0.113.80"))
	assert.True(t, handled)
	assert.False(t, gw.IsValid(), "direct domain route must bypass default exit")

	// 3. exit_ip route: UpstreamExchange receives exitEU2 and IP routes via exitEU2.
	q = new(dns.Msg)
	q.SetQuestion("specific.example.org.", dns.TypeA)
	resp = m.HandleQuery(context.Background(), q)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.Equal(t, exitEU2, calls[2].targetExit)

	gw, handled = ec.RouteFor(netip.MustParseAddr("198.51.100.77"))
	assert.True(t, handled)
	assert.Equal(t, exitEU2, gw)

	// 4. Unmatched domain does NOT inject into splitTable (falls back to default exit).
	q = new(dns.Msg)
	q.SetQuestion("unmatched.example.net.", dns.TypeA)
	resp = m.HandleQuery(context.Background(), q)
	require.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.False(t, calls[3].targetExit.IsValid())
	gw, handled = ec.RouteFor(netip.MustParseAddr("192.0.2.44"))
	assert.True(t, handled)
	assert.Equal(t, exitDefault, gw)

	// 5. Clamped MinTTL (60s): 198.51.100.50 (raw 10s -> clamped to 60s) expires at +60s, while 2001:db8:1::50 (clamped to 1h) stays.
	advance(60 * time.Second)
	removed := ec.PruneDynamicSplitRoutes(getNow())
	assert.Equal(t, 1, removed)

	gw, _ = ec.RouteFor(netip.MustParseAddr("198.51.100.50"))
	assert.Equal(t, exitDefault, gw, "expired dynamic route should revert to default exit")
	gw, _ = ec.RouteFor(netip.MustParseAddr("2001:db8:1::50"))
	assert.Equal(t, exitEU1, gw, "MaxTTL-clamped entry should still be active")
}

func TestMeshDNS_HotReloadHostsGroupsAndRoutes(t *testing.T) {
	exit1 := netip.MustParseAddr("10.100.0.3")
	exit2 := netip.MustParseAddr("10.100.0.4")

	m, err := NewMeshDNS(MeshDNSConfig{
		Domain: "mesh",
		Hosts: map[string][]netip.Addr{
			"alpha": {netip.MustParseAddr("10.100.0.10")},
		},
		ExitGroups: map[string][]netip.Addr{
			"g1": {exit1},
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "*.example.org", ExitGroup: "g1"},
		},
	}, MeshDNSOptions{})
	require.NoError(t, err)

	// UpdateHosts swaps live host records.
	m.UpdateHosts(map[string][]netip.Addr{
		"beta": {netip.MustParseAddr("10.100.0.20")},
	})
	req := new(dns.Msg)
	req.SetQuestion("alpha.mesh.", dns.TypeA)
	assert.Equal(t, dns.RcodeNameError, m.HandleQuery(context.Background(), req).Rcode)

	req.SetQuestion("beta.mesh.", dns.TypeA)
	resp := m.HandleQuery(context.Background(), req)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "10.100.0.20", resp.Answer[0].(*dns.A).A.String())

	// UpdateDomainRoutes rejects unknown exit_group without clobbering existing routes.
	err = m.UpdateDomainRoutes([]MeshDomainRoute{{Pattern: "*.example.org", ExitGroup: "unknown"}})
	assert.Error(t, err)
	r, ok := m.MatchDomainRoute("app.example.org")
	require.True(t, ok)
	assert.Equal(t, "g1", r.ExitGroup)

	// UpdateExitGroups + UpdateDomainRoutes applies cleanly.
	m.UpdateExitGroups(map[string][]netip.Addr{"g2": {exit2}})
	require.NoError(t, m.UpdateDomainRoutes([]MeshDomainRoute{{Pattern: "*.example.org", ExitGroup: "g2"}}))
	r, ok = m.MatchDomainRoute("app.example.org")
	require.True(t, ok)
	assert.Equal(t, "g2", r.ExitGroup)

	// ReloadConfig updates domain and routes atomically.
	require.NoError(t, m.ReloadConfig(MeshDNSConfig{
		Domain: "internal",
		Hosts: map[string][]netip.Addr{
			"gw": {netip.MustParseAddr("10.100.0.99")},
		},
	}))
	req.SetQuestion("gw.internal.", dns.TypeA)
	resp = m.HandleQuery(context.Background(), req)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "10.100.0.99", resp.Answer[0].(*dns.A).A.String())
}

func TestMeshDNS_LocalUDPTCPListenersAndCleanShutdown(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	exit1 := netip.MustParseAddr("10.100.0.3")
	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: false,
			Exits:          []netip.Addr{exit1},
		},
	})
	require.NoError(t, err)

	m, err := NewMeshDNS(MeshDNSConfig{
		Enabled: true,
		Listen:  "127.0.0.1:0",
		Domain:  "mesh",
		Hosts: map[string][]netip.Addr{
			"nas": {netip.MustParseAddr("10.100.0.50")},
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "*.example.org", ExitIP: exit1},
		},
	}, MeshDNSOptions{
		ExitClient: ec,
		UpstreamExchange: func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("198.51.100.90")},
			}
			return resp, nil
		},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	require.NoError(t, m.Start(ctx))
	addr := m.BoundAddr()
	require.NotEmpty(t, addr)

	// Query over UDP.
	udpClient := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("nas.mesh.", dns.TypeA)
	resp, _, err := udpClient.Exchange(q, addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "10.100.0.50", resp.Answer[0].(*dns.A).A.String())

	// Query over TCP.
	tcpClient := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	q2 := new(dns.Msg)
	q2.SetQuestion("svc.example.org.", dns.TypeA)
	resp2, _, err := tcpClient.Exchange(q2, addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, resp2.Rcode)
	require.Len(t, resp2.Answer, 1)
	assert.Equal(t, "198.51.100.90", resp2.Answer[0].(*dns.A).A.String())

	gw, handled := ec.RouteFor(netip.MustParseAddr("198.51.100.90"))
	assert.True(t, handled)
	assert.Equal(t, exit1, gw)

	// Clean idempotent shutdown.
	require.NoError(t, m.Close())
	require.NoError(t, m.Close())
}

func TestMeshDNS_SecuritySafetySmugglingAndFailClosed(t *testing.T) {
	exit1 := netip.MustParseAddr("10.100.0.3")
	exit2 := netip.MustParseAddr("10.100.0.4")
	selfIP := netip.MustParseAddr("10.100.0.10")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exit1},
		},
		IsSelf: func(ip netip.Addr) bool { return ip == selfIP },
	})
	require.NoError(t, err)

	// 1. Fail-closed defaultMeshDNSUpstreamExchange when targetExit is valid.
	mFailClosed, err := NewMeshDNS(MeshDNSConfig{
		Enabled: true,
		ExitGroups: map[string][]netip.Addr{
			"eu": {selfIP, exit2}, // selfIP must be skipped by defaultPickExit -> selects exit2
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "*.example.org", ExitGroup: "eu"},
		},
	}, MeshDNSOptions{
		ExitClient: ec,
		// No custom UpstreamExchange -> uses defaultMeshDNSUpstreamExchange
	})
	require.NoError(t, err)

	req := new(dns.Msg)
	req.SetQuestion("app.example.org.", dns.TypeA)
	resp := mFailClosed.HandleQuery(context.Background(), req)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeServerFailure, resp.Rcode, "exit-routed query without exit-aware UpstreamExchange must fail closed")

	// 2. Multi-question smuggling -> FORMERR.
	multiQ := new(dns.Msg)
	multiQ.Question = []dns.Question{
		{Name: "a.example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "b.example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	assert.Equal(t, dns.RcodeFormatError, mFailClosed.HandleQuery(context.Background(), multiQ).Rcode)
	assert.Equal(t, dns.RcodeFormatError, mFailClosed.HandleQuery(context.Background(), new(dns.Msg)).Rcode)

	// 3. CNAME + multi-A + unsafe IP filtering (loopback, link-local, ::ffff:0.0.0.0, self, exit, mesh host).
	var upstreamCalls atomic.Int32
	var lastTarget netip.Addr
	m, err := NewMeshDNS(MeshDNSConfig{
		Enabled: true,
		Domain:  "mesh",
		Hosts: map[string][]netip.Addr{
			"nas": {netip.MustParseAddr("198.51.100.250")},
		},
		ExitGroups: map[string][]netip.Addr{
			"eu": {selfIP, exit2},
		},
		DomainRoutes: []MeshDomainRoute{
			{Pattern: "*.example.org", ExitGroup: "eu"},
			{Pattern: "direct.example.net", Action: "direct"},
		},
	}, MeshDNSOptions{
		ExitClient:                  ec,
		RouteUnmatchedViaActiveExit: true,
		UpstreamExchange: func(ctx context.Context, req *dns.Msg, targetExit netip.Addr, upstreams []string) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			lastTarget = targetExit
			r := new(dns.Msg)
			r.SetReply(req)
			qname := req.Question[0].Name
			r.Answer = []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120}, Target: "edge.example.org."},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("127.0.0.1")},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("169.254.10.10")},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("255.255.255.255")},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("10.100.0.10")},    // self
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("10.100.0.4")},     // exit2
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("198.51.100.250")}, // mesh host
				&dns.AAAA{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120}, AAAA: net.ParseIP("::ffff:192.0.2.99")},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("198.51.100.11")},
				&dns.A{Hdr: dns.RR_Header{Name: "edge.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.ParseIP("198.51.100.12")},
			}
			return r, nil
		},
	})
	require.NoError(t, err)

	// *.mesh CNAME and TXT never reach upstream.
	qCNAME := new(dns.Msg)
	qCNAME.SetQuestion("nas.mesh.", dns.TypeCNAME)
	respCNAME := m.HandleQuery(context.Background(), qCNAME)
	assert.Equal(t, dns.RcodeSuccess, respCNAME.Rcode)
	assert.Empty(t, respCNAME.Answer)

	qTXT := new(dns.Msg)
	qTXT.SetQuestion("missing.mesh.", dns.TypeTXT)
	assert.Equal(t, dns.RcodeNameError, m.HandleQuery(context.Background(), qTXT).Rcode)
	assert.Equal(t, int32(0), upstreamCalls.Load())

	// Query matching exit_group (skips selfIP, uses exit2) + CNAME + multi-A + unsafe IP filter.
	qCDN := new(dns.Msg)
	qCDN.SetQuestion("cdn.example.org.", dns.TypeA)
	respCDN := m.HandleQuery(context.Background(), qCDN)
	assert.Equal(t, dns.RcodeSuccess, respCDN.Rcode)
	assert.Equal(t, exit2, lastTarget)

	for _, safeIP := range []string{"198.51.100.11", "198.51.100.12"} {
		gw, _ := ec.RouteFor(netip.MustParseAddr(safeIP))
		assert.Equal(t, exit2, gw)
	}
	// None of the unsafe/protected/4in6 IPs should have been diverted to exit2.
	for _, blocked := range []string{"127.0.0.1", "169.254.10.10", "192.0.2.99", "10.100.0.4", "198.51.100.250"} {
		gw, _ := ec.RouteFor(netip.MustParseAddr(blocked))
		assert.NotEqual(t, exit2, gw, "blocked IP %s must not be dynamically routed via exit2", blocked)
	}

	// RouteUnmatchedViaActiveExit sends unmatched queries via activeExit (exit1),
	// while explicit action=direct sends targetExit=zero.
	qUnmatched := new(dns.Msg)
	qUnmatched.SetQuestion("other.example.net.", dns.TypeA)
	m.HandleQuery(context.Background(), qUnmatched)
	assert.Equal(t, exit1, lastTarget)

	qDirect := new(dns.Msg)
	qDirect.SetQuestion("direct.example.net.", dns.TypeA)
	m.HandleQuery(context.Background(), qDirect)
	assert.False(t, lastTarget.IsValid())

	// Emptying exit_groups causes SERVFAIL without leaking upstream.
	prevCalls := upstreamCalls.Load()
	m.UpdateExitGroups(map[string][]netip.Addr{})
	respEmpty := m.HandleQuery(context.Background(), qCDN)
	assert.Equal(t, dns.RcodeServerFailure, respEmpty.Rcode)
	assert.Equal(t, prevCalls, upstreamCalls.Load())
}

func TestMeshDNS_ConcurrentStartCloseRace(t *testing.T) {
	ignore := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, ignore)

	for range 10 {
		m, err := NewMeshDNS(MeshDNSConfig{
			Enabled: true,
			Listen:  "127.0.0.1:0",
		}, MeshDNSOptions{})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = m.Start(ctx)
		}()
		go func() {
			defer wg.Done()
			_ = m.Close()
		}()
		wg.Wait()
		cancel()
		require.NoError(t, m.Close())
	}
}
