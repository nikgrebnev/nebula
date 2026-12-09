//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
)

// rosterPKI is one CA and the keys of every node, so a restarted network gets
// the very same certificates: the cache of a node is only meaningful if the
// lighthouses it names come back with the identity they had.
type rosterPKI struct {
	ca    cert.Certificate
	nodes map[string]rosterIdent
}

type rosterIdent struct {
	crt cert.Certificate
	key []byte
}

func newRosterPKI() *rosterPKI {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})
	p := &rosterPKI{ca: ca, nodes: map[string]rosterIdent{}}
	for name, spec := range map[string]struct {
		ip     string
		groups []string
	}{
		"lh1":  {"10.128.0.1/24", []string{"lh"}},
		"lh2":  {"10.128.0.2/24", []string{"lh"}},
		"me":   {"10.128.0.3/24", nil},
		"them": {"10.128.0.4/24", nil},
	} {
		c, _, key, _ := cert_test.NewTestCert(cert.Version1, cert.Curve_CURVE25519, ca, caKey, name, time.Now(), time.Now().Add(5*time.Minute),
			[]netip.Prefix{netip.MustParsePrefix(spec.ip)}, nil, spec.groups)
		p.nodes[name] = rosterIdent{crt: c, key: key}
	}
	return p
}

func (p *rosterPKI) server(name string, o m) (*nebula.Control, netip.Addr, netip.AddrPort) {
	id := p.nodes[name]
	c, nets, udpAddr, _ := newServer([]cert.Certificate{p.ca}, []cert.Certificate{id.crt}, id.key, o)
	return c, nets[0].Addr(), udpAddr
}

// rosterOnlyTestAddrs keeps the addresses a node reports to the ones the test
// router knows: a real interface address of the machine would be routed nowhere.
var rosterOnlyTestAddrs = m{"10.0.0.0/24": true, "::/0": false}

type rosterNetwork struct {
	r                  *router.R
	lh1, lh2, me, them *nebula.Control
	lh1Vpn, lh2Vpn     netip.Addr
	meVpn, themVpn     netip.Addr
	lh1Udp             netip.AddrPort
	cachePath          string
	startedLh1         bool
}

func rosterEntryYaml(vpn netip.Addr, udp netip.AddrPort) m {
	return m{"vpn": vpn.String(), "addrs": []string{udp.String()}}
}

// rosterNet builds the four nodes of the scenario. When startLh1 is false lh1
// exists (the router needs its address) but is never started, so it never
// answers anyone, which is what a lighthouse that is down looks like.
func rosterNet(t *testing.T, pki *rosterPKI, cacheDir string, startLh1, meLearns bool) *rosterNetwork {
	t.Helper()
	n := &rosterNetwork{cachePath: filepath.Join(cacheDir, "lighthouses.json"), startedLh1: startLh1}

	var lh1Udp, lh2Udp, themUdp netip.AddrPort
	// Addresses follow from the vpn address, so they are known before the
	// nodes exist and the rosters can name them.
	lh1Udp = netip.MustParseAddrPort("10.0.0.1:4242")
	lh2Udp = netip.MustParseAddrPort("10.0.0.2:4242")
	themUdp = netip.MustParseAddrPort("10.0.0.4:4242")
	lh1V, lh2V, themV := netip.MustParseAddr("10.128.0.1"), netip.MustParseAddr("10.128.0.2"), netip.MustParseAddr("10.128.0.4")

	lhOpts := func(roster []m) m {
		return m{"lighthouse": m{"am_lighthouse": true, "interval": 1, "roster": roster, "local_allow_list": rosterOnlyTestAddrs}}
	}
	// them is in lh1's roster on purpose: it has no lh group and must be rejected.
	var got1, got2 netip.AddrPort
	n.lh1, n.lh1Vpn, got1 = pki.server("lh1", lhOpts([]m{rosterEntryYaml(lh1V, lh1Udp), rosterEntryYaml(lh2V, lh2Udp), rosterEntryYaml(themV, themUdp)}))
	n.lh2, n.lh2Vpn, got2 = pki.server("lh2", lhOpts([]m{rosterEntryYaml(lh1V, lh1Udp), rosterEntryYaml(lh2V, lh2Udp)}))
	n.lh1Udp = got1
	if got1 != lh1Udp || got2 != lh2Udp {
		t.Fatalf("test addresses drifted: %v %v", got1, got2)
	}

	lighthouse := m{"hosts": []string{lh1V.String()}, "interval": 1, "local_allow_list": rosterOnlyTestAddrs}
	if meLearns {
		lighthouse["roster_group"] = "lh"
		lighthouse["roster_cache"] = n.cachePath
	}
	n.me, n.meVpn, _ = pki.server("me", m{
		"static_host_map": m{lh1V.String(): []string{lh1Udp.String()}},
		"lighthouse":      lighthouse,
	})
	n.them, n.themVpn, _ = pki.server("them", m{
		"static_host_map": m{lh2V.String(): []string{lh2Udp.String()}},
		"lighthouse":      m{"hosts": []string{lh2V.String()}, "interval": 1, "local_allow_list": rosterOnlyTestAddrs},
	})

	n.r = router.NewR(t, n.lh1, n.lh2, n.me, n.them)
	if startLh1 {
		n.lh1.Start()
	}
	n.lh2.Start()
	n.me.Start()
	n.them.Start()
	return n
}

func (n *rosterNetwork) stop() {
	n.me.Stop()
	n.them.Stop()
	n.lh2.Stop()
	if n.startedLh1 {
		n.lh1.Stop()
	}
}

// dropLh1 cuts every packet to and from lh1's address: it is dead for everyone.
func (n *rosterNetwork) dropLh1() router.ExitFunc {
	return func(p *udp.Packet, c *nebula.Control) router.ExitType {
		if c == n.lh1 || p.From == n.lh1Udp {
			return router.Drop
		}
		return router.KeepRouting
	}
}

func lighthouseDump(c *nebula.Control) string {
	var sb strings.Builder
	for _, l := range c.Lighthouses() {
		fmt.Fprintf(&sb, "%+v\n", l)
	}
	return sb.String()
}

// routeUntil keeps the router turning (never sleeping) until cond holds.
func (n *rosterNetwork) routeUntil(limit time.Duration, f router.ExitFunc, cond func() bool) bool {
	if f == nil {
		f = func(*udp.Packet, *nebula.Control) router.ExitType { return router.KeepRouting }
	}
	end := time.Now().Add(limit)
	for time.Now().Before(end) {
		n.r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, f)
		if cond() {
			return true
		}
	}
	return cond()
}

func (n *rosterNetwork) lighthouse(c *nebula.Control, vpn netip.Addr) (nebula.ControlLighthouse, bool) {
	for _, l := range c.Lighthouses() {
		if l.VpnAddr == vpn {
			return l, true
		}
	}
	return nebula.ControlLighthouse{}, false
}

func (n *rosterNetwork) waitLh2(t *testing.T, source string, f router.ExitFunc) {
	t.Helper()
	ok := n.routeUntil(30*time.Second, f, func() bool {
		l, found := n.lighthouse(n.me, n.lh2Vpn)
		return found && l.State == "active" && l.Source == source
	})
	if !ok {
		t.Fatalf("me did not learn lh2 as active/%s:\n%s", source, lighthouseDump(n.me))
	}
}

func (n *rosterNetwork) assertThemReached(t *testing.T, f router.ExitFunc) {
	t.Helper()
	n.me.InjectTunPacket(BuildTunUDPPacket(n.themVpn, 80, n.meVpn, 80, []byte("Hi them")))
	var p []byte
	n.routeUntil(20*time.Second, f, func() bool {
		p = n.them.GetFromTun(false)
		return p != nil
	})
	if p == nil {
		t.Fatalf("them was never reached without lh1:\n%s", lighthouseDump(n.me))
	}
	assertUdpPacket(t, []byte("Hi them"), p, n.meVpn, n.themVpn, 80, 80)
}

// learnPhase is the common start: me, configured with lh1 only, learns lh2
// and rejects the roster's bogus entry for them.
func (n *rosterNetwork) learnPhase(t *testing.T) {
	t.Helper()
	n.me.InjectTunPacket(BuildTunUDPPacket(n.lh1Vpn, 80, n.meVpn, 80, []byte("wake")))
	n.waitLh2(t, "roster", nil)

	l, _ := n.lighthouse(n.me, n.lh2Vpn)
	// lh1 told us about lh2; once the tunnel is up lh2 lists itself too, so
	// From may hold both by now.
	if !slices.Contains(l.From, n.lh1Vpn) {
		t.Fatalf("lh2 should have come from lh1:\n%s", lighthouseDump(n.me))
	}
	ok := n.routeUntil(30*time.Second, nil, func() bool {
		x, found := n.lighthouse(n.me, n.themVpn)
		return found && x.State == "rejected"
	})
	if !ok {
		t.Fatalf("them (no lh group) was not rejected:\n%s", lighthouseDump(n.me))
	}
	if n.me.GetHostInfoByVpnAddr(n.lh2Vpn, false) == nil {
		t.Fatalf("no tunnel from me to lh2:\n%s", lighthouseDump(n.me))
	}
}

func (n *rosterNetwork) waitCache(t *testing.T) {
	t.Helper()
	ok := n.routeUntil(10*time.Second, n.dropLh1(), func() bool {
		b, err := os.ReadFile(n.cachePath)
		return err == nil && strings.Contains(string(b), n.lh2Vpn.String())
	})
	if !ok {
		t.Fatalf("the cache file never got lh2: %s", n.cachePath)
	}
}

func TestRosterLearnsSecondLighthouse(t *testing.T) {
	pki := newRosterPKI()
	n := rosterNet(t, pki, t.TempDir(), true, true)
	defer n.r.RenderFlow()
	defer n.stop()

	n.learnPhase(t)
	// From here lh1 is dead for everyone.
	n.assertThemReached(t, n.dropLh1())
	n.waitCache(t)
}

func TestRosterCacheAfterRestart(t *testing.T) {
	pki := newRosterPKI()
	dir := t.TempDir()

	n1 := rosterNet(t, pki, dir, true, true)
	n1.learnPhase(t)
	n1.waitCache(t)
	n1.stop()
	n1.r.CancelFlowLogs()

	n2 := rosterNet(t, pki, dir, false, true)
	defer n2.r.RenderFlow()
	defer n2.stop()
	n2.waitLh2(t, "cache", n2.dropLh1())
	n2.assertThemReached(t, n2.dropLh1())
}

func TestRosterOffByDefault(t *testing.T) {
	pki := newRosterPKI()
	n := rosterNet(t, pki, t.TempDir(), true, false)
	defer n.r.RenderFlow()
	defer n.stop()

	n.me.InjectTunPacket(BuildTunUDPPacket(n.lh1Vpn, 80, n.meVpn, 80, []byte("wake")))
	n.routeUntil(10*time.Second, nil, func() bool { return false })

	if got := n.me.Lighthouses(); len(got) != 0 {
		t.Fatalf("roster is off but me knows lighthouses:\n%s", lighthouseDump(n.me))
	}
	if n.me.GetHostInfoByVpnAddr(n.lh2Vpn, false) != nil {
		t.Fatal("me has a tunnel to lh2 with the roster off")
	}
	if _, err := os.Stat(n.cachePath); err == nil {
		t.Fatal("a cache file exists with the roster off")
	}
}
