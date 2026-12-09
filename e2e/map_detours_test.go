//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mapNetT is the topology of README Р13-Р15 in one piece: me and them cannot
// talk directly, them has no announced relays, and the only way from one to the
// other that the nodes can discover is through the link map the lighthouse
// hands out.
type mapNetT struct {
	r                       *router.R
	lh, me, them, x, y      *nebula.Control
	lhA, meA, themA, xA, yA netip.Addr
	meUdp, themUdp          netip.AddrPort
	all                     []*nebula.Control
}

func mapNet(t *testing.T, useMap bool) *mapNetT {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	lhVpn := netip.MustParseAddr("10.128.0.1")
	lhUdp := "10.0.0.1:4242"
	// Node options common to everyone but the lighthouse. link_report_interval
	// is mandatory: the lighthouse sends rows only to nodes that report (048).
	node := func(relay m) m {
		return m{
			"static_host_map": m{lhVpn.String(): []string{lhUdp}},
			"lighthouse": m{
				"hosts":                []string{lhVpn.String()},
				"link_report_interval": "1s",
				// Keep nodes from announcing addresses the test router does not know.
				"local_allow_list": m{"10.0.0.0/24": true, "::/0": false},
			},
			"relay":  relay,
			"timers": m{"path_probe_interval": "1s", "connection_alive_interval": 1},
		}
	}

	n := &mapNetT{}
	var lhNet, meNet, themNet, xNet, yNet []netip.Prefix
	n.lh, lhNet, _, _ = newSimpleServer(cert.Version1, ca, caKey, "lh  ", "10.128.0.1/24", m{
		"lighthouse": m{"am_lighthouse": true, "map_push_interval": "1s"},
	})
	n.me, meNet, n.meUdp, _ = newSimpleServer(cert.Version1, ca, caKey, "me  ", "10.128.0.2/24", node(m{"use_relays": true, "use_map": useMap}))
	n.them, themNet, n.themUdp, _ = newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.3/24", node(m{"use_relays": true}))
	n.x, xNet, _, _ = newSimpleServer(cert.Version1, ca, caKey, "x   ", "10.128.0.4/24", node(m{"use_relays": true, "am_relay": true}))
	n.y, yNet, _, _ = newSimpleServer(cert.Version1, ca, caKey, "y   ", "10.128.0.5/24", node(m{"use_relays": true}))
	n.lhA, n.meA, n.themA, n.xA, n.yA = lhNet[0].Addr(), meNet[0].Addr(), themNet[0].Addr(), xNet[0].Addr(), yNet[0].Addr()
	n.all = []*nebula.Control{n.lh, n.me, n.them, n.x, n.y}

	n.r = router.NewR(t, n.all...)
	for _, c := range n.all {
		c.Start()
	}
	return n
}

// blackhole closes the direct path between me and them, both directions.
func (n *mapNetT) blackhole(p *udp.Packet, c *nebula.Control) router.ExitType {
	if (c == n.them && p.From == n.meUdp) || (c == n.me && p.From == n.themUdp) {
		return router.Drop
	}
	return router.KeepRouting
}

// route moves packets for d, always through the blackhole.
func (n *mapNetT) route(d time.Duration) {
	n.r.RouteForAllExitFuncOrTimeout(d, n.blackhole)
}

// wake brings up a tunnel from one node to another with a packet and routes
// until it has come out of the far side's tun.
func (n *mapNetT) wake(from, to *nebula.Control, fromA, toA netip.Addr) {
	from.InjectTunPacket(BuildTunUDPPacket(toA, 80, fromA, 80, []byte("wake")))
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		n.route(200 * time.Millisecond)
		if to.GetFromTun(false) != nil {
			return
		}
	}
}

// warm brings up every tunnel except me-them.
func (n *mapNetT) warm() {
	pairs := []struct {
		a, b   *nebula.Control
		aA, bA netip.Addr
	}{
		{n.me, n.lh, n.meA, n.lhA}, {n.them, n.lh, n.themA, n.lhA},
		{n.x, n.lh, n.xA, n.lhA}, {n.y, n.lh, n.yA, n.lhA},
		{n.me, n.x, n.meA, n.xA}, {n.me, n.y, n.meA, n.yA},
		{n.x, n.them, n.xA, n.themA}, {n.y, n.them, n.yA, n.themA},
	}
	for _, p := range pairs {
		n.wake(p.a, p.b, p.aA, p.bA)
	}
}

func (n *mapNetT) stop() {
	for _, c := range n.all {
		c.Stop()
	}
}

func (n *mapNetT) detoursTo(target netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, d := range n.me.Detours() {
		if d.Target == target {
			out = append(out, d.Relay)
		}
	}
	return out
}

// dump is what a failed wait needs to be explained: the lighthouse's map and
// the detours me computed from its copy.
func (n *mapNetT) dump() string {
	s := fmt.Sprintf("me detours: %+v\n", n.me.Detours())
	for _, o := range n.lh.LinkMapOrigins() {
		s += fmt.Sprintf("lh row %s: %d entries\n", o, n.lh.LinkMapEntries(o))
	}
	return s
}

// chatter sends a small packet both ways over every warm tunnel and drains the
// tun side. Only a tunnel with incoming traffic is probed, and only a probed
// path has an RTT to put in a report, so a silent network never builds a map.
func (n *mapNetT) chatter() {
	pairs := [][2]int{{1, 0}, {2, 0}, {3, 0}, {4, 0}, {1, 3}, {1, 4}, {3, 2}, {4, 2}}
	addrs := []netip.Addr{n.lhA, n.meA, n.themA, n.xA, n.yA}
	for _, pr := range pairs {
		a, b := pr[0], pr[1]
		n.all[a].InjectTunPacket(BuildTunUDPPacket(addrs[b], 80, addrs[a], 80, []byte("chat")))
		n.all[b].InjectTunPacket(BuildTunUDPPacket(addrs[a], 80, addrs[b], 80, []byte("chat")))
	}
}

func (n *mapNetT) drain() {
	for _, c := range n.all {
		for c.GetFromTun(false) != nil {
		}
	}
}

// waitDetours routes until me has a detour to them.
func (n *mapNetT) waitDetours(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if len(n.detoursTo(n.themA)) > 0 {
			return true
		}
		n.chatter()
		n.route(200 * time.Millisecond)
		n.drain()
	}
	return false
}

// TestMapDetourLeadsToARelay is the whole of block 3 in one run: reports reach
// the lighthouse, MapPush brings the map to me, me computes a detour through X
// and the handshake with them goes through X although nothing ever announced X
// as a relay for them.
func TestMapDetourLeadsToARelay(t *testing.T) {
	n := mapNet(t, true)
	defer n.r.RenderFlow()
	defer n.stop()
	n.warm()

	if !n.waitDetours(30 * time.Second) {
		t.Fatalf("no detour to them appeared in 30s\n%s", n.dump())
	}
	relays := n.detoursTo(n.themA)
	assert.Contains(t, relays, n.xA)
	assert.NotContains(t, relays, n.yA, "y is not a relay")

	n.me.InjectTunPacket(BuildTunUDPPacket(n.themA, 80, n.meA, 80, []byte("via the map")))
	var p []byte
	deadline := time.Now().Add(15 * time.Second)
	for p == nil && time.Now().Before(deadline) {
		n.route(200 * time.Millisecond)
		// The chatter that built the map may still be queued in them's tun
		// (it comes from x, y and the lighthouse, never from me); only the
		// packet we sent counts.
		for q := n.them.GetFromTun(false); q != nil; q = n.them.GetFromTun(false) {
			if bytes.Contains(q, []byte("via the map")) {
				p = q
			}
		}
	}
	require.NotNil(t, p, "the packet never reached them\n%s", n.dump())
	assertUdpPacket(t, []byte("via the map"), p, n.meA, n.themA, 80, 80)

	hi := n.me.GetHostInfoByVpnAddr(n.themA, false)
	require.NotNil(t, hi)
	assert.Equal(t, []netip.Addr{n.xA}, hi.CurrentRelaysToMe)
}

// TestMapDetoursOffByDefault: the map is gathered and detours are computed
// regardless (049b), but without relay.use_map they never reach the handshake,
// so with the direct path closed me and them stay apart.
func TestMapDetoursOffByDefault(t *testing.T) {
	n := mapNet(t, false)
	defer n.r.RenderFlow()
	defer n.stop()
	n.warm()

	if !n.waitDetours(30 * time.Second) {
		t.Fatalf("no detour to them appeared in 30s\n%s", n.dump())
	}

	n.me.InjectTunPacket(BuildTunUDPPacket(n.themA, 80, n.meA, 80, []byte("must not arrive")))
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		n.route(200 * time.Millisecond)
		require.Nil(t, n.them.GetFromTun(false), "the packet arrived with use_map off")
	}

	if hi := n.me.GetHostInfoByVpnAddr(n.themA, false); hi != nil {
		assert.Empty(t, hi.CurrentRelaysToMe, "a relay tunnel to them exists with use_map off")
	}
}
