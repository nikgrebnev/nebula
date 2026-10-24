//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
)

// TestRelayOverAStaleTerminalRelay is the f1 -> etelecom -> skynet failure from
// our mesh. The relay once reached a node through the lighthouse (a terminal
// relay, kept on the lighthouse's hostinfo under the node's address). Later the
// node and the relay talk directly, and the node loses its direct path to the
// lighthouse and asks the relay to carry it there. The relay used to pick up the
// stale terminal entry for the forwarding relay, the lighthouse's answer landed
// on it and was dropped, and the node never reached the lighthouse.
func TestRelayOverAStaleTerminalRelay(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	// Keep lighthouse updates to the addresses the test router knows; a real
	// interface address reported by a node would be routed nowhere.
	onlyTestAddrs := m{"10.0.0.0/24": true, "::/0": false}
	lhControl, lhVpnIpNet, lhUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "lh     ", "10.128.0.2/24",
		m{"lighthouse": m{"am_lighthouse": true}, "relay": m{"am_relay": true, "use_relays": true}})
	lh := lhVpnIpNet[0].Addr()
	relayControl, relayVpnIpNet, relayUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "relay  ", "10.128.0.128/24", m{
		"static_host_map": m{lh.String(): []string{lhUdpAddr.String()}},
		"lighthouse":      m{"hosts": []string{lh.String()}, "local_allow_list": onlyTestAddrs},
		"relay":           m{"am_relay": true, "use_relays": true},
	})
	relay := relayVpnIpNet[0].Addr()
	myControl, myVpnIpNet, myUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24", m{
		"static_host_map": m{lh.String(): []string{lhUdpAddr.String()}},
		"lighthouse":      m{"hosts": []string{lh.String()}, "local_allow_list": onlyTestAddrs},
		"relay":           m{"use_relays": true, "relays": []string{lh.String(), relay.String()}},
	})
	me := myVpnIpNet[0].Addr()

	r := router.NewR(t, myControl, relayControl, lhControl)
	defer r.RenderFlow()
	myControl.Start()
	relayControl.Start()
	lhControl.Start()

	between := func(p *udp.Packet, c *nebula.Control, a netip.AddrPort, ac *nebula.Control, b netip.AddrPort, bc *nebula.Control) bool {
		return (c == ac && p.From == b) || (c == bc && p.From == a)
	}
	deliver := func(what string, from *nebula.Control, fromAddr netip.Addr, to *nebula.Control, toAddr netip.Addr, block func(*udp.Packet, *nebula.Control) bool) {
		t.Helper()
		t.Log(what)
		from.InjectTunPacket(BuildTunUDPPacket(toAddr, 80, fromAddr, 80, []byte(what)))
		exit := func(p *udp.Packet, c *nebula.Control) router.ExitType {
			if block(p, c) {
				return router.Drop
			}
			return router.KeepRouting
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, exit)
			if p := to.GetFromTun(false); p != nil {
				assertUdpPacket(t, []byte(what), p, fromAddr, toAddr, 80, 80)
				return
			}
		}
		t.Fatalf("%s: never delivered", what)
	}

	// 1. The relay reaches me only through the lighthouse: a terminal relay on its
	// lighthouse hostinfo, for me. (I also dial my configured relays on my own,
	// so the direct path has to be closed from the very start.)
	noDirectMeRelay := func(p *udp.Packet, c *nebula.Control) bool {
		return between(p, c, myUdpAddr, myControl, relayUdpAddr, relayControl)
	}
	deliver("me to the lighthouse, directly", myControl, me, lhControl, lh, noDirectMeRelay)
	deliver("relay to me, through the lighthouse", relayControl, relay, myControl, me, noDirectMeRelay)
	if hi := relayControl.GetHostInfoByVpnAddr(me, false); hi == nil || hi.CurrentRemote.IsValid() {
		t.Fatal("the relay should reach me through the lighthouse")
	}

	// 2. Me and the relay start talking directly; the lighthouse is out of reach meanwhile.
	relayControl.CloseTunnel(me, true)
	myControl.CloseTunnel(relay, true)
	myControl.InjectLightHouseAddr(relay, relayUdpAddr)
	deliver("me to the relay, directly", myControl, me, relayControl, relay, func(p *udp.Packet, c *nebula.Control) bool {
		return c == lhControl || p.From == lhUdpAddr
	})
	if hi := relayControl.GetHostInfoByVpnAddr(me, false); hi == nil || !hi.CurrentRemote.IsValid() {
		t.Fatal("the relay should hold a direct tunnel to me by now")
	}

	// 3. I lose the direct path to the lighthouse and ask the relay to carry me there.
	myControl.CloseTunnel(lh, true)
	lhControl.CloseTunnel(me, true)
	deliver("me to the lighthouse, through the relay", myControl, me, lhControl, lh, func(p *udp.Packet, c *nebula.Control) bool {
		return between(p, c, myUdpAddr, myControl, lhUdpAddr, lhControl)
	})

	r.RenderHostmaps("Final hostmaps", myControl, relayControl, lhControl)
}
