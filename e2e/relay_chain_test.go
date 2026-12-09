//go:build e2e_testing
// +build e2e_testing

package e2e

import (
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

// chainOpts varies the four-node chain network.
type chainOpts struct {
	// noChainPeers leaves relay.chain_peers empty on both relays, so neither
	// of them may hand a chain on (README Р16).
	noChainPeers bool
}

// chainNet is me -> r1 -> r2 -> them, where each node knows only the next
// one's address: the only way from me to them is the chain of two relays.
type chainNet struct {
	t                                *testing.T
	r                                *router.R
	me, r1, r2, them                 *nebula.Control
	meAddr, r1Addr, r2Addr, themAddr netip.Addr
	meUdp, r1Udp, r2Udp, themUdp     netip.AddrPort
}

func newChainNet(t *testing.T, v cert.Version, opts chainOpts) *chainNet {
	ca, _, caKey, _ := cert_test.NewTestCaCert(v, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})
	r1Peers, r2Peers := []string{"10.128.0.129"}, []string{"10.128.0.128"}
	if opts.noChainPeers {
		r1Peers, r2Peers = []string{}, []string{}
	}
	n := &chainNet{t: t}
	var nets []netip.Prefix
	n.me, nets, n.meUdp, _ = newSimpleServer(v, ca, caKey, "me     ", "10.128.0.1/24", m{
		"relay":      m{"use_relays": true, "use_chains": true},
		"handshakes": m{"retries": 20},
	})
	n.meAddr = nets[0].Addr()
	n.r1, nets, n.r1Udp, _ = newSimpleServer(v, ca, caKey, "r1     ", "10.128.0.128/24", m{"relay": m{"am_relay": true, "chain_peers": r1Peers}})
	n.r1Addr = nets[0].Addr()
	n.r2, nets, n.r2Udp, _ = newSimpleServer(v, ca, caKey, "r2     ", "10.128.0.129/24", m{"relay": m{"am_relay": true, "chain_peers": r2Peers}})
	n.r2Addr = nets[0].Addr()
	// them stands for an lm8 node: none of the chain keys.
	n.them, nets, n.themUdp, _ = newSimpleServer(v, ca, caKey, "them   ", "10.128.0.2/24", m{"relay": m{"use_relays": true}})
	n.themAddr = nets[0].Addr()

	n.me.InjectLightHouseAddr(n.r1Addr, n.r1Udp)
	n.r1.InjectLightHouseAddr(n.r2Addr, n.r2Udp)
	n.r2.InjectLightHouseAddr(n.themAddr, n.themUdp)
	// No InjectRelays for them at me: with neither remotes nor relays the
	// chain is due on the first attempt (chainDue).
	n.me.InjectChainDetour(n.themAddr, n.r1Addr, n.r2Addr)

	n.r = router.NewR(t, n.me, n.r1, n.r2, n.them)
	return n
}

func (n *chainNet) start() {
	for _, c := range n.all() {
		c.Start()
	}
}

func (n *chainNet) stop() {
	for _, c := range n.all() {
		c.Stop()
	}
}

func (n *chainNet) all() []*nebula.Control {
	return []*nebula.Control{n.me, n.r1, n.r2, n.them}
}

// deliver sends one packet from me to them, see send.
func (n *chainNet) deliver(what string, within time.Duration) bool {
	n.t.Helper()
	return n.send(what, n.me, n.meAddr, n.them, n.themAddr, within)
}

// send sends one packet and routes until it arrives or the deadline passes.
// The packet is sent again every second: one dropped on a torn chain is gone
// for good, and nothing else would retry it.
func (n *chainNet) send(what string, from *nebula.Control, fromAddr netip.Addr, to *nebula.Control, toAddr netip.Addr, within time.Duration) bool {
	n.t.Helper()
	keep := func(*udp.Packet, *nebula.Control) router.ExitType { return router.KeepRouting }
	start := time.Now()
	deadline := start.Add(within)
	for time.Now().Before(deadline) {
		from.InjectTunPacket(BuildTunUDPPacket(toAddr, 80, fromAddr, 80, []byte(what)))
		for i := 0; i < 5 && time.Now().Before(deadline); i++ {
			n.r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, keep)
			if p := to.GetFromTun(false); p != nil {
				assertUdpPacket(n.t, []byte(what), p, fromAddr, toAddr, 80, 80)
				n.t.Logf("%s: delivered in %v", what, time.Since(start).Round(10*time.Millisecond))
				n.settle()
				return true
			}
		}
	}
	return false
}

// settle lets the copies still in flight land and throws them away, so the
// next assertTunnel reads its own packet and not a late repeat.
func (n *chainNet) settle() {
	n.r.RouteForAllExitFuncOrTimeout(500*time.Millisecond, func(*udp.Packet, *nebula.Control) router.ExitType {
		return router.KeepRouting
	})
	for _, c := range n.all() {
		for c.GetFromTun(false) != nil {
		}
	}
}

func (n *chainNet) render(title string) {
	if n.t.Failed() {
		n.r.RenderHostmaps(title, n.all()...)
	}
}

// findRelay returns the first record matching ok.
func findRelay(rs []nebula.TestRelay, ok func(nebula.TestRelay) bool) (nebula.TestRelay, bool) {
	for _, r := range rs {
		if ok(r) {
			return r, true
		}
	}
	return nebula.TestRelay{}, false
}

func forVersions(t *testing.T, f func(t *testing.T, v cert.Version)) {
	for _, v := range []cert.Version{cert.Version1, cert.Version2} {
		t.Run(fmt.Sprintf("v%d", v), func(t *testing.T) { f(t, v) })
	}
}

// buildChain brings up the chain from me to them and checks every record
// on the way.
func (n *chainNet) buildChain() {
	t := n.t
	t.Helper()
	require.True(t, n.deliver("Hi through the chain", 15*time.Second), "me to them through the chain: never delivered")
	assertTunnel(t, n.meAddr, n.themAddr, n.me, n.them, n.r)
	n.assertChainRecords()
}

func (n *chainNet) assertChainRecords() {
	t := n.t
	t.Helper()
	chain := func(r nebula.TestRelay) bool { return r.ChainFrom == n.meAddr && r.ChainTo == n.themAddr }

	// me: a terminal relay through r1 that asked r1 to go on to r2.
	rec, ok := findRelay(n.me.GetRelayRecords(n.r1Addr), func(r nebula.TestRelay) bool { return r.PeerAddr == n.themAddr })
	require.True(t, ok, "me has no relay for them on the tunnel to r1")
	assert.Equal(t, nebula.TerminalType, rec.Type)
	assert.Equal(t, n.r2Addr, rec.ChainNext)

	// r1: the link to r2 and the half facing me.
	_, ok = findRelay(n.r1.GetRelayRecords(n.r2Addr), func(r nebula.TestRelay) bool { return r.ChainLink && chain(r) })
	assert.True(t, ok, "r1 has no chain link (me, them) on the tunnel to r2")
	hi := n.r1.GetHostInfoByVpnAddr(n.r2Addr, false)
	require.NotNil(t, hi)
	assert.GreaterOrEqual(t, hi.ChainsThroughMe, 1)

	// r2: the link to r1 and the half facing them, filed under me.
	_, ok = findRelay(n.r2.GetRelayRecords(n.r1Addr), func(r nebula.TestRelay) bool { return r.ChainLink && chain(r) })
	assert.True(t, ok, "r2 has no chain link (me, them) on the tunnel to r1")
	_, ok = findRelay(n.r2.GetRelayRecords(n.themAddr), func(r nebula.TestRelay) bool {
		return !r.ChainLink && chain(r) && r.PeerAddr == n.meAddr && r.Type == nebula.ForwardingType
	})
	assert.True(t, ok, "r2 has no chain half for me on the tunnel to them")

	// them: a plain terminal relay through r2, as an lm8 node would keep it.
	rec, ok = findRelay(n.them.GetRelayRecords(n.r2Addr), func(r nebula.TestRelay) bool { return r.PeerAddr == n.meAddr })
	require.True(t, ok, "them has no relay for me on the tunnel to r2")
	assert.Equal(t, nebula.TerminalType, rec.Type)
	assert.Equal(t, nebula.TestRelay{Type: nebula.TerminalType, State: rec.State, PeerAddr: n.meAddr}, rec, "them must hold no chain fields")
	hi = n.them.GetHostInfoByVpnAddr(n.r2Addr, false)
	require.NotNil(t, hi)
	assert.Equal(t, 0, hi.ChainsThroughMe)
}

func TestChainRelayBasic(t *testing.T) {
	forVersions(t, func(t *testing.T, v cert.Version) {
		n := newChainNet(t, v, chainOpts{})
		n.start()
		defer n.stop()
		n.buildChain()
		n.render("Chain hostmaps")
	})
}

func TestChainRelayRecovers(t *testing.T) {
	forVersions(t, func(t *testing.T, v cert.Version) {
		n := newChainNet(t, v, chainOpts{})
		n.start()
		defer n.stop()
		n.buildChain()

		t.Log("Tear the last hop r2 - them")
		n.r2.CloseTunnel(n.themAddr, true)
		n.them.CloseTunnel(n.r2Addr, true)
		// Closing a tunnel drops the peer's addresses from the lighthouse
		// cache too. Here the injected address is r2's only source for them;
		// a live r2 would ask its lighthouse again.
		n.r2.InjectLightHouseAddr(n.themAddr, n.themUdp)

		require.True(t, n.deliver("Hi after the break", 15*time.Second), "me to them after the break: never delivered")
		assertTunnel(t, n.meAddr, n.themAddr, n.me, n.them, n.r)
		n.assertChainRecords()
		n.render("Recovered chain hostmaps")
	})
}

func TestChainRelayNeedsChainPeers(t *testing.T) {
	forVersions(t, func(t *testing.T, v cert.Version) {
		n := newChainNet(t, v, chainOpts{noChainPeers: true})
		n.start()
		defer n.stop()

		assert.False(t, n.deliver("Hi without chain_peers", 5*time.Second), "a chain must not be built without chain_peers")
		for _, peer := range []netip.Addr{n.meAddr, n.r2Addr} {
			if hi := n.r1.GetHostInfoByVpnAddr(peer, false); hi != nil {
				assert.Equal(t, 0, hi.ChainsThroughMe, "r1 holds chain links on the tunnel to %s", peer)
			}
		}
		_, ok := findRelay(n.r1.GetRelayRecords(n.r2Addr), func(r nebula.TestRelay) bool { return r.ChainLink })
		assert.False(t, ok, "r1 holds a chain link")
		assert.Nil(t, n.them.GetHostInfoByVpnAddr(n.meAddr, false), "them has a tunnel to me")
		n.render("No chain_peers hostmaps")
	})
}

func TestChainRelayNotUsedWhenSingleHopWorks(t *testing.T) {
	forVersions(t, func(t *testing.T, v cert.Version) {
		n := newChainNet(t, v, chainOpts{})
		n.me.InjectRelays(n.themAddr, []netip.Addr{n.r1Addr})
		n.r1.InjectLightHouseAddr(n.themAddr, n.themUdp)
		n.start()
		defer n.stop()
		// Both legs of the one-hop path are up before me dials them. Otherwise
		// a slow first leg (seen once in a full e2e run: 4.5 s) lets the chain
		// fall due after chainAfterAttempts and take r1's slot: r1 enters
		// CopyRelayIps only once the relayed handshake completes.
		require.True(t, n.send("r1 to them", n.r1, n.r1Addr, n.them, n.themAddr, 15*time.Second), "r1 to them: never delivered")
		require.True(t, n.send("me to r1", n.me, n.meAddr, n.r1, n.r1Addr, 15*time.Second), "me to r1: never delivered")

		require.True(t, n.deliver("Hi through one relay", 15*time.Second), "me to them through r1: never delivered")
		assertTunnel(t, n.meAddr, n.themAddr, n.me, n.them, n.r)

		rec, ok := findRelay(n.me.GetRelayRecords(n.r1Addr), func(r nebula.TestRelay) bool { return r.PeerAddr == n.themAddr })
		require.True(t, ok, "me has no relay for them on the tunnel to r1")
		assert.False(t, rec.ChainNext.IsValid(), "a one-hop relay must not ask for a chain")
		_, ok = findRelay(n.them.GetRelayRecords(n.r1Addr), func(r nebula.TestRelay) bool { return r.PeerAddr == n.meAddr })
		assert.True(t, ok, "them should reach me through r1")
		if hi := n.r2.GetHostInfoByVpnAddr(n.r1Addr, false); hi != nil {
			assert.Equal(t, 0, hi.ChainsThroughMe, "r2 holds chain links")
		}
		n.render("Single hop hostmaps")
	})
}
