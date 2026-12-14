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
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// chainOpts varies the four-node chain network.
type chainOpts struct {
	// noChainPeers leaves relay.chain_peers empty on both relays, so neither
	// of them permits forwarding a 2-hop chain.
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
	ca                               cert.Certificate
	caKey                            []byte
	r1Nets                           []netip.Prefix
	r1Config                         *config.C
}

func newChainNet(t *testing.T, v cert.Version, opts chainOpts) *chainNet {
	ca, _, caKey, _ := cert_test.NewTestCaCert(v, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})
	r1Peers, r2Peers := []string{"10.128.0.129"}, []string{"10.128.0.128"}
	if opts.noChainPeers {
		r1Peers, r2Peers = []string{}, []string{}
	}
	n := &chainNet{t: t, ca: ca, caKey: caKey}
	var nets []netip.Prefix
	n.me, nets, n.meUdp, _ = newSimpleServer(v, ca, caKey, "me     ", "10.128.0.1/24", m{
		"relay":      m{"use_relays": true, "use_chains": true},
		"handshakes": m{"retries": 20},
	})
	n.meAddr = nets[0].Addr()
	n.r1, n.r1Nets, n.r1Udp, n.r1Config = newSimpleServer(v, ca, caKey, "r1     ", "10.128.0.128/24", m{"relay": m{"am_relay": true, "chain_peers": r1Peers}})
	n.r1Addr = n.r1Nets[0].Addr()
	n.r2, nets, n.r2Udp, _ = newSimpleServer(v, ca, caKey, "r2     ", "10.128.0.129/24", m{"relay": m{"am_relay": true, "chain_peers": r2Peers}})
	n.r2Addr = nets[0].Addr()
	// them acts as a legacy peer without any chain configuration.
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

	// them: a plain terminal relay through r2, with no chain fields.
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

// TestChainRelaySurvivesRehandshake verifies that a routine rehandshake on the
// inter-relay hop (r1 <-> r2) during an active 2-hop chain keeps chain traffic
// flowing and migrates the chain link onto the new tunnel without breaking
// me <-> them.
func TestChainRelaySurvivesRehandshake(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})
	timers := m{"connection_alive_interval": 2, "pending_deletion_interval": 10}
	me, meNet, meUdp, _ := newSimpleServer(cert.Version2, ca, caKey, "me     ", "10.128.0.1/24", m{
		"relay":      m{"use_relays": true, "use_chains": true},
		"handshakes": m{"retries": 20},
		"timers":     timers,
	})
	r1, r1Nets, r1Udp, r1Config := newSimpleServer(cert.Version2, ca, caKey, "r1     ", "10.128.0.128/24", m{
		"relay":  m{"am_relay": true, "chain_peers": []string{"10.128.0.129"}},
		"timers": timers,
	})
	r2, r2Net, r2Udp, _ := newSimpleServer(cert.Version2, ca, caKey, "r2     ", "10.128.0.129/24", m{
		"relay":  m{"am_relay": true, "chain_peers": []string{"10.128.0.128"}},
		"timers": timers,
	})
	them, themNet, themUdp, _ := newSimpleServer(cert.Version2, ca, caKey, "them   ", "10.128.0.2/24", m{
		"relay":  m{"use_relays": true},
		"timers": timers,
	})
	n := &chainNet{
		t: t, ca: ca, caKey: caKey, r1Nets: r1Nets, r1Config: r1Config,
		me: me, r1: r1, r2: r2, them: them,
		meAddr: meNet[0].Addr(), r1Addr: r1Nets[0].Addr(), r2Addr: r2Net[0].Addr(), themAddr: themNet[0].Addr(),
		meUdp: meUdp, r1Udp: r1Udp, r2Udp: r2Udp, themUdp: themUdp,
	}
	n.me.InjectLightHouseAddr(n.r1Addr, n.r1Udp)
	n.r1.InjectLightHouseAddr(n.r2Addr, n.r2Udp)
	n.r2.InjectLightHouseAddr(n.themAddr, n.themUdp)
	n.me.InjectChainDetour(n.themAddr, n.r1Addr, n.r2Addr)
	n.r = router.NewR(t, n.me, n.r1, n.r2, n.them)
	n.start()
	defer n.stop()
	n.buildChain()

	origR1ToR2 := n.r1.GetHostInfoByVpnAddr(n.r2Addr, false)
	require.NotNil(t, origR1ToR2)
	origMeToThem := n.me.GetHostInfoByVpnAddr(n.themAddr, false)
	require.NotNil(t, origMeToThem)

	// Renew r1's certificate (routine rehandshake trigger) so r1 and r2 roll
	// onto a brand-new tunnel while chain traffic is actively flowing.
	_, _, r1NextKey, r1NextPEM := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, n.ca, n.caKey, "r1     ", time.Now(), time.Now().Add(5*time.Minute), n.r1Nets, nil, []string{"renewed"})
	caB, err := n.ca.MarshalPEM()
	require.NoError(t, err)
	n.r1Config.Settings["pki"] = m{
		"ca":   string(caB),
		"cert": string(r1NextPEM),
		"key":  string(r1NextKey),
	}
	rc, err := yaml.Marshal(n.r1Config.Settings)
	require.NoError(t, err)
	res := n.r1Config.ReloadConfigString(string(rc))
	require.NoError(t, res.Err)
	require.False(t, res.Failed)

	keep := func(*udp.Packet, *nebula.Control) router.ExitType { return router.KeepRouting }
	migrated := false
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		n.me.InjectTunPacket(BuildTunUDPPacket(n.themAddr, 80, n.meAddr, 80, []byte("ping")))
		n.them.InjectTunPacket(BuildTunUDPPacket(n.meAddr, 80, n.themAddr, 80, []byte("pong")))
		n.r.RouteForAllExitFuncOrTimeout(300*time.Millisecond, keep)
		for _, c := range []*nebula.Control{n.me, n.them} {
			for c.GetFromTun(false) != nil {
			}
		}
		curR1ToR2 := n.r1.GetHostInfoByVpnAddr(n.r2Addr, false)
		if curR1ToR2 != nil && curR1ToR2.LocalIndex != origR1ToR2.LocalIndex {
			if rec, ok := findRelay(n.r1.GetRelayRecords(n.r2Addr), func(r nebula.TestRelay) bool {
				return r.ChainLink && r.ChainFrom == n.meAddr && r.ChainTo == n.themAddr && r.State == nebula.Established
			}); ok && rec.State == nebula.Established {
				migrated = true
				break
			}
		}
	}
	require.True(t, migrated, "r1 -> r2 did not finish rehandshake and migrate the chain link")
	n.settle()
	n.settle()
	assertTunnel(t, n.meAddr, n.themAddr, n.me, n.them, n.r)
	afterMeToThem := n.me.GetHostInfoByVpnAddr(n.themAddr, false)
	require.NotNil(t, afterMeToThem)
	assert.Equal(t, origMeToThem.LocalIndex, afterMeToThem.LocalIndex, "end-to-end tunnel survived r1-r2 rehandshake")
	n.render("Chain rehandshake hostmaps")
}

// TestChainRelaySharedRelayDoesNotBreakEstablished verifies that ordering a
// second chain detour sharing R2 (r3 -> r2) or sharing R1 (r1 -> r3) does not
// hijack or break an already established (r1 -> r2) chain.
func TestChainRelaySharedRelayDoesNotBreakEstablished(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	me, meNet, _, _ := newSimpleServer(cert.Version2, ca, caKey, "me  ", "10.128.0.1/24", m{
		"relay":      m{"use_relays": true, "use_chains": true},
		"handshakes": m{"retries": 20},
	})
	r1, r1Net, r1Udp, _ := newSimpleServer(cert.Version2, ca, caKey, "r1  ", "10.128.0.128/24", m{
		"relay": m{"am_relay": true, "chain_peers": []string{"10.128.0.129", "10.128.0.130"}},
	})
	r2, r2Net, r2Udp, _ := newSimpleServer(cert.Version2, ca, caKey, "r2  ", "10.128.0.129/24", m{
		"relay": m{"am_relay": true, "chain_peers": []string{"10.128.0.128", "10.128.0.130"}},
	})
	r3, r3Net, r3Udp, _ := newSimpleServer(cert.Version2, ca, caKey, "r3  ", "10.128.0.130/24", m{
		"relay": m{"am_relay": true, "chain_peers": []string{"10.128.0.128", "10.128.0.129"}},
	})
	them, themNet, themUdp, _ := newSimpleServer(cert.Version2, ca, caKey, "them", "10.128.0.2/24", m{
		"relay": m{"use_relays": true},
	})

	meAddr, r1Addr, r2Addr, r3Addr, themAddr := meNet[0].Addr(), r1Net[0].Addr(), r2Net[0].Addr(), r3Net[0].Addr(), themNet[0].Addr()
	me.InjectLightHouseAddr(r1Addr, r1Udp)
	me.InjectLightHouseAddr(r3Addr, r3Udp)
	r1.InjectLightHouseAddr(r2Addr, r2Udp)
	r1.InjectLightHouseAddr(r3Addr, r3Udp)
	r3.InjectLightHouseAddr(r2Addr, r2Udp)
	r2.InjectLightHouseAddr(themAddr, themUdp)
	r3.InjectLightHouseAddr(themAddr, themUdp)

	// Start with only (r1 -> r2) so it becomes established first.
	me.InjectChainDetour(themAddr, r1Addr, r2Addr)
	r := router.NewR(t, me, r1, r2, r3, them)
	for _, c := range []*nebula.Control{me, r1, r2, r3, them} {
		c.Start()
		defer c.Stop()
	}

	n := &chainNet{t: t, r: r, me: me, r1: r1, r2: r2, them: them, meAddr: meAddr, r1Addr: r1Addr, r2Addr: r2Addr, themAddr: themAddr}
	n.buildChain()

	// Add competing detours sharing R2 (r3 -> r2) and sharing R1 (r1 -> r3) and
	// force a rehandshake so endpoint A exercises chain ordering against live R1/R2.
	me.InjectChainDetour(themAddr, r3Addr, r2Addr)
	me.InjectChainDetour(themAddr, r1Addr, r3Addr)
	me.ReHandshake(themAddr)

	keep := func(*udp.Packet, *nebula.Control) router.ExitType { return router.KeepRouting }
	for range 8 {
		r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, keep)
	}
	n.settle()

	// The established (r1 -> r2) chain must still carry traffic cleanly both ways,
	// and r2 must still keep its established chain link on r1 (not hijacked by r3).
	assertTunnel(t, meAddr, themAddr, me, them, r)
	_, onR1 := findRelay(r2.GetRelayRecords(r1Addr), func(rec nebula.TestRelay) bool {
		return rec.ChainLink && rec.ChainFrom == meAddr && rec.ChainTo == themAddr && rec.State == nebula.Established
	})
	assert.True(t, onR1, "r2 must preserve established chain link on r1 against competing (r3, r2)")
}
