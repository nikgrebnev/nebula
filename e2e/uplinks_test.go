//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUplinksRouterSeesAllAddrs is the ground the uplink tests stand on: a
// node with two sockets is registered with the router under both addresses
// and a plain tunnel still comes up and carries data through uplink 0, the
// socket everything without a chosen uplink uses. Before the router learned
// several addresses per node, the second socket was unknown to it and a
// repeated address panicked in NewR. Since 085 stage 0 leaves from both
// uplinks, so the handshake is kept off uplink 1 to pin the tunnel to 0.
func TestUplinksRouterSeesAllAddrs(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, myUplinks, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, nil)
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24", nil)

	require.Len(t, myUplinks, 2)
	require.NotEqual(t, myUplinks[0], myUplinks[1], "every uplink needs an address of its own")
	assert.Equal(t, myUplinks, myControl.GetUDPAddrs(), "the control reports the uplink sockets in config order")

	myControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	theirControl.Start()

	myAddr, theirAddr := myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr()
	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi from me")))
	p := routeAvoidingUplink(t, r, theirControl, myUplinks[1])
	assertUdpPacket(t, []byte("Hi from me"), p, myAddr, theirAddr, 80, 80)

	assertTunnel(t, myAddr, theirAddr, myControl, theirControl, r)

	hMeInThem := theirControl.GetHostInfoByVpnAddr(myAddr, false)
	require.NotNil(t, hMeInThem)
	assert.Equal(t, myUplinks[0], hMeInThem.CurrentRemote, "them reaches me through uplink 0")

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksReceiveOnSecond checks receiving on the second uplink end to
// end: once the tunnel stands on uplink 0, the peer sends to the address of
// uplink 1 instead. The packet must reach my tun, and the tunnel must stay on
// the same peer address and on uplink 0: a peer writing to another of our
// sockets is not a roam, the send socket is the probe's choice.
func TestUplinksReceiveOnSecond(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, myUplinks, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, nil)
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24", nil)
	myControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	theirControl.Start()

	myAddr, theirAddr := myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr()
	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi from me")))
	routeAvoidingUplink(t, r, theirControl, myUplinks[1])
	assertTunnel(t, myAddr, theirAddr, myControl, theirControl, r)

	before := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, before)
	require.Equal(t, uint8(0), before.CurrentUplink, "the tunnel came up on uplink 0")

	theirControl.InjectTunPacket(BuildTunUDPPacket(myAddr, 80, theirAddr, 80, []byte("Hi on uplink 1")))
	p := theirControl.GetFromUDP(true)
	require.Equal(t, myUplinks[0], p.To, "them still sends to uplink 0")
	p.To = myUplinks[1]
	r.InjectUDPPacket(theirControl, myControl, p)

	got := myControl.GetFromTun(true)
	assertUdpPacket(t, []byte("Hi on uplink 1"), got, theirAddr, myAddr, 80, 80)

	after := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, after)
	assert.Equal(t, before.CurrentRemote, after.CurrentRemote, "same peer address, no roam")
	assert.Equal(t, theirUdpAddr, after.CurrentRemote)
	assert.Equal(t, uint8(0), after.CurrentUplink, "a packet on uplink 1 does not move the tunnel")

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksSendFollowsTunnel checks sending on the uplink of the tunnel:
// once the tunnel to them is moved onto uplink 1, a packet from my tun must
// leave from the address of uplink 1 and still reach them. Before 084 every
// send went out of uplink 0 whatever the tunnel said.
func TestUplinksSendFollowsTunnel(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, myUplinks, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, nil)
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24", nil)
	myControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	theirControl.Start()

	myAddr, theirAddr := myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr()
	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi from me")))
	routeAvoidingUplink(t, r, theirControl, myUplinks[1])
	assertTunnel(t, myAddr, theirAddr, myControl, theirControl, r)

	before := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, before)
	require.Equal(t, uint8(0), before.CurrentUplink, "the tunnel came up on uplink 0")

	require.True(t, myControl.SetRemoteVia(theirAddr, theirUdpAddr, 1))
	moved := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, moved)
	require.Equal(t, uint8(1), moved.CurrentUplink)

	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi on uplink 1")))
	p := myControl.GetFromUDP(true)
	assert.Equal(t, myUplinks[1], p.From, "the packet leaves from the socket of uplink 1")
	assert.Equal(t, theirUdpAddr, p.To)
	r.InjectUDPPacket(myControl, theirControl, p)

	got := theirControl.GetFromTun(true)
	assertUdpPacket(t, []byte("Hi on uplink 1"), got, myAddr, theirAddr, 80, 80)

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksHandshakeBothUplinks checks Р21 on the initiator: stage 0 leaves
// from both uplinks, the responder answers each from where it came, and the
// tunnel stands on the uplink of the first stage 2 delivered. The second
// stage 2 carries an index the initiator already retired and must be dropped
// without touching the tunnel. Stage 2 of uplink 1 is delivered first on
// purpose, so the result cannot pass by defaulting to uplink 0.
func TestUplinksHandshakeBothUplinks(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, myUplinks, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, nil)
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24", nil)
	myControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	theirControl.Start()

	myAddr, theirAddr := myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr()
	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi from me")))

	stage0 := []*udp.Packet{myControl.GetFromUDP(true), myControl.GetFromUDP(true)}
	froms := []netip.AddrPort{stage0[0].From, stage0[1].From}
	assert.ElementsMatch(t, myUplinks, froms, "one stage 0 from each uplink")
	for _, p := range stage0 {
		requireHandshake(t, p, 1)
		assert.Equal(t, theirUdpAddr, p.To)
		r.InjectUDPPacket(myControl, theirControl, p)
	}

	stage2 := map[netip.AddrPort]*udp.Packet{}
	for range 2 {
		p := theirControl.GetFromUDP(true)
		requireHandshake(t, p, 2)
		stage2[p.To] = p
	}
	require.Len(t, stage2, 2, "them answers each stage 0 to the uplink it came from")

	// Injection is asynchronous: the cached tun packet leaving me is the
	// sign the first stage 2 completed the tunnel.
	r.InjectUDPPacket(theirControl, myControl, stage2[myUplinks[1]])
	cached := myControl.GetFromUDP(true)
	assert.False(t, isHandshake(cached), "the tunnel is up, no more handshakes")
	assert.Equal(t, myUplinks[1], cached.From, "data follows the uplink of the first stage 2")
	first := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, first, "the first stage 2 completes the tunnel")
	assert.Equal(t, uint8(1), first.CurrentUplink, "the tunnel stands on the uplink of the first stage 2")

	// The late stage 2 and a data packet after it both arrive on uplink 0
	// and go through its one reader in order, so once the data packet is
	// out of my tun the late stage 2 has been handled.
	r.InjectUDPPacket(theirControl, myControl, stage2[myUplinks[0]])
	theirControl.InjectTunPacket(BuildTunUDPPacket(myAddr, 80, theirAddr, 80, []byte("Hi from them")))
	back := theirControl.GetFromUDP(true)
	back.To = myUplinks[0]
	r.InjectUDPPacket(theirControl, myControl, back)
	assertUdpPacket(t, []byte("Hi from them"), myControl.GetFromTun(true), theirAddr, myAddr, 80, 80)

	second := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, second)
	assert.Equal(t, first.LocalIndex, second.LocalIndex, "the late stage 2 did not rebuild the tunnel")
	assert.Equal(t, first.RemoteIndex, second.RemoteIndex)
	assert.Equal(t, uint8(1), second.CurrentUplink, "the late stage 2 did not move the tunnel")

	r.InjectUDPPacket(myControl, theirControl, cached)
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myAddr, theirAddr, 80, 80)
	assertTunnel(t, myAddr, theirAddr, myControl, theirControl, r)

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksHandshakeWhenPrimaryDown checks the point of Р21: with
// everything from or to uplink 0 lost on the way, the tunnel still comes up,
// on uplink 1, and carries data. Before 085 stage 0 left from uplink 0 only
// and the handshake timed out.
func TestUplinksHandshakeWhenPrimaryDown(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, myUplinks, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, nil)
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24", nil)
	myControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	theirControl.Start()

	myAddr, theirAddr := myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr()
	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi from me")))

	got := routeAvoidingUplink(t, r, theirControl, myUplinks[0])
	assertUdpPacket(t, []byte("Hi from me"), got, myAddr, theirAddr, 80, 80)

	hi := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, hi)
	assert.Equal(t, uint8(1), hi.CurrentUplink, "the tunnel came up on the live uplink")

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// routeAvoidingUplink routes until a data packet reaches receiver's tun,
// dropping everything from or to the uplink address avoid, and returns that
// packet. Stage 0 leaves from every uplink (085) and the two uplink readers
// race, so a test that needs the tunnel on one uplink takes the other away
// for the handshake.
func routeAvoidingUplink(t *testing.T, r *router.R, receiver *nebula.Control, avoid netip.AddrPort) []byte {
	t.Helper()
	delivered := false
	r.RouteForAllExitFuncOrTimeout(5*time.Second, func(p *udp.Packet, c *nebula.Control) router.ExitType {
		if p.From == avoid || p.To == avoid {
			return router.Drop
		}
		if c == receiver && !isHandshake(p) {
			delivered = true
			return router.RouteAndExit
		}
		return router.KeepRouting
	})
	require.True(t, delivered, "no data packet reached the receiver")
	return receiver.GetFromTun(true)
}

// requireHandshake fails unless p is a handshake packet with the given
// message counter: 1 for stage 0, 2 for stage 2.
func requireHandshake(t *testing.T, p *udp.Packet, counter uint64) {
	t.Helper()
	h := &header.H{}
	require.NoError(t, h.Parse(p.Data))
	require.Equal(t, header.Handshake, h.Type)
	require.Equal(t, counter, h.MessageCounter)
}

func isHandshake(p *udp.Packet) bool {
	h := &header.H{}
	return h.Parse(p.Data) == nil && h.Type == header.Handshake
}

// TestUplinksWhoamiAdvertisesBothAddrs checks Р22 end to end: the lighthouse
// learns the address of only the uplink my tunnel to it stands on, whoami
// from every uplink tells me the public address of each, and my update makes
// the lighthouse hand out both. The uplinks get documentation addresses that
// look public, a 10.x address would be dropped by appendObserved as private.
// Whoami arrives on both uplinks, so the lighthouse must not roam my tunnel
// after it (088): that is checked on every step, not only at the end.
func TestUplinksWhoamiAdvertisesBothAddrs(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	lhControl, lhVpnIpNet, lhUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "lh  ", "10.128.0.1/24",
		m{"lighthouse": m{"am_lighthouse": true}})
	lhAddr := lhVpnIpNet[0].Addr()
	myControl, myVpnIpNet, _, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.2/24", 2, m{
		"lighthouse":      m{"hosts": []any{lhAddr.String()}, "interval": 1},
		"static_host_map": m{lhAddr.String(): []any{lhUdpAddr.String()}},
	})
	public := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:4242"), netip.MustParseAddrPort("203.0.113.1:4242")}
	for i, a := range public {
		myControl.SetUplinkAddr(i, a)
	}
	// Only the observed addresses may reach the lighthouse: this machine's
	// own interfaces would make "both addresses advertised" trivially true
	// for no reason at all.
	myControl.SetLocalAddrsFn(func(*nebula.LocalAllowList) []netip.Addr { return nil })

	r := router.NewR(t, lhControl, myControl)
	defer r.RenderFlow()
	lhControl.Start()
	myControl.Start()

	myAddr := myVpnIpNet[0].Addr()
	myControl.InjectTunPacket(BuildTunUDPPacket(lhAddr, 80, myAddr, 80, []byte("Hi lighthouse")))
	r.RouteForAllUntilTxTun(lhControl)
	hi := lhControl.GetHostInfoByVpnAddr(myAddr, false)
	require.NotNil(t, hi)
	remote := hi.CurrentRemote
	require.Contains(t, public, remote, "the tunnel stands on one of my uplinks")

	still, rounds := true, 0
	done := waitFor(t, 10*time.Second, func() {
		r.RouteFor(200 * time.Millisecond)
		rounds++
	}, func() bool {
		if h := lhControl.GetHostInfoByVpnAddr(myAddr, false); h == nil || h.CurrentRemote != remote {
			still = false
		}
		return !still || (observedBoth(myControl, public) && hasAll(reportedAddrs(t, lhControl, myAddr), public))
	})
	require.True(t, still, "whoami moved the lighthouse's tunnel to me off %s", remote)
	require.True(t, done, "observed %v, lighthouse has %v", myControl.ListUplinks(), reportedAddrs(t, lhControl, myAddr))
	t.Logf("both addresses advertised after %d routing steps", rounds)

	r.RenderHostmaps("Final hostmaps", lhControl, myControl)
	myControl.Stop()
	lhControl.Stop()
}

// observedBoth reports whether every uplink i observed exactly want[i].
func observedBoth(c *nebula.Control, want []netip.AddrPort) bool {
	ups := c.ListUplinks()
	if len(ups) != len(want) {
		return false
	}
	for i, u := range ups {
		if len(u.Observed) != 1 || u.Observed[0] != want[i] {
			return false
		}
	}
	return true
}

func hasAll(got, want []netip.AddrPort) bool {
	for _, w := range want {
		if !slices.Contains(got, w) {
			return false
		}
	}
	return true
}

// uplinkProbeTimers probe every second and check tunnels every second, as in
// TestPathProbePinsARelay. The margin is the default 10ms: two in-process
// channels are equally fast, and 1ms would let scheduler noise decide what
// Р23 says the margin decides. Deletion of a silent tunnel waits 12s, well
// after the probe has had a chance to move it: a move by a new handshake is
// the failure the tests look for, and an early deletion would cause one.
var uplinkProbeTimers = m{"timers": m{
	"path_probe_interval":       "1s",
	"path_probe_margin":         "10ms",
	"connection_alive_interval": 1,
	"pending_deletion_interval": 12,
}}

// uplinkPair brings up me with two uplinks and them, with the tunnel between
// them on uplink 0 and probing on at me.
type uplinkPair struct {
	r                 *router.R
	me, them          *nebula.Control
	myAddr, theirAddr netip.Addr
	ups               []netip.AddrPort
	testsOn1          int
}

func newUplinkPair(t *testing.T) *uplinkPair {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})
	me, myVpnIpNet, ups, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, uplinkProbeTimers)
	// them keeps the e2e default check of 2s but not its 2s deletion: it
	// hears nothing from me between the drop and the move either, and a
	// tunnel it deleted would come back only through a new handshake.
	them, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24",
		m{"timers": m{"connection_alive_interval": 2, "pending_deletion_interval": 12}})
	me.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	p := &uplinkPair{r: router.NewR(t, me, them), me: me, them: them,
		myAddr: myVpnIpNet[0].Addr(), theirAddr: theirVpnIpNet[0].Addr(), ups: ups}
	me.Start()
	them.Start()
	me.InjectTunPacket(BuildTunUDPPacket(p.theirAddr, 80, p.myAddr, 80, []byte("Hi from me")))
	routeAvoidingUplink(t, p.r, them, ups[1])
	assertTunnel(t, p.myAddr, p.theirAddr, me, them, p.r)
	require.Equal(t, uint8(0), p.mine(t).CurrentUplink, "the tunnel came up on uplink 0")
	return p
}

func (p *uplinkPair) stop() {
	p.r.RenderHostmaps("Final hostmaps", p.me, p.them)
	p.me.Stop()
	p.them.Stop()
}

func (p *uplinkPair) mine(t *testing.T) *nebula.ControlHostInfo {
	hi := p.me.GetHostInfoByVpnAddr(p.theirAddr, false)
	require.NotNil(t, hi, "me lost the tunnel to them")
	return hi
}

func (p *uplinkPair) theirs(t *testing.T) *nebula.ControlHostInfo {
	hi := p.them.GetHostInfoByVpnAddr(p.myAddr, false)
	require.NotNil(t, hi, "them lost the tunnel to me")
	return hi
}

// route is the ExitFunc of the pair: it loses everything from or to dead,
// unless dead is the zero address, and counts the test requests leaving
// uplink 1. Data stays on the tunnel's uplink 0 until the move, so before it
// these are the probe legs of uplink 1, one per round.
func (p *uplinkPair) route(dead netip.AddrPort) router.ExitFunc {
	return func(pk *udp.Packet, _ *nebula.Control) router.ExitType {
		h := &header.H{}
		if pk.From == p.ups[1] && h.Parse(pk.Data) == nil && h.Type == header.Test && h.Subtype == header.TestRequest {
			p.testsOn1++
		}
		if dead.IsValid() && (pk.From == dead || pk.To == dead) {
			return router.Drop
		}
		return router.KeepRouting
	}
}

// step sends a packet each way, routes for 200ms and drains both tuns. Data
// both ways keeps the tunnel in use the way TestPathProbePinsARelay does;
// routing for the pause instead of sleeping lets the probes through. While
// an uplink is down the packets may be lost, so delivery is not awaited.
func (p *uplinkPair) step(dead netip.AddrPort) {
	p.me.InjectTunPacket(BuildTunUDPPacket(p.theirAddr, 80, p.myAddr, 80, []byte("out")))
	p.them.InjectTunPacket(BuildTunUDPPacket(p.myAddr, 80, p.theirAddr, 80, []byte("back")))
	p.r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, p.route(dead))
	for _, c := range []*nebula.Control{p.me, p.them} {
		for c.GetFromTun(false) != nil {
		}
	}
}

// exchange requires a packet to get through each way with dead still lost.
// The router cannot drop and wait for a tun at once, so it routes in short
// slices and looks at the receiver's tun between them.
func (p *uplinkPair) exchange(t *testing.T, dead netip.AddrPort) {
	t.Helper()
	for _, d := range []struct {
		from, to         *nebula.Control
		fromAddr, toAddr netip.Addr
	}{{p.me, p.them, p.myAddr, p.theirAddr}, {p.them, p.me, p.theirAddr, p.myAddr}} {
		d.from.InjectTunPacket(BuildTunUDPPacket(d.toAddr, 80, d.fromAddr, 80, []byte("check")))
		got := false
		waitFor(t, 3*time.Second, func() {
			p.r.RouteForAllExitFuncOrTimeout(50*time.Millisecond, p.route(dead))
			for b := d.to.GetFromTun(false); b != nil; b = d.to.GetFromTun(false) {
				got = got || bytes.Contains(b, []byte("check"))
			}
		}, func() bool { return got })
		require.True(t, got, "no packet %s -> %s with %s down", d.fromAddr, d.toAddr, dead)
	}
}

// waitFor runs step until cond holds or d runs out, and reports whether cond
// held. cond is checked before the first step too.
func waitFor(t *testing.T, d time.Duration, step func(), cond func() bool) bool {
	t.Helper()
	end := time.Now().Add(d)
	for !cond() {
		if time.Now().After(end) {
			return false
		}
		step()
	}
	return true
}

// leaveDeadUplink takes uplink 0 of me down both ways and waits for the probe
// to move the tunnel to uplink 1. It requires the move to keep the tunnel's
// index, a packet to get through each way afterwards and them to reach me at
// the address of uplink 1, and returns how long the move took and how many
// probe rounds went out meanwhile.
func leaveDeadUplink(t *testing.T, p *uplinkPair) (time.Duration, int) {
	index := p.mine(t).LocalIndex
	dead := p.ups[0]
	start := time.Now()
	p.testsOn1 = 0
	moved := waitFor(t, 15*time.Second, func() { p.step(dead) }, func() bool {
		return p.mine(t).CurrentUplink == 1
	})
	took, rounds := time.Since(start), p.testsOn1
	require.True(t, moved, "the tunnel stayed on dead uplink 0 for %s", took)
	t.Logf("moved to uplink 1 in %s, %d probe rounds", took.Round(time.Millisecond), rounds)

	require.Equal(t, index, p.mine(t).LocalIndex, "moved by a new handshake, not by the path probe")
	p.exchange(t, dead)
	assert.Equal(t, p.ups[1], p.theirs(t).CurrentRemote, "them reaches me through uplink 1")
	return took, rounds
}

// TestUplinksProbeLeavesDeadUplink checks the point of Р23: a channel that
// goes down in both directions is left by the path probe, on the same
// tunnel, without waiting for the tunnel to die and be handshaken again.
func TestUplinksProbeLeavesDeadUplink(t *testing.T) {
	p := newUplinkPair(t)
	defer p.r.RenderFlow()
	leaveDeadUplink(t, p)
	p.stop()
}

// TestUplinksNoFlapWhenBothAlive continues the move: uplink 0 comes back, and
// with two equally fast channels the difference stays under the margin, so
// the tunnel must stay on uplink 1 and them must keep my address (Р23, the
// same margin as for relays).
func TestUplinksNoFlapWhenBothAlive(t *testing.T) {
	p := newUplinkPair(t)
	defer p.r.RenderFlow()
	leaveDeadUplink(t, p)

	theirRemote := p.theirs(t).CurrentRemote
	holdFor(t, 3*time.Second, func() { p.step(netip.AddrPort{}) }, func() {
		require.Equal(t, uint8(1), p.mine(t).CurrentUplink, "the tunnel flapped back to uplink 0")
		require.Equal(t, theirRemote, p.theirs(t).CurrentRemote, "them moved off my uplink 1")
	})
	p.stop()
}

// TestUplinksPeerDoesNotRoamOnProbe checks 089b: with both uplinks alive the
// probe leaves from each of them, and the leg from uplink 1 must not move
// them onto my second address, nor me off uplink 0.
func TestUplinksPeerDoesNotRoamOnProbe(t *testing.T) {
	p := newUplinkPair(t)
	defer p.r.RenderFlow()

	p.testsOn1 = 0
	holdFor(t, 3*time.Second, func() { p.step(netip.AddrPort{}) }, func() {
		require.Equal(t, p.ups[0], p.theirs(t).CurrentRemote, "them roamed on a probe")
		require.Equal(t, uint8(0), p.mine(t).CurrentUplink, "me moved off uplink 0")
	})
	require.NotZero(t, p.testsOn1, "no probe left uplink 1, the test proved nothing")
	p.stop()
}

// holdFor runs step for d and check after every step: a property that must
// hold throughout is checked throughout, not only at the end.
func holdFor(t *testing.T, d time.Duration, step, check func()) {
	t.Helper()
	end := time.Now().Add(d)
	check()
	for time.Now().Before(end) {
		step()
		check()
	}
}
