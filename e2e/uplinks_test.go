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
