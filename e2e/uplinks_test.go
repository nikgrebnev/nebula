//go:build e2e_testing
// +build e2e_testing

package e2e

import (
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/e2e/router"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUplinksRouterSeesAllAddrs is the ground the uplink tests stand on: a
// node with two sockets is registered with the router under both addresses
// and a plain tunnel still comes up and carries data through uplink 0, the
// socket everything without a chosen uplink uses. Before the router learned
// several addresses per node, the second socket was unknown to it and a
// repeated address panicked in NewR.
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
	p := r.RouteForAllUntilTxTun(theirControl)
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
	r.RouteForAllUntilTxTun(theirControl)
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
	r.RouteForAllUntilTxTun(theirControl)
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
