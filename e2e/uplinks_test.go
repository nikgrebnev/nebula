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
