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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPathProbePinsARelay exercises timers.path_probe_interval end to end over
// two competing relay paths and verifies that a relay pin is selected and
// exposed via ControlHostInfo.
func TestPathProbePinsARelay(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, _, myConf := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24", m{
		"relay": m{"use_relays": true, "relays": []string{"10.128.0.128", "10.128.0.129"}},
		"timers": m{
			"path_probe_interval":       "1s",
			"path_probe_margin":         "1ms",
			"connection_alive_interval": 1,
		},
	})
	helper1Control, helper1VpnIpNet, helper1UdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "helper1", "10.128.0.128/24",
		m{"relay": m{"am_relay": true}})
	helper2Control, helper2VpnIpNet, helper2UdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "helper2", "10.128.0.129/24",
		m{"relay": m{"am_relay": true}})
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them   ", "10.128.0.2/24",
		m{"relay": m{"use_relays": true}})

	require.Equal(t, time.Second, myConf.GetDuration("timers.path_probe_interval", 0))

	myControl.InjectLightHouseAddr(helper1VpnIpNet[0].Addr(), helper1UdpAddr)
	myControl.InjectLightHouseAddr(helper2VpnIpNet[0].Addr(), helper2UdpAddr)
	myControl.InjectRelays(theirVpnIpNet[0].Addr(), []netip.Addr{helper1VpnIpNet[0].Addr(), helper2VpnIpNet[0].Addr()})
	helper1Control.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)
	helper2Control.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, helper1Control, helper2Control, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	helper1Control.Start()
	helper2Control.Start()
	theirControl.Start()

	for _, h := range []struct {
		control *nebula.Control
		addr    netip.Addr
	}{{helper1Control, helper1VpnIpNet[0].Addr()}, {helper2Control, helper2VpnIpNet[0].Addr()}} {
		myControl.InjectTunPacket(BuildTunUDPPacket(h.addr, 80, myVpnIpNet[0].Addr(), 80, []byte("wake")))
		r.RouteForAllUntilTxTun(h.control)
	}

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("hello")))
	p := r.RouteForAllUntilTxTun(theirControl)
	assertUdpPacket(t, []byte("hello"), p, myVpnIpNet[0].Addr(), theirVpnIpNet[0].Addr(), 80, 80)

	pinned := netip.Addr{}
	for i := 0; i < 60 && !pinned.IsValid(); i++ {
		myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("out")))
		r.RouteForAllUntilTxTun(theirControl)
		theirControl.InjectTunPacket(BuildTunUDPPacket(myVpnIpNet[0].Addr(), 80, theirVpnIpNet[0].Addr(), 80, []byte("back")))
		r.RouteForAllUntilTxTun(myControl)
		time.Sleep(200 * time.Millisecond)

		if hi := myControl.GetHostInfoByVpnAddr(theirVpnIpNet[0].Addr(), false); hi != nil {
			pinned = hi.PinnedRelay
		}
	}

	require.True(t, pinned.IsValid(), "probing must pick one of the two relays")
	assert.Contains(t, []netip.Addr{helper1VpnIpNet[0].Addr(), helper2VpnIpNet[0].Addr()}, pinned)

	myControl.Stop()
	helper1Control.Stop()
	helper2Control.Stop()
	theirControl.Stop()
}

// TestPathProbeOffByDefault verifies that leaving timers.path_probe_interval
// unset preserves default behavior and never pins a relay.
func TestPathProbeOffByDefault(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, _, _ := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24", m{
		"relay":  m{"use_relays": true, "relays": []string{"10.128.0.128", "10.128.0.129"}},
		"timers": m{"connection_alive_interval": 1},
	})
	helper1Control, helper1VpnIpNet, helper1UdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "helper1", "10.128.0.128/24",
		m{"relay": m{"am_relay": true}})
	helper2Control, helper2VpnIpNet, helper2UdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "helper2", "10.128.0.129/24",
		m{"relay": m{"am_relay": true}})
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them   ", "10.128.0.2/24",
		m{"relay": m{"use_relays": true}})

	myControl.InjectLightHouseAddr(helper1VpnIpNet[0].Addr(), helper1UdpAddr)
	myControl.InjectLightHouseAddr(helper2VpnIpNet[0].Addr(), helper2UdpAddr)
	myControl.InjectRelays(theirVpnIpNet[0].Addr(), []netip.Addr{helper1VpnIpNet[0].Addr(), helper2VpnIpNet[0].Addr()})
	helper1Control.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)
	helper2Control.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, helper1Control, helper2Control, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	helper1Control.Start()
	helper2Control.Start()
	theirControl.Start()

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("hello")))
	r.RouteForAllUntilTxTun(theirControl)

	for range 25 {
		myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("out")))
		r.RouteForAllUntilTxTun(theirControl)
		theirControl.InjectTunPacket(BuildTunUDPPacket(myVpnIpNet[0].Addr(), 80, theirVpnIpNet[0].Addr(), 80, []byte("back")))
		r.RouteForAllUntilTxTun(myControl)
		time.Sleep(200 * time.Millisecond)

		if hi := myControl.GetHostInfoByVpnAddr(theirVpnIpNet[0].Addr(), false); hi != nil {
			require.False(t, hi.PinnedRelay.IsValid())
		}
	}

	myControl.Stop()
	helper1Control.Stop()
	helper2Control.Stop()
	theirControl.Stop()
}

// TestPathProbeMeasuresTheOnlyPath checks that a peer with a single direct path
// records RTT stats in ControlHostInfo.Paths without pinning anything.
func TestPathProbeMeasuresTheOnlyPath(t *testing.T) {
	t.Parallel()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, _, _ := newSimpleServer(cert.Version1, ca, caKey, "me     ", "10.128.0.1/24", m{
		"timers": m{
			"path_probe_interval":       "1s",
			"connection_alive_interval": 1,
		},
	})
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them   ", "10.128.0.2/24", m{})

	myControl.InjectLightHouseAddr(theirVpnIpNet[0].Addr(), theirUdpAddr)

	r := router.NewR(t, myControl, theirControl)
	defer r.RenderFlow()

	myControl.Start()
	theirControl.Start()

	myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("hello")))
	r.RouteForAllUntilTxTun(theirControl)

	measured := false
	for i := 0; i < 60 && !measured; i++ {
		myControl.InjectTunPacket(BuildTunUDPPacket(theirVpnIpNet[0].Addr(), 80, myVpnIpNet[0].Addr(), 80, []byte("out")))
		r.RouteForAllUntilTxTun(theirControl)
		theirControl.InjectTunPacket(BuildTunUDPPacket(myVpnIpNet[0].Addr(), 80, theirVpnIpNet[0].Addr(), 80, []byte("back")))
		r.RouteForAllUntilTxTun(myControl)
		time.Sleep(200 * time.Millisecond)

		if hi := myControl.GetHostInfoByVpnAddr(theirVpnIpNet[0].Addr(), false); hi != nil {
			for _, p := range hi.Paths {
				if !p.Via.IsValid() && p.HaveRtt {
					measured = true
				}
			}
		}
	}
	require.True(t, measured)

	hi := myControl.GetHostInfoByVpnAddr(theirVpnIpNet[0].Addr(), false)
	require.NotNil(t, hi)
	assert.False(t, hi.PinnedRelay.IsValid())
	require.Len(t, hi.Paths, 1)
	assert.False(t, hi.Paths[0].Via.IsValid())
	assert.True(t, hi.Paths[0].Current)

	myControl.Stop()
	theirControl.Stop()
}
