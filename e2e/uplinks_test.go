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

// TestUplinksRouterSeesAllAddrs verifies a node with two uplink sockets
// registers both addresses with the router and carries traffic on uplink 0.
func TestUplinksRouterSeesAllAddrs(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version1, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	myControl, myVpnIpNet, myUplinks, _ := newSimpleServerWithUplinks(cert.Version1, ca, caKey, "me  ", "10.128.0.1/24", 2, nil)
	theirControl, theirVpnIpNet, theirUdpAddr, _ := newSimpleServer(cert.Version1, ca, caKey, "them", "10.128.0.2/24", nil)

	require.Len(t, myUplinks, 2)
	require.NotEqual(t, myUplinks[0], myUplinks[1], "every uplink needs a distinct address")
	assert.Equal(t, myUplinks, myControl.GetUDPAddrs(), "control reports uplink sockets in config order")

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
	assert.Equal(t, myUplinks[0], hMeInThem.CurrentRemote, "peer reaches us through uplink 0")

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksReceiveOnSecond verifies packets arriving on a secondary uplink
// are delivered to TUN without triggering a roam or changing the outbound uplink.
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
	require.Equal(t, uint8(0), before.CurrentUplink, "tunnel came up on uplink 0")

	theirControl.InjectTunPacket(BuildTunUDPPacket(myAddr, 80, theirAddr, 80, []byte("Hi on uplink 1")))
	p := theirControl.GetFromUDP(true)
	require.Equal(t, myUplinks[0], p.To, "peer still targets uplink 0")
	p.To = myUplinks[1]
	r.InjectUDPPacket(theirControl, myControl, p)

	got := myControl.GetFromTun(true)
	assertUdpPacket(t, []byte("Hi on uplink 1"), got, theirAddr, myAddr, 80, 80)

	after := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, after)
	assert.Equal(t, before.CurrentRemote, after.CurrentRemote, "same peer address, no roam")
	assert.Equal(t, theirUdpAddr, after.CurrentRemote)
	assert.Equal(t, uint8(0), after.CurrentUplink, "receiving on uplink 1 does not move outbound uplink")

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksSendFollowsTunnel verifies outbound packets leave through the
// socket matching the tunnel's selected uplink.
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
	require.Equal(t, uint8(0), before.CurrentUplink, "tunnel came up on uplink 0")

	require.True(t, myControl.SetRemoteVia(theirAddr, theirUdpAddr, 1))
	moved := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, moved)
	require.Equal(t, uint8(1), moved.CurrentUplink)

	myControl.InjectTunPacket(BuildTunUDPPacket(theirAddr, 80, myAddr, 80, []byte("Hi on uplink 1")))
	p := myControl.GetFromUDP(true)
	assert.Equal(t, myUplinks[1], p.From, "packet leaves from uplink 1 socket")
	assert.Equal(t, theirUdpAddr, p.To)
	r.InjectUDPPacket(myControl, theirControl, p)

	got := theirControl.GetFromTun(true)
	assertUdpPacket(t, []byte("Hi on uplink 1"), got, myAddr, theirAddr, 80, 80)

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksHandshakeBothUplinks verifies stage 0 fans out from both uplinks,
// the responder answers each on its arrival path, the tunnel locks onto the
// first stage 2 received, and the late stage 2 is harmlessly dropped.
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
	require.Len(t, stage2, 2, "responder answers each stage 0 to its source uplink")

	r.InjectUDPPacket(theirControl, myControl, stage2[myUplinks[1]])
	cached := myControl.GetFromUDP(true)
	assert.False(t, isHandshake(cached), "tunnel is up, cached data leaves immediately")
	assert.Equal(t, myUplinks[1], cached.From, "data follows uplink of first stage 2")
	first := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, first, "first stage 2 completes the tunnel")
	assert.Equal(t, uint8(1), first.CurrentUplink, "tunnel stands on uplink of first stage 2")

	r.InjectUDPPacket(theirControl, myControl, stage2[myUplinks[0]])
	theirControl.InjectTunPacket(BuildTunUDPPacket(myAddr, 80, theirAddr, 80, []byte("Hi from them")))
	back := theirControl.GetFromUDP(true)
	back.To = myUplinks[0]
	r.InjectUDPPacket(theirControl, myControl, back)
	assertUdpPacket(t, []byte("Hi from them"), myControl.GetFromTun(true), theirAddr, myAddr, 80, 80)

	second := myControl.GetHostInfoByVpnAddr(theirAddr, false)
	require.NotNil(t, second)
	assert.Equal(t, first.LocalIndex, second.LocalIndex, "late stage 2 did not rebuild tunnel")
	assert.Equal(t, first.RemoteIndex, second.RemoteIndex)
	assert.Equal(t, uint8(1), second.CurrentUplink, "late stage 2 did not move tunnel")

	r.InjectUDPPacket(myControl, theirControl, cached)
	assertUdpPacket(t, []byte("Hi from me"), theirControl.GetFromTun(true), myAddr, theirAddr, 80, 80)
	assertTunnel(t, myAddr, theirAddr, myControl, theirControl, r)

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

// TestUplinksHandshakeWhenPrimaryDown verifies a tunnel still comes up on
// uplink 1 when uplink 0 is completely blackholed.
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
	assert.Equal(t, uint8(1), hi.CurrentUplink, "tunnel came up on live uplink")

	r.RenderHostmaps("Final hostmaps", myControl, theirControl)
	myControl.Stop()
	theirControl.Stop()
}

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

// TestUplinksWhoamiAdvertisesBothAddrs verifies HostWhoami discovers both
// uplinks' public addresses and advertises them to the lighthouse without
// causing the lighthouse to roam the tunnel onto the secondary uplink.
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
	require.Contains(t, public, remote, "tunnel stands on one of our uplinks")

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
	require.True(t, still, "whoami roamed the lighthouse tunnel off %s", remote)
	require.True(t, done, "observed %v, lighthouse has %v", myControl.ListUplinks(), reportedAddrs(t, lhControl, myAddr))
	t.Logf("both addresses advertised after %d routing steps", rounds)

	r.RenderHostmaps("Final hostmaps", lhControl, myControl)
	myControl.Stop()
	lhControl.Stop()
}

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

var uplinkProbeTimers = m{"timers": m{
	"path_probe_interval":       "1s",
	"path_probe_margin":         "10ms",
	"connection_alive_interval": 1,
	"pending_deletion_interval": 12,
}}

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
	require.Equal(t, uint8(0), p.mine(t).CurrentUplink, "tunnel came up on uplink 0")
	return p
}

func (p *uplinkPair) stop() {
	p.r.RenderHostmaps("Final hostmaps", p.me, p.them)
	p.me.Stop()
	p.them.Stop()
}

func (p *uplinkPair) mine(t *testing.T) *nebula.ControlHostInfo {
	hi := p.me.GetHostInfoByVpnAddr(p.theirAddr, false)
	require.NotNil(t, hi, "me lost tunnel to them")
	return hi
}

func (p *uplinkPair) theirs(t *testing.T) *nebula.ControlHostInfo {
	hi := p.them.GetHostInfoByVpnAddr(p.myAddr, false)
	require.NotNil(t, hi, "them lost tunnel to me")
	return hi
}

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

func (p *uplinkPair) step(dead netip.AddrPort) {
	p.me.InjectTunPacket(BuildTunUDPPacket(p.theirAddr, 80, p.myAddr, 80, []byte("out")))
	p.them.InjectTunPacket(BuildTunUDPPacket(p.myAddr, 80, p.theirAddr, 80, []byte("back")))
	p.r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, p.route(dead))
	for _, c := range []*nebula.Control{p.me, p.them} {
		for c.GetFromTun(false) != nil {
		}
	}
}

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

func leaveDeadUplink(t *testing.T, p *uplinkPair) (time.Duration, int) {
	index := p.mine(t).LocalIndex
	dead := p.ups[0]
	start := time.Now()
	p.testsOn1 = 0
	moved := waitFor(t, 15*time.Second, func() { p.step(dead) }, func() bool {
		return p.mine(t).CurrentUplink == 1
	})
	took, rounds := time.Since(start), p.testsOn1
	require.True(t, moved, "tunnel stayed on dead uplink 0 for %s", took)
	t.Logf("moved to uplink 1 in %s, %d probe rounds", took.Round(time.Millisecond), rounds)

	require.Equal(t, index, p.mine(t).LocalIndex, "must switch uplinks on the same tunnel without re-handshaking")
	p.exchange(t, dead)
	assert.Equal(t, p.ups[1], p.theirs(t).CurrentRemote, "peer roamed to uplink 1")
	return took, rounds
}

// TestUplinksProbeLeavesDeadUplink verifies path probing moves a tunnel off a
// dead primary uplink onto the live secondary uplink without re-handshaking.
func TestUplinksProbeLeavesDeadUplink(t *testing.T) {
	p := newUplinkPair(t)
	defer p.r.RenderFlow()
	leaveDeadUplink(t, p)
	p.stop()
}

// TestUplinksNoFlapWhenBothAlive verifies that after uplink 0 recovers, equal
// RTTs stay within path_probe_margin and do not flap back.
func TestUplinksNoFlapWhenBothAlive(t *testing.T) {
	p := newUplinkPair(t)
	defer p.r.RenderFlow()
	leaveDeadUplink(t, p)

	theirRemote := p.theirs(t).CurrentRemote
	holdFor(t, 3*time.Second, func() { p.step(netip.AddrPort{}) }, func() {
		require.Equal(t, uint8(1), p.mine(t).CurrentUplink, "tunnel flapped back to uplink 0")
		require.Equal(t, theirRemote, p.theirs(t).CurrentRemote, "peer moved off uplink 1")
	})
	p.stop()
}

// TestUplinksPeerDoesNotRoamOnProbe verifies per-uplink probes leaving uplink 1
// do not cause the peer to roam off uplink 0.
func TestUplinksPeerDoesNotRoamOnProbe(t *testing.T) {
	p := newUplinkPair(t)
	defer p.r.RenderFlow()

	p.testsOn1 = 0
	holdFor(t, 3*time.Second, func() { p.step(netip.AddrPort{}) }, func() {
		require.Equal(t, p.ups[0], p.theirs(t).CurrentRemote, "peer roamed on path probe")
		require.Equal(t, uint8(0), p.mine(t).CurrentUplink, "me moved off uplink 0")
	})
	require.NotZero(t, p.testsOn1, "no probe left uplink 1")
	p.stop()
}

func holdFor(t *testing.T, d time.Duration, step, check func()) {
	t.Helper()
	end := time.Now().Add(d)
	check()
	for time.Now().Before(end) {
		step()
		check()
	}
}

// TestUplinksEmergencyFailoverWithWhoamiAndTwoMinuteProbe verifies that with a
// 2m path_probe_interval, unidirectional outbound traffic, and live
// HostWhoamiReply traffic arriving on uplink 1, killing uplink 0 still detects
// tunnel silence, triggers an emergency probe, switches to uplink 1 without
// tearing down the tunnel, and roams the lighthouse to uplink 1 in 1 RTT.
func TestUplinksEmergencyFailoverWithWhoamiAndTwoMinuteProbe(t *testing.T) {
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now(), time.Now().Add(10*time.Minute), nil, nil, []string{})

	lh, lhNet, lhUdp, _ := newSimpleServer(cert.Version2, ca, caKey, "lh  ", "10.128.0.1/24", m{
		"lighthouse": m{"am_lighthouse": true},
		"timers":     m{"connection_alive_interval": 2, "pending_deletion_interval": 20},
	})
	lhAddr := lhNet[0].Addr()
	me, myNet, _, _ := newSimpleServerWithUplinks(cert.Version2, ca, caKey, "me  ", "10.128.0.2/24", 2, m{
		"lighthouse":      m{"hosts": []any{lhAddr.String()}, "interval": 1},
		"static_host_map": m{lhAddr.String(): []any{lhUdp.String()}},
		"timers": m{
			"path_probe_interval":       "2m",
			"path_probe_margin":         "10ms",
			"connection_alive_interval": 2,
			"pending_deletion_interval": 8,
		},
	})
	public := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:4242"), netip.MustParseAddrPort("203.0.113.1:4242")}
	for i, a := range public {
		me.SetUplinkAddr(i, a)
	}
	me.SetLocalAddrsFn(func(*nebula.LocalAllowList) []netip.Addr { return nil })

	r := router.NewR(t, lh, me)
	defer r.RenderFlow()
	lh.Start()
	me.Start()
	defer me.Stop()
	defer lh.Stop()

	myAddr := myNet[0].Addr()
	me.InjectTunPacket(BuildTunUDPPacket(lhAddr, 80, myAddr, 80, []byte("init")))
	up0 := waitFor(t, 5*time.Second, func() {
		r.RouteForAllExitFuncOrTimeout(100*time.Millisecond, func(pk *udp.Packet, _ *nebula.Control) router.ExitType {
			if pk.From == public[1] || pk.To == public[1] {
				return router.Drop
			}
			return router.KeepRouting
		})
	}, func() bool {
		return lh.GetFromTun(false) != nil
	})
	require.True(t, up0, "initial tunnel on uplink 0 never came up")
	assertTunnel(t, myAddr, lhAddr, me, lh, r)

	settled := waitFor(t, 10*time.Second, func() {
		me.InjectTunPacket(BuildTunUDPPacket(lhAddr, 80, myAddr, 80, []byte("warm")))
		r.RouteFor(200 * time.Millisecond)
		for lh.GetFromTun(false) != nil {
		}
		for me.GetFromTun(false) != nil {
		}
	}, func() bool {
		hi := me.GetHostInfoByVpnAddr(lhAddr, false)
		return hi != nil && len(hi.Paths) >= 2 && observedBoth(me, public)
	})
	require.True(t, settled, "initial probe and whoami never settled")

	before := me.GetHostInfoByVpnAddr(lhAddr, false)
	require.NotNil(t, before)
	require.Equal(t, uint8(0), before.CurrentUplink)
	origIndex := before.LocalIndex

	dead := public[0]
	dropDead := func(pk *udp.Packet, _ *nebula.Control) router.ExitType {
		if pk.From == dead || pk.To == dead {
			return router.Drop
		}
		return router.KeepRouting
	}
	moved := waitFor(t, 15*time.Second, func() {
		me.InjectTunPacket(BuildTunUDPPacket(lhAddr, 80, myAddr, 80, []byte("unidirectional")))
		r.RouteForAllExitFuncOrTimeout(200*time.Millisecond, dropDead)
		for lh.GetFromTun(false) != nil {
		}
	}, func() bool {
		hi := me.GetHostInfoByVpnAddr(lhAddr, false)
		return hi != nil && hi.CurrentUplink == 1
	})
	require.True(t, moved, "tunnel failed to leave dead uplink 0 with 2m probe interval and live whoami on uplink 1")

	after := me.GetHostInfoByVpnAddr(lhAddr, false)
	require.NotNil(t, after)
	assert.Equal(t, origIndex, after.LocalIndex, "must switch uplinks on the same tunnel without hitting deleteTunnel")

	roamed := waitFor(t, 3*time.Second, func() {
		r.RouteForAllExitFuncOrTimeout(100*time.Millisecond, dropDead)
	}, func() bool {
		h := lh.GetHostInfoByVpnAddr(myAddr, false)
		return h != nil && h.CurrentRemote == public[1]
	})
	require.True(t, roamed, "lighthouse must roam to uplink 1 via empty TestRequest")

	lh.InjectTunPacket(BuildTunUDPPacket(myAddr, 80, lhAddr, 80, []byte("return-check")))
	gotBack := waitFor(t, 3*time.Second, func() {
		r.RouteForAllExitFuncOrTimeout(50*time.Millisecond, dropDead)
	}, func() bool {
		for b := me.GetFromTun(false); b != nil; b = me.GetFromTun(false) {
			if bytes.Contains(b, []byte("return-check")) {
				return true
			}
		}
		return false
	})
	require.True(t, gotBack, "return traffic must flow over uplink 1")
}
