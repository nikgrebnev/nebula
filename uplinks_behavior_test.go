package nebula

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeRecConn records the destination and bytes of every WriteTo and can fail on demand.
type writeRecConn struct {
	udp.Conn
	fail error
	to   []netip.AddrPort
	data [][]byte
}

func (c *writeRecConn) WriteTo(b []byte, addr netip.AddrPort) error {
	if c.fail != nil {
		return c.fail
	}
	c.to = append(c.to, addr)
	c.data = append(c.data, append([]byte(nil), b...))
	return nil
}

type uplinkCaptureConn struct {
	udp.NoopConn
	onWrite func([]byte)
}

func (c *uplinkCaptureConn) WriteTo(b []byte, _ netip.AddrPort) error {
	c.onWrite(b)
	return nil
}

func remotesOf(t *testing.T, addrs ...netip.AddrPort) *RemoteList {
	t.Helper()
	r := NewRemoteList([]netip.Addr{netip.MustParseAddr("172.1.1.2")}, nil)
	for i, a := range addrs {
		r.LearnRemote(netip.AddrFrom4([4]byte{172, 1, 1, byte(2 + i)}), a)
	}
	require.ElementsMatch(t, addrs, r.CopyAddrs(nil))
	return r
}

func testHostMapNoRanges(l *slog.Logger) *HostMap {
	hm := newHostMap(l)
	hm.preferredRanges.Store(&[]netip.Prefix{})
	return hm
}

func TestHostInfo_RemoteVia(t *testing.T) {
	vpn := netip.MustParseAddr("10.128.0.2")
	public := netip.MustParseAddrPort("203.0.113.7:4242")
	lan := netip.MustParseAddrPort("192.168.1.7:4242")

	tests := []struct {
		name        string
		start       *remoteVia
		act         func(hi *HostInfo, hm *HostMap) bool
		wantAddr    netip.AddrPort
		wantUplink  uint8
		wantChanged bool
	}{
		{
			name:  "SetRemote resets the uplink to 0",
			start: &remoteVia{addr: public, uplink: 2},
			act: func(hi *HostInfo, _ *HostMap) bool {
				hi.SetRemote(public)
				return true
			},
			wantAddr: public, wantUplink: 0, wantChanged: true,
		},
		{
			name: "SetRemoteVia stores the pair",
			act: func(hi *HostInfo, _ *HostMap) bool {
				hi.SetRemoteVia(public, 1)
				return true
			},
			wantAddr: public, wantUplink: 1, wantChanged: true,
		},
		{
			name:  "SetRemoteVia changes only the uplink",
			start: &remoteVia{addr: public, uplink: 1},
			act: func(hi *HostInfo, _ *HostMap) bool {
				hi.SetRemoteVia(public, 3)
				return true
			},
			wantAddr: public, wantUplink: 3, wantChanged: true,
		},
		{
			name: "SetRemoteIfPreferred keeps the uplink of the first remote",
			act: func(hi *HostInfo, hm *HostMap) bool {
				return hi.SetRemoteIfPreferred(hm, ViaSender{UdpAddr: public, Uplink: 1})
			},
			wantAddr: public, wantUplink: 1, wantChanged: true,
		},
		{
			name:  "SetRemoteIfPreferred keeps the uplink when roaming to a preferred range",
			start: &remoteVia{addr: public, uplink: 0},
			act: func(hi *HostInfo, hm *HostMap) bool {
				return hi.SetRemoteIfPreferred(hm, ViaSender{UdpAddr: lan, Uplink: 2})
			},
			wantAddr: lan, wantUplink: 2, wantChanged: true,
		},
		{
			name:  "SetRemoteIfPreferred ignores a relayed packet",
			start: &remoteVia{addr: public, uplink: 1},
			act: func(hi *HostInfo, hm *HostMap) bool {
				return hi.SetRemoteIfPreferred(hm, ViaSender{UdpAddr: lan, Uplink: 2, IsRelayed: true})
			},
			wantAddr: public, wantUplink: 1, wantChanged: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hm := newHostMap(test.NewLogger())
			ranges := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
			hm.preferredRanges.Store(&ranges)
			hi := &HostInfo{
				vpnAddrs: []netip.Addr{vpn},
			}
			hi.SetRemotes(NewRemoteList([]netip.Addr{vpn}, nil))
			if tt.start != nil {
				start := *tt.start
				hi.remote.Store(&start)
			}

			assert.Equal(t, tt.wantChanged, tt.act(hi, hm))
			addr, uplink := hi.GetRemoteVia()
			assert.Equal(t, tt.wantAddr, addr)
			assert.Equal(t, tt.wantUplink, uplink)
			assert.Equal(t, tt.wantAddr, hi.GetRemote())
		})
	}
}

func TestSendOutboundBroadcastAllUplinks(t *testing.T) {
	a := netip.MustParseAddrPort("1.0.0.1:4242")
	b := netip.MustParseAddrPort("1.0.0.2:4242")
	broken := errors.New("network is unreachable")

	tests := []struct {
		name       string
		remotes    []netip.AddrPort
		fail0      error
		fail1      error
		wantSent   int
		wantErrs   int
		wantWrites [2]int
	}{
		{"both uplinks take both addresses", []netip.AddrPort{a, b}, nil, nil, 2, 0, [2]int{2, 2}},
		{"one uplink down, addresses still sent", []netip.AddrPort{a, b}, broken, nil, 2, 0, [2]int{0, 2}},
		{"both uplinks down, one address", []netip.AddrPort{a}, broken, broken, 0, 1, [2]int{0, 0}},
		{"both uplinks down, two addresses", []netip.AddrPort{a, b}, broken, broken, 0, 2, [2]int{0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := test.NewLogger()
			c0 := &writeRecConn{fail: tt.fail0}
			c1 := &writeRecConn{fail: tt.fail1}
			hm := NewHandshakeManager(l, testHostMapNoRanges(l), newTestLighthouse(), c0, defaultHandshakeConfig)
			hm.f = &Interface{l: l, relayManager: &relayManager{l: l}}
			hm.SetUplinkConns([]udp.Conn{c0, c1})

			msg := header.Encode(make([]byte, header.Len+4), header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
			hi := &HostInfo{}
			hi.SetRemotes(remotesOf(t, tt.remotes...))

			sent, errs := 0, 0
			hi.GetRemotes().ForEach(hm.mainHostMap.GetPreferredRanges(), func(addr netip.AddrPort, _ bool) {
				err := hm.broadcastToUplinks(addr, func(c udp.Conn, a netip.AddrPort) error {
					return c.WriteTo(msg, a)
				})
				if err != nil {
					errs++
				} else {
					sent++
				}
			})
			assert.Equal(t, tt.wantSent, sent)
			assert.Equal(t, tt.wantErrs, errs)
			assert.Len(t, c0.to, tt.wantWrites[0])
			assert.Len(t, c1.to, tt.wantWrites[1])
		})
	}
}

func TestHandleHostRoaming_Uplinks(t *testing.T) {
	oldAddr := netip.MustParseAddrPort("203.0.113.1:4242")
	newAddr := netip.MustParseAddrPort("198.51.100.7:4242")
	tests := []struct {
		name       string
		via        ViaSender
		wantAddr   netip.AddrPort
		wantUplink uint8
	}{
		{"same address, other uplink", ViaSender{UdpAddr: oldAddr, Uplink: 1}, oldAddr, 0},
		{"new address on uplink 1", ViaSender{UdpAddr: newAddr, Uplink: 1}, newAddr, 1},
		{"through a relay", ViaSender{UdpAddr: newAddr, Uplink: 1, IsRelayed: true}, oldAddr, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lh := newTestLighthouse()
			lh.remoteAllowList.Store(&RemoteAllowList{})
			f := &Interface{l: test.NewLogger(), lightHouse: lh}
			vpnAddrs := []netip.Addr{netip.MustParseAddr("10.128.0.2")}
			hi := &HostInfo{vpnAddrs: vpnAddrs}
			hi.SetRemotes(NewRemoteList(vpnAddrs, nil))
			hi.SetRemoteVia(oldAddr, 0)

			f.handleHostRoaming(hi, tt.via)

			addr, uplink := hi.GetRemoteVia()
			assert.Equal(t, tt.wantAddr, addr)
			assert.Equal(t, tt.wantUplink, uplink)
		})
	}
}

func TestRoamUnlessSkipped_whoami(t *testing.T) {
	oldAddr := netip.MustParseAddrPort("203.0.113.1:4242")
	newAddr := netip.MustParseAddrPort("198.51.100.7:4243")
	marshal := func(typ NebulaMeta_MessageType) []byte {
		b, err := (&NebulaMeta{Type: typ, Details: &NebulaMetaDetails{}}).Marshal()
		require.NoError(t, err)
		return b
	}
	tests := []struct {
		name string
		p    []byte
		want netip.AddrPort
	}{
		{"whoami", marshal(NebulaMeta_HostWhoami), oldAddr},
		{"whoami reply", marshal(NebulaMeta_HostWhoamiReply), oldAddr},
		{"host query", marshal(NebulaMeta_HostQuery), newAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lh := newTestLighthouse()
			lh.remoteAllowList.Store(&RemoteAllowList{})
			f := &Interface{l: test.NewLogger(), lightHouse: lh}
			vpnAddrs := []netip.Addr{netip.MustParseAddr("10.128.0.2")}
			hi := &HostInfo{vpnAddrs: vpnAddrs}
			hi.SetRemotes(NewRemoteList(vpnAddrs, nil))
			hi.SetRemoteVia(oldAddr, 0)

			f.roamUnlessSkipped(hi, ViaSender{UdpAddr: newAddr, Uplink: 1}, &header.H{Type: header.LightHouse}, tt.p)
			assert.Equal(t, tt.want, hi.GetRemote())
		})
	}
}

func TestSendRecvErrorUplink(t *testing.T) {
	peer := netip.MustParseAddrPort("203.0.113.1:4242")
	tests := []struct {
		name    string
		uplinks int
		uplink  uint8
		want    int
	}{
		{"no uplinks", 0, 0, 0},
		{"uplink 0", 2, 0, 0},
		{"uplink 1", 2, 1, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conns := []*writeRecConn{{}, {}}
			f := &Interface{l: test.NewLogger(), outside: conns[0], writers: []udp.Conn{conns[0]}}
			for k := 0; k < tt.uplinks; k++ {
				f.uplinks = append(f.uplinks, UplinkConn{Conn: conns[k]})
			}

			f.sendRecvError(ViaSender{UdpAddr: peer, Uplink: tt.uplink}, 7)

			for k, c := range conns {
				if k == tt.want {
					assert.Equal(t, []netip.AddrPort{peer}, c.to, "socket %d", k)
					continue
				}
				assert.Empty(t, c.to, "socket %d", k)
			}
		})
	}
}

func TestAnswerTestRequestUplink(t *testing.T) {
	tunnel := netip.MustParseAddrPort("203.0.113.1:4242")
	other := netip.MustParseAddrPort("198.51.100.7:4243")
	probe := header.H{Type: header.Test, Subtype: header.TestRequest}
	tests := []struct {
		name     string
		via      ViaSender
		p        []byte
		wantConn int
		wantTo   netip.AddrPort
	}{
		{"path probe on uplink 1", ViaSender{UdpAddr: other, Uplink: 1}, pathProbePayload(1, 1), 1, other},
		{"path probe on uplink 0", ViaSender{UdpAddr: tunnel}, pathProbePayload(1, 0), 0, tunnel},
		{"empty test request on uplink 1", ViaSender{UdpAddr: tunnel, Uplink: 1}, []byte{}, 0, tunnel},
		{"path probe through a relay", ViaSender{UdpAddr: other, Uplink: 1, IsRelayed: true}, pathProbePayload(1, 2), 0, tunnel},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			initR, _ := runTestHandshake(t)
			ci, err := newConnectionStateFromResult(initR)
			require.NoError(t, err)
			conns := []*writeRecConn{{}, {}}
			lh := newTestLighthouse()
			lh.remoteAllowList.Store(&RemoteAllowList{})
			f := &Interface{l: test.NewLogger(), lightHouse: lh, writers: []udp.Conn{conns[0]},
				uplinks: []UplinkConn{{Conn: conns[0]}, {Conn: conns[1]}}}
			f.connectionManager = &connectionManager{intf: f}
			vpnAddrs := []netip.Addr{netip.MustParseAddr("10.128.0.2")}
			hi := &HostInfo{vpnAddrs: vpnAddrs, ConnectionState: ci}
			hi.SetRemotes(NewRemoteList(vpnAddrs, nil))
			hi.SetRemoteVia(tunnel, 0)
			hi.markOut(0)

			f.roamUnlessSkipped(hi, tt.via, &probe, tt.p)
			f.answerTestRequest(hi, tt.via, &probe, tt.p, make([]byte, 12), make([]byte, 0, mtu))

			for k, c := range conns {
				if k == tt.wantConn {
					assert.Equal(t, []netip.AddrPort{tt.wantTo}, c.to, "socket %d", k)
					continue
				}
				assert.Empty(t, c.to, "socket %d", k)
			}
			addr, up := hi.GetRemoteVia()
			assert.Equal(t, tunnel, addr, "probe never moves tunnel")
			assert.Equal(t, uint8(0), up)
		})
	}
}

func TestReadOutsideWhoamiReplyOffActiveUplinkDoesNotMarkIn(t *testing.T) {
	tunnelAddr := netip.MustParseAddrPort("203.0.113.1:4242")
	whoBytes, err := whoamiReply(netip.MustParseAddrPort("198.51.100.7:4243")).Marshal()
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		via    ViaSender
		wantIn bool
	}{
		{"off active uplink", ViaSender{UdpAddr: tunnelAddr, Uplink: 1}, false},
		{"on active uplink", ViaSender{UdpAddr: tunnelAddr, Uplink: 0}, true},
		{"relayed", ViaSender{UdpAddr: tunnelAddr, Uplink: 0, IsRelayed: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			l := test.NewLoggerWithOutputAndLevel(&logs, slog.LevelDebug)
			initR, respR := runTestHandshake(t)
			ciInit, err := newConnectionStateFromResult(initR)
			require.NoError(t, err)
			ciResp, err := newConnectionStateFromResult(respR)
			require.NoError(t, err)

			hm := newHostMap(l)
			lh := newWhoamiLighthouse(2, whoLH1)
			f := &Interface{
				l:                  l,
				hostMap:            hm,
				lightHouse:         lh,
				myVpnNetworksTable: new(bart.Lite),
				messageMetrics:     newMessageMetricsOnlyRecvError(),
			}
			f.connectionManager = &connectionManager{intf: f, hostMap: hm}

			hi := &HostInfo{
				localIndexId:    77,
				vpnAddrs:        []netip.Addr{whoLH1},
				ConnectionState: ciResp,
			}
			hi.SetRemotes(NewRemoteList([]netip.Addr{whoLH1}, nil))
			hi.SetRemoteVia(tunnelAddr, 0)
			hm.Indexes[hi.localIndexId] = hi
			hm.Hosts[whoLH1] = hi

			c, ok := ciInit.NextMessageCounter()
			require.True(t, ok)
			pkt := header.Encode(make([]byte, 0, mtu), header.Version, header.LightHouse, 0, hi.localIndexId, c)
			pkt, err = ciInit.eKey.EncryptDanger(pkt, pkt, whoBytes, c, make([]byte, 12))
			require.NoError(t, err)

			rxc := &rxContext{
				h:            &header.H{},
				nb:           make([]byte, 12),
				scratch:      make([]byte, mtu),
				hostmapCache: map[uint32]*HostInfo{},
				lhh:          lh.NewRequestHandler(),
			}
			f.readOutsidePackets(tc.via, pkt, rxc)

			gotIn := hi.state.Load()&stateIn != 0
			assert.Equal(t, tc.wantIn, gotIn, "logs: %s", logs.String())
			if !tc.via.IsRelayed {
				assert.NotEmpty(t, lh.ObservedAddrs(tc.via.Uplink, time.Now()), "packet must decrypt and reach whoami handler")
			} else {
				assert.Empty(t, lh.ObservedAddrs(tc.via.Uplink, time.Now()), "relayed whoami must be ignored")
			}
		})
	}
}

func TestSendToPreservesCurrentUplink(t *testing.T) {
	l := test.NewLogger()
	initR, _ := runTestHandshake(t)
	ci, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)

	c0, c1 := &writeRecConn{}, &writeRecConn{}
	f := &Interface{
		l:       l,
		writers: []udp.Conn{c0},
		uplinks: []UplinkConn{{Conn: c0}, {Conn: c1}},
	}
	f.connectionManager = &connectionManager{intf: f}

	cur := netip.MustParseAddrPort("203.0.113.1:4242")
	preferred := netip.MustParseAddrPort("192.168.1.5:4242")
	vpn := []netip.Addr{netip.MustParseAddr("10.128.0.2")}
	hi := &HostInfo{vpnAddrs: vpn, ConnectionState: ci}
	hi.SetRemotes(NewRemoteList(vpn, nil))
	hi.SetRemoteVia(cur, 1)

	f.sendTo(header.Test, header.TestRequest, hi.ConnectionState, hi, preferred, []byte{}, make([]byte, 12), make([]byte, mtu))
	assert.Empty(t, c0.to, "must not send on hardcoded uplink 0")
	assert.Equal(t, []netip.AddrPort{preferred}, c1.to, "must send on tunnel's current uplink 1")
}

type noLighthouses struct{}

func (noLighthouses) IsAnyLighthouseAddr([]netip.Addr) bool { return false }

func TestPunchyFromAllUplinks(t *testing.T) {
	a := netip.MustParseAddrPort("1.0.0.1:4242")
	tests := []struct {
		name      string
		allRemote bool
		send      func(p *Punchy, hi *HostInfo)
		holepunch bool
	}{
		{"SendPunch to current remote", false, func(p *Punchy, hi *HostInfo) { p.SendPunch(hi) }, false},
		{"SendPunch to all remotes", true, func(p *Punchy, hi *HostInfo) { p.SendPunch(hi) }, false},
		{"SendPunchToAll", true, func(p *Punchy, hi *HostInfo) { p.SendPunchToAll(hi) }, false},
		{"scheduled holepunch", false, func(p *Punchy, _ *HostInfo) { p.runJob(holepunchJob{target: a}, nil, nil) }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := test.NewLogger()
			c := config.NewC(l)
			c.Settings["punchy"] = map[string]any{"punch": true, "target_all_remotes": tt.allRemote}
			c0, c1 := &writeRecConn{}, &writeRecConn{}
			p := NewPunchyFromConfig(l, c, c0)
			p.SetUplinkConns([]udp.Conn{c0, c1})
			p.hm, p.lh = testHostMapNoRanges(l), noLighthouses{}
			p.metricPunchyTx, p.metricHolepunchTx = metrics.NewCounter(), metrics.NewCounter()

			hi := &HostInfo{
				vpnAddrs: []netip.Addr{netip.MustParseAddr("10.128.0.2")},
			}
			hi.SetRemotes(remotesOf(t, a))
			hi.SetRemoteVia(a, 0)
			tt.send(p, hi)

			assert.Equal(t, []netip.AddrPort{a}, c0.to, "uplink 0")
			assert.Equal(t, []netip.AddrPort{a}, c1.to, "uplink 1")
			got := p.metricPunchyTx.Count()
			if tt.holepunch {
				got = p.metricHolepunchTx.Count()
			}
			assert.Equal(t, int64(2), got, "one count per packet sent")
		})
	}
}

func TestPunchyNilConnDoesNotPanic(t *testing.T) {
	l := test.NewLogger()
	p := NewPunchyFromConfig(l, config.NewC(l), nil)
	p.metricHolepunchTx = metrics.NewCounter()
	assert.NotPanics(t, func() {
		p.runJob(holepunchJob{target: netip.MustParseAddrPort("1.0.0.1:4242")}, nil, nil)
	})
	assert.Equal(t, int64(0), p.metricHolepunchTx.Count())
}

func TestProbeLegKeyUplink(t *testing.T) {
	relay := netip.MustParseAddr("172.1.1.2")
	tests := []struct {
		name string
		leg  probeLeg
		want pathKey
	}{
		{"direct on uplink 1", probeLeg{uplink: 1}, pathKey{uplink: 1}},
		{"direct without uplinks", probeLeg{}, pathKey{}},
		{"relay ignores uplink", probeLeg{relay: relay, uplink: 1}, pathKey{relay: relay}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.leg.key())
		})
	}
}

func TestCurrentPathKeyUplink(t *testing.T) {
	pin := netip.MustParseAddr("172.1.1.3")
	direct := probePeer(t, "172.1.1.9", "172.1.1.2")
	direct.SetRemoteVia(direct.GetRemote(), 1)
	k, ok := direct.currentPathKey()
	assert.True(t, ok)
	assert.Equal(t, pathKey{uplink: 1}, k)

	pinned := probePeer(t, "172.1.1.9", "172.1.1.2")
	pinned.SetRemoteVia(pinned.GetRemote(), 1)
	pinned.pinRelay(pin)
	k, ok = pinned.currentPathKey()
	assert.True(t, ok)
	assert.Equal(t, pathKey{relay: pin}, k)
}

func TestPathSnapshotsUplinkOrder(t *testing.T) {
	at := time.Unix(100, 0)
	r1, r2 := netip.MustParseAddr("172.1.1.2"), netip.MustParseAddr("172.1.1.3")
	hi := &HostInfo{pathStats: map[pathKey]pathStat{
		{relay: r2}: statWith(at, "."),
		{uplink: 1}: statWith(at, "."),
		{relay: r1}: statWith(at, "."),
		{uplink: 0}: statWith(at, "."),
	}}
	var got []pathKey
	for _, s := range hi.pathSnapshots(at) {
		got = append(got, s.key)
	}
	assert.Equal(t, []pathKey{{uplink: 0}, {uplink: 1}, {relay: r1}, {relay: r2}}, got)
}

func Test_MaybePathProbe_SilentEmergencyProbe(t *testing.T) {
	l := test.NewLogger()
	initR, _ := runTestHandshake(t)
	ci, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)
	c0, c1 := &writeRecConn{}, &writeRecConn{}
	hm := newHostMap(l)
	f := &Interface{l: l, hostMap: hm, writers: []udp.Conn{c0}, uplinks: []UplinkConn{{Conn: c0}, {Conn: c1}}}
	cm := &connectionManager{l: l, hostMap: hm, intf: f}
	f.connectionManager = cm
	cm.pathProbeInterval.Store(int64(2 * time.Minute))

	hi := probePeer(t, "172.1.1.9")
	hi.ConnectionState = ci
	t0 := time.Unix(2000, 0)
	hi.lastProbeAt = t0

	cm.maybePathProbe(hi, make([]byte, 12), make([]byte, 0, mtu), t0.Add(10*time.Second), false)
	assert.Nil(t, hi.probe)

	cm.maybePathProbe(hi, make([]byte, 12), make([]byte, 0, mtu), t0.Add(3*time.Second), true)
	require.NotNil(t, hi.probe, "silent tunnel with 2 uplinks must start emergency probe")
	assert.Len(t, hi.probe.legs, 2)
	assert.Len(t, c0.to, 1)
	assert.Len(t, c1.to, 1)

	hi.probe = nil
	cm.maybePathProbe(hi, make([]byte, 12), make([]byte, 0, mtu), t0.Add(6*time.Second), true)
	assert.Nil(t, hi.probe, "second emergency probe within 5s cooldown must be held back")
	cm.maybePathProbe(hi, make([]byte, 12), make([]byte, 0, mtu), t0.Add(9*time.Second), true)
	assert.NotNil(t, hi.probe, "emergency probe allowed again after 5s cooldown")

	f1 := &Interface{l: l, hostMap: hm, writers: []udp.Conn{&writeRecConn{}}}
	cm1 := &connectionManager{l: l, hostMap: hm, intf: f1}
	f1.connectionManager = cm1
	cm1.pathProbeInterval.Store(int64(2 * time.Minute))
	hi1 := probePeer(t, "172.1.1.10")
	hi1.ConnectionState = ci
	hi1.lastProbeAt = t0
	cm1.maybePathProbe(hi1, make([]byte, 12), make([]byte, 0, mtu), t0.Add(10*time.Second), true)
	assert.Nil(t, hi1.probe, "single-path peer has no alternate path to probe")
}

func Test_ApplyPathChoice_MoveToUplinkNotifiesPeer(t *testing.T) {
	l := test.NewLogger()
	initR, respR := runTestHandshake(t)
	ciInit, err := newConnectionStateFromResult(initR)
	require.NoError(t, err)
	ciResp, err := newConnectionStateFromResult(respR)
	require.NoError(t, err)

	var packets [][]byte
	c0 := &writeRecConn{}
	c1 := &uplinkCaptureConn{onWrite: func(b []byte) { packets = append(packets, append([]byte(nil), b...)) }}
	f := &Interface{l: l, writers: []udp.Conn{c0}, uplinks: []UplinkConn{{Conn: c0}, {Conn: c1}}}
	cm := &connectionManager{l: l, intf: f}
	f.connectionManager = cm

	hi := probePeer(t, "172.1.1.9", "172.1.1.2")
	hi.ConnectionState = ciInit
	hi.pinRelay(netip.MustParseAddr("172.1.1.2"))

	cm.applyPathChoice(hi, probeLeg{uplink: 1, rtt: 5 * time.Millisecond, got: true}, "test", "direct@1=5ms", 10*time.Millisecond)

	_, up := hi.GetRemoteVia()
	assert.Equal(t, uint8(1), up)
	assert.False(t, hi.PinnedRelay().IsValid())
	assert.Empty(t, c0.to, "nothing leaves old uplink 0")
	require.Len(t, packets, 1, "one empty TestRequest leaves new uplink 1")

	h := &header.H{}
	require.NoError(t, h.Parse(packets[0]))
	assert.Equal(t, header.Test, h.Type)
	assert.Equal(t, header.TestRequest, h.Subtype)
	out, err := ciResp.Decrypt(l, h.MessageCounter, packets[0], make([]byte, 12))
	require.NoError(t, err)
	assert.Empty(t, out, "payload must be 0 bytes so skipRoam lets the peer roam")
}

func TestUplink_PathProbeReplyNonActiveDoesNotMarkIn(t *testing.T) {
	tunnelAddr := netip.MustParseAddrPort("203.0.113.1:4242")
	peerVPN := netip.MustParseAddr("10.128.0.2")
	relay1VPN := netip.MustParseAddr("10.128.0.10")
	relay2VPN := netip.MustParseAddr("10.128.0.11")
	relay1HI := &HostInfo{vpnAddrs: []netip.Addr{relay1VPN}}
	relay2HI := &HostInfo{vpnAddrs: []netip.Addr{relay2VPN}}

	tests := []struct {
		name        string
		activeUp    uint8
		pinned      netip.Addr
		via         ViaSender
		payload     []byte
		wantIn      bool
		wantLegGot  bool
		probeLegIdx int
	}{
		{
			name:        "direct active u1 ignores probe reply on u0",
			activeUp:    1,
			via:         ViaSender{UdpAddr: tunnelAddr, Uplink: 0},
			payload:     pathProbePayload(7, 0),
			wantIn:      false,
			wantLegGot:  true,
			probeLegIdx: 0,
		},
		{
			name:        "direct active u1 counts probe reply on u1",
			activeUp:    1,
			via:         ViaSender{UdpAddr: tunnelAddr, Uplink: 1},
			payload:     pathProbePayload(7, 1),
			wantIn:      true,
			wantLegGot:  true,
			probeLegIdx: 1,
		},
		{
			name:        "direct active u1 ignores relayed probe reply",
			activeUp:    1,
			via:         ViaSender{UdpAddr: tunnelAddr, IsRelayed: true, relayHI: relay1HI},
			payload:     pathProbePayload(7, 2),
			wantIn:      false,
			wantLegGot:  true,
			probeLegIdx: 2,
		},
		{
			name:        "pinned relay r1 ignores direct probe reply",
			activeUp:    0,
			pinned:      relay1VPN,
			via:         ViaSender{UdpAddr: tunnelAddr, Uplink: 0},
			payload:     pathProbePayload(7, 0),
			wantIn:      false,
			wantLegGot:  true,
			probeLegIdx: 0,
		},
		{
			name:        "pinned relay r1 ignores probe reply from other relay r2",
			activeUp:    0,
			pinned:      relay1VPN,
			via:         ViaSender{UdpAddr: tunnelAddr, IsRelayed: true, relayHI: relay2HI},
			payload:     pathProbePayload(7, 2),
			wantIn:      false,
			wantLegGot:  true,
			probeLegIdx: 2,
		},
		{
			name:        "pinned relay r1 counts probe reply from pinned relay r1",
			activeUp:    0,
			pinned:      relay1VPN,
			via:         ViaSender{UdpAddr: tunnelAddr, IsRelayed: true, relayHI: relay1HI},
			payload:     pathProbePayload(7, 2),
			wantIn:      true,
			wantLegGot:  true,
			probeLegIdx: 2,
		},
		{
			name:     "empty keepalive TestReply still counts as inbound traffic",
			activeUp: 1,
			via:      ViaSender{UdpAddr: tunnelAddr, Uplink: 0},
			payload:  []byte{},
			wantIn:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := test.NewLogger()
			initR, respR := runTestHandshake(t)
			ciInit, err := newConnectionStateFromResult(initR)
			require.NoError(t, err)
			ciResp, err := newConnectionStateFromResult(respR)
			require.NoError(t, err)

			hm := newHostMap(l)
			lh := newTestLighthouse()
			lh.remoteAllowList.Store(&RemoteAllowList{})
			f := &Interface{
				l:                  l,
				hostMap:            hm,
				lightHouse:         lh,
				myVpnNetworksTable: new(bart.Lite),
				messageMetrics:     newMessageMetricsOnlyRecvError(),
			}
			f.connectionManager = &connectionManager{intf: f, hostMap: hm}

			hi := &HostInfo{
				localIndexId:    88,
				vpnAddrs:        []netip.Addr{peerVPN},
				ConnectionState: ciResp,
			}
			hi.SetRemotes(NewRemoteList([]netip.Addr{peerVPN}, nil))
			hi.SetRemoteVia(tunnelAddr, tc.activeUp)
			if tc.pinned.IsValid() {
				hi.pinRelay(tc.pinned)
			}
			hi.startPathProbe(7, time.Now().Add(-5*time.Millisecond), []netip.Addr{relay1VPN}, 2)
			hm.Indexes[hi.localIndexId] = hi
			hm.Hosts[peerVPN] = hi

			c, ok := ciInit.NextMessageCounter()
			require.True(t, ok)
			pkt := header.Encode(make([]byte, 0, mtu), header.Version, header.Test, header.TestReply, hi.localIndexId, c)
			pkt, err = ciInit.eKey.EncryptDanger(pkt, pkt, tc.payload, c, make([]byte, 12))
			require.NoError(t, err)

			rxc := &rxContext{
				h:            &header.H{},
				nb:           make([]byte, 12),
				scratch:      make([]byte, mtu),
				hostmapCache: map[uint32]*HostInfo{},
			}
			f.readOutsidePackets(tc.via, pkt, rxc)

			assert.Equal(t, tc.wantIn, hi.state.Load()&stateIn != 0)
			if tc.wantLegGot {
				hi.probeMu.Lock()
				got := hi.probe.legs[tc.probeLegIdx].got
				hi.probeMu.Unlock()
				assert.True(t, got, "probe reply RTT must still be recorded even when stateIn is skipped")
			}
		})
	}
}

func TestEmergencyProbeWakeup_FailoverAndDeletionDeadline(t *testing.T) {
	newEnv := func(t *testing.T) (*connectionManager, *HostInfo, *writeRecConn, *writeRecConn) {
		t.Helper()
		l := test.NewLogger()
		initR, _ := runTestHandshake(t)
		ci, err := newConnectionStateFromResult(initR)
		require.NoError(t, err)
		ci.myCert = &dummyCert{}
		ci.peerCert = nil

		c0, c1 := &writeRecConn{}, &writeRecConn{}
		hm := newHostMap(l)
		lh := newTestLighthouse()
		var noRelays []netip.Addr
		lh.relaysForMe.Store(&noRelays)
		cs := &CertState{v1Cert: &dummyCert{}}
		f := &Interface{
			l:                l,
			hostMap:          hm,
			lightHouse:       lh,
			outside:          c0,
			writers:          []udp.Conn{c0},
			uplinks:          []UplinkConn{{Conn: c0}, {Conn: c1}},
			pki:              &PKI{},
			handshakeManager: NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		}
		f.pki.cs.Store(cs)

		conf := config.NewC(l)
		conf.Settings["timers"] = map[string]any{
			"connection_alive_interval": 5,
			"pending_deletion_interval": 10,
			"path_probe_interval":       "2m",
		}
		cm, err := newConnectionManagerFromConfig(l, conf, hm, NewPunchyFromConfig(l, conf, c0))
		require.NoError(t, err)
		cm.intf = f
		f.connectionManager = cm

		peer := netip.MustParseAddr("172.1.1.9")
		hi := &HostInfo{
			localIndexId:    55,
			vpnAddrs:        []netip.Addr{peer},
			ConnectionState: ci,
		}
		hi.SetRemotes(NewRemoteList([]netip.Addr{peer}, nil))
		hi.SetRemoteVia(netip.MustParseAddrPort("203.0.113.9:4242"), 1)
		hi.lastProbeAt = time.Unix(1000, 0)
		hm.unlockedAddHostInfo(hi, f)
		return cm, hi, c0, c1
	}

	t.Run("switches to surviving uplink at pathProbeWait wakeup without deleting early", func(t *testing.T) {
		cm, hi, _, _ := newEnv(t)
		t0 := time.Unix(1010, 0)
		nb, out := make([]byte, 12), make([]byte, mtu)

		// Active uplink 1 goes silent while outbound traffic continues.
		cm.Out(hi)
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0)
		require.True(t, hi.isPendingDeletion())
		require.Equal(t, t0.Add(10*time.Second), hi.deleteAfter)
		require.NotNil(t, hi.probe, "emergency probe must start")
		round := hi.probe.round

		// Surviving uplink 0 answers the emergency probe (does NOT mark stateIn).
		hi.notePathProbeReply(pathProbePayload(round, 0), t0.Add(3*time.Millisecond))
		assert.Zero(t, hi.state.Load()&stateIn)

		// Early wakeup after pathProbeWait (3.25s) judges the emergency probe and switches to u0.
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0.Add(emergencyProbeWakeup))
		assert.Contains(t, cm.hostMap.Indexes, hi.localIndexId, "tunnel must not be deleted at +3.25s")
		_, up := hi.GetRemoteVia()
		assert.Equal(t, uint8(0), up, "must switch to surviving uplink 0 at +3.25s")

		// Reply over new uplink 0 clears pendingDeletion before deadline.
		cm.In(hi)
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0.Add(10*time.Second))
		assert.False(t, hi.isPendingDeletion())
		assert.True(t, hi.deleteAfter.IsZero())
		assert.Contains(t, cm.hostMap.Indexes, hi.localIndexId)
	})

	t.Run("all paths dead keeps tunnel alive at +3.25s and deletes after full 10s", func(t *testing.T) {
		cm, hi, _, _ := newEnv(t)
		t0 := time.Unix(1010, 0)
		nb, out := make([]byte, 12), make([]byte, mtu)

		cm.Out(hi)
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0)
		require.True(t, hi.isPendingDeletion())
		require.NotNil(t, hi.probe)

		// No path replies. At +3.25s the emergency probe is judged, but tunnel MUST survive.
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0.Add(emergencyProbeWakeup))
		assert.Contains(t, cm.hostMap.Indexes, hi.localIndexId, "must not delete at +3.25s")
		assert.True(t, hi.isPendingDeletion())

		// Still before 10s deadline: must NOT delete.
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0.Add(9*time.Second))
		assert.Contains(t, cm.hostMap.Indexes, hi.localIndexId, "must not delete before pendingDeletionInterval")

		// At full pendingDeletionInterval (10s): tunnel IS deleted.
		cm.doTrafficCheck(hi.localIndexId, []byte{}, nb, out, t0.Add(10*time.Second))
		assert.NotContains(t, cm.hostMap.Indexes, hi.localIndexId, "must delete after full pendingDeletionInterval")
	})
}
