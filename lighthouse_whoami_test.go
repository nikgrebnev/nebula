package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	whoLH1 = netip.MustParseAddr("10.128.0.1")
	whoLH2 = netip.MustParseAddr("10.128.0.2")
	whoPub = netip.MustParseAddrPort("203.0.113.7:4243")
)

func Test_observedAddrs(t *testing.T) {
	t0 := time.Unix(1000, 0)
	ttl := 30 * time.Second
	other := netip.MustParseAddrPort("198.51.100.9:4243")
	steps := []struct {
		name    string
		uplink  uint8
		from    netip.Addr
		addr    netip.AddrPort
		at      time.Duration
		changed bool
		list    []netip.AddrPort
	}{
		{"new address", 1, whoLH1, whoPub, 0, true, []netip.AddrPort{whoPub}},
		{"same address again", 1, whoLH1, whoPub, time.Second, false, []netip.AddrPort{whoPub}},
		{"other lighthouse, same address", 1, whoLH2, whoPub, 2 * time.Second, false, []netip.AddrPort{whoPub}},
		{"lighthouse sees it move", 1, whoLH1, other, 3 * time.Second, true, []netip.AddrPort{whoPub, other}},
		{"uplink 0 comes first", 0, whoLH1, other, 4 * time.Second, true, []netip.AddrPort{other, whoPub}},
	}
	var o observedAddrs
	for _, s := range steps {
		now := t0.Add(s.at)
		assert.Equal(t, s.changed, o.note(s.uplink, s.from, s.addr, now), s.name)
		assert.Equal(t, s.list, o.list(now, ttl), s.name)
	}

	// Uplink 1 last heard whoPub at +2s and other at +3s; uplink 0 at +4s.
	assert.Equal(t, []netip.AddrPort{other}, o.list(t0.Add(33*time.Second), ttl), "expired entries drop out")
	assert.Empty(t, o.list(t0.Add(34*time.Second), ttl))
	assert.Empty(t, o.byUp, "expired uplinks are forgotten")
	assert.True(t, o.note(1, whoLH1, whoPub, t0.Add(40*time.Second)), "after expiry the address is new again")
}

// whoamiWriter records SendMessageToRemote and knows tunnels to test hosts.
type whoamiWriter struct {
	testEncWriter
	hosts map[netip.Addr]*HostInfo
	sent  []whoamiSend
	msgs  []*NebulaMeta
}

type whoamiSend struct {
	to     netip.Addr
	remote netip.AddrPort
	uplink uint8
	typ    NebulaMeta_MessageType
}

func (w *whoamiWriter) GetHostInfo(vpnAddr netip.Addr) *HostInfo {
	return w.hosts[vpnAddr]
}

func (w *whoamiWriter) SendMessageToRemote(_ header.MessageType, _ header.MessageSubType, hi *HostInfo, remote netip.AddrPort, uplink uint8, p, _, _ []byte) {
	msg := &NebulaMeta{}
	if err := msg.Unmarshal(p); err != nil {
		panic(err)
	}
	w.sent = append(w.sent, whoamiSend{hi.vpnAddrs[0], remote, uplink, msg.Type})
	w.msgs = append(w.msgs, msg)
}

func whoamiHost(vpnAddr netip.Addr, remote string) *HostInfo {
	hi := &HostInfo{
		vpnAddrs: []netip.Addr{vpnAddr},
	}
	hi.SetRemotes(NewRemoteList([]netip.Addr{vpnAddr}, nil))
	if remote != "" {
		hi.SetRemote(netip.MustParseAddrPort(remote))
	}
	return hi
}

func newWhoamiLighthouse(uplinks int, lighthouses ...netip.Addr) *LightHouse {
	lh := newTestLighthouse()
	lh.lighthouses.Store(&lighthouses)
	lh.updateTrigger = make(chan struct{}, 1)
	lh.interval.Store(10)
	lh.SetUplinkCount(uplinks)
	return lh
}

func Test_sendWhoami(t *testing.T) {
	lh3 := netip.MustParseAddr("10.128.0.3")
	lh4 := netip.MustParseAddr("10.128.0.4")
	hosts := map[netip.Addr]*HostInfo{
		whoLH1: whoamiHost(whoLH1, "192.0.2.1:4242"),
		whoLH2: whoamiHost(whoLH2, "192.0.2.2:4242"),
		lh4:    whoamiHost(lh4, ""), // relayed: no direct remote
	}
	tests := []struct {
		name    string
		uplinks int
		want    int
	}{
		{"two lighthouses by two uplinks", 2, 4},
		{"one uplink sends nothing", 1, 0},
		{"no uplinks sends nothing", 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh := newWhoamiLighthouse(tc.uplinks, whoLH1, lh3, whoLH2, lh4)
			w := &whoamiWriter{hosts: hosts}
			lh.ifce = w
			lh.sendWhoami(make([]byte, 12), make([]byte, mtu))
			require.Len(t, w.sent, tc.want)
			if tc.want == 0 {
				return
			}
			assert.Equal(t, []whoamiSend{
				{whoLH1, netip.MustParseAddrPort("192.0.2.1:4242"), 0, NebulaMeta_HostWhoami},
				{whoLH1, netip.MustParseAddrPort("192.0.2.1:4242"), 1, NebulaMeta_HostWhoami},
				{whoLH2, netip.MustParseAddrPort("192.0.2.2:4242"), 0, NebulaMeta_HostWhoami},
				{whoLH2, netip.MustParseAddrPort("192.0.2.2:4242"), 1, NebulaMeta_HostWhoami},
			}, w.sent, "lighthouses without a direct tunnel are skipped")
		})
	}
}

func whoamiReply(ap netip.AddrPort) *NebulaMeta {
	d := &NebulaMetaDetails{}
	if ap.Addr().Is4() {
		d.ObservedV4 = netAddrToProtoV4AddrPort(ap.Addr(), ap.Port())
	} else if ap.IsValid() {
		d.ObservedV6 = netAddrToProtoV6AddrPort(ap.Addr(), ap.Port())
	}
	return &NebulaMeta{Type: NebulaMeta_HostWhoamiReply, Details: d}
}

func triggered(lh *LightHouse) bool {
	select {
	case <-lh.updateTrigger:
		return true
	default:
		return false
	}
}

func Test_handleHostWhoamiReply(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2001:db8::7]:4243")
	tests := []struct {
		name    string
		uplinks int
		from    netip.Addr
		addr    netip.AddrPort
		want    []netip.AddrPort
	}{
		{"from a lighthouse", 2, whoLH1, whoPub, []netip.AddrPort{whoPub}},
		{"v6 from a lighthouse", 2, whoLH1, v6, []netip.AddrPort{v6}},
		{"from a non-lighthouse", 2, netip.MustParseAddr("10.128.0.50"), whoPub, nil},
		{"one uplink", 1, whoLH1, whoPub, nil},
		{"no observed address", 2, whoLH1, netip.AddrPort{}, nil},
	}
	now := time.Unix(1000, 0)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh := newWhoamiLighthouse(tc.uplinks, whoLH1, whoLH2)
			lhh := lh.NewRequestHandler()
			lhh.handleHostWhoamiReply(whoamiReply(tc.addr), []netip.Addr{tc.from}, 1, now)
			assert.Equal(t, tc.want, lh.ObservedAddrs(1, now))
			assert.Equal(t, tc.want != nil, triggered(lh))
		})
	}
}

func Test_whoamiRepeatDoesNotRetrigger(t *testing.T) {
	lh := newWhoamiLighthouse(2, whoLH1)
	lh.ifce = &whoamiWriter{hosts: map[netip.Addr]*HostInfo{whoLH1: whoamiHost(whoLH1, "192.0.2.1:4242")}}
	lhh := lh.NewRequestHandler()
	now := time.Unix(1000, 0)

	lhh.handleHostWhoamiReply(whoamiReply(whoPub), []netip.Addr{whoLH1}, 1, now)
	require.True(t, triggered(lh))

	lh.sendWhoami(make([]byte, 12), make([]byte, mtu))
	lhh.handleHostWhoamiReply(whoamiReply(whoPub), []netip.Addr{whoLH1}, 1, now.Add(time.Second))
	assert.False(t, triggered(lh), "a repeated answer must not retrigger")
}

func Test_HandleRequestVia_whoamiReplyUplink(t *testing.T) {
	lh := newWhoamiLighthouse(2, whoLH1)
	b, err := whoamiReply(whoPub).Marshal()
	require.NoError(t, err)
	lh.NewRequestHandler().HandleRequestVia(ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242"), Uplink: 1}, []netip.Addr{whoLH1}, b, &testEncWriter{})
	assert.Equal(t, []netip.AddrPort{whoPub}, lh.ObservedAddrs(1, time.Now()))
	assert.Empty(t, lh.ObservedAddrs(0, time.Now()))
}

func Test_appendObserved(t *testing.T) {
	c := config.NewC(test.NewLogger())
	c.Settings["lal"] = map[string]any{"198.51.100.0/24": false}
	lal, err := NewLocalAllowListFromConfig(c, "lal")
	require.NoError(t, err)

	known := netip.MustParseAddrPort("203.0.113.1:4242")
	v4 := []*V4AddrPort{netAddrToProtoV4AddrPort(known.Addr(), known.Port())}
	pubV6 := netip.MustParseAddrPort("[2001:db8::7]:4243")
	list := []netip.AddrPort{
		known, // duplicate
		netip.MustParseAddrPort("192.168.0.50:4243"), // private
		netip.MustParseAddrPort("127.0.0.1:4243"),    // loopback
		netip.MustParseAddrPort("198.51.100.9:4243"), // disallowed by local_allow_list
		netip.MustParseAddrPort("[fe80::1]:4243"),    // link-local
		whoPub,
		pubV6,
	}
	gotV4, gotV6 := appendObserved(v4, nil, list, lal, nil)
	assertIp4InArray(t, gotV4, known, whoPub)
	require.Len(t, gotV6, 1)
	assert.Equal(t, pubV6, protoV6AddrPortToNetAddrPort(gotV6[0]))
}

func Test_isWhoamiMeta(t *testing.T) {
	marshal := func(typ NebulaMeta_MessageType) []byte {
		b, err := (&NebulaMeta{Type: typ, Details: &NebulaMetaDetails{}}).Marshal()
		require.NoError(t, err)
		return b
	}
	tests := []struct {
		name string
		p    []byte
		want bool
	}{
		{"HostWhoami", marshal(NebulaMeta_HostWhoami), true},
		{"HostWhoamiReply", marshal(NebulaMeta_HostWhoamiReply), true},
		{"HostWhoamiReply with an address", func() []byte {
			b, err := whoamiReply(whoPub).Marshal()
			require.NoError(t, err)
			return b
		}(), true},
		{"HostQuery", marshal(NebulaMeta_HostQuery), false},
		{"HostQueryReply", marshal(NebulaMeta_HostQueryReply), false},
		{"HostUpdateNotification", marshal(NebulaMeta_HostUpdateNotification), false},
		{"empty", []byte{}, false},
		{"one byte", []byte{0x08}, false},
		{"multi-byte varint", []byte{0x08, 0x86, 0x01}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isWhoamiMeta(tc.p))
		})
	}
}

func Test_SkipRoam(t *testing.T) {
	who, err := (&NebulaMeta{Type: NebulaMeta_HostWhoami, Details: &NebulaMetaDetails{}}).Marshal()
	require.NoError(t, err)
	query, err := (&NebulaMeta{Type: NebulaMeta_HostQuery, Details: &NebulaMetaDetails{}}).Marshal()
	require.NoError(t, err)
	lh := header.H{Type: header.LightHouse}
	probe := header.H{Type: header.Test, Subtype: header.TestRequest}
	tests := []struct {
		name string
		h    header.H
		p    []byte
		want bool
	}{
		{"lighthouse whoami", lh, who, true},
		{"lighthouse HostQuery", lh, query, false},
		{"message with whoami bytes", header.H{Type: header.Message}, who, false},
		{"uplink path probe", probe, pathProbePayload(1, 0), true},
		{"empty test request", probe, []byte{}, false},
		{"test request of 17 bytes", probe, make([]byte, 17), false},
		{"test reply of 16 bytes", header.H{Type: header.Test, Subtype: header.TestReply}, pathProbePayload(1, 0), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, skipRoam(&tc.h, tc.p))
		})
	}
}

func Test_handleHostWhoami(t *testing.T) {
	node := netip.MustParseAddr("10.128.0.50")
	v4 := netip.MustParseAddrPort("203.0.113.9:4243")
	mapped := netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), v4.Port())
	v6 := netip.MustParseAddrPort("[2001:db8::9]:4243")
	tests := []struct {
		name     string
		amLH     bool
		tunnel   bool
		rAddr    netip.AddrPort
		observed netip.AddrPort
	}{
		{"v4", true, true, v4, v4},
		{"v4 mapped into v6", true, true, mapped, v4},
		{"v6", true, true, v6, v6},
		{"not a lighthouse", false, true, v4, netip.AddrPort{}},
		{"no tunnel", true, false, v4, netip.AddrPort{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh := newWhoamiLighthouse(0)
			lh.amLighthouse = tc.amLH
			w := &whoamiWriter{hosts: map[netip.Addr]*HostInfo{}}
			if tc.tunnel {
				w.hosts[node] = whoamiHost(node, "192.0.2.50:4242")
			}
			lh.NewRequestHandler().handleHostWhoami(tc.rAddr, 1, []netip.Addr{node}, w)
			if !tc.observed.IsValid() {
				assert.Empty(t, w.sent)
				return
			}
			require.Len(t, w.sent, 1)
			assert.Equal(t, whoamiSend{node, tc.rAddr, 1, NebulaMeta_HostWhoamiReply}, w.sent[0],
				"reply goes to the request's address and uplink, not the tunnel's active remote")
			assert.Equal(t, tc.observed, observedOf(w.msgs[0].Details))
			assert.Equal(t, tc.observed.Addr().Is4(), w.msgs[0].Details.ObservedV4 != nil)
		})
	}
}

func Test_HandleRequestVia_whoami(t *testing.T) {
	node := netip.MustParseAddr("10.128.0.50")
	lh := newWhoamiLighthouse(0)
	lh.amLighthouse = true
	w := &whoamiWriter{hosts: map[netip.Addr]*HostInfo{node: whoamiHost(node, "192.0.2.50:4242")}}
	b, err := (&NebulaMeta{Type: NebulaMeta_HostWhoami, Details: &NebulaMetaDetails{}}).Marshal()
	require.NoError(t, err)
	lh.NewRequestHandler().HandleRequestVia(ViaSender{UdpAddr: whoPub, Uplink: 1}, []netip.Addr{node}, b, w)
	require.Len(t, w.sent, 1)
	assert.Equal(t, whoPub, observedOf(w.msgs[0].Details))
}

func Test_HandleRequestVia_RelayedWhoamiIgnored(t *testing.T) {
	node := netip.MustParseAddr("10.128.0.50")

	t.Run("relayed HostWhoami ignored", func(t *testing.T) {
		lh := newWhoamiLighthouse(0)
		lh.amLighthouse = true
		w := &whoamiWriter{hosts: map[netip.Addr]*HostInfo{node: whoamiHost(node, "192.0.2.50:4242")}}
		b, err := (&NebulaMeta{Type: NebulaMeta_HostWhoami, Details: &NebulaMetaDetails{}}).Marshal()
		require.NoError(t, err)
		lh.NewRequestHandler().HandleRequestVia(ViaSender{UdpAddr: whoPub, Uplink: 1, IsRelayed: true}, []netip.Addr{node}, b, w)
		assert.Empty(t, w.sent)
	})

	t.Run("relayed HostWhoamiReply ignored", func(t *testing.T) {
		lh := newWhoamiLighthouse(2, whoLH1)
		b, err := whoamiReply(whoPub).Marshal()
		require.NoError(t, err)
		lh.NewRequestHandler().HandleRequestVia(ViaSender{UdpAddr: whoPub, Uplink: 1, IsRelayed: true}, []netip.Addr{whoLH1}, b, &testEncWriter{})
		assert.Empty(t, lh.ObservedAddrs(1, time.Now()))
	})
}

func Test_WhoamiRejectsInvalidCGNATPortZeroAndVPN(t *testing.T) {
	assert.False(t, observedOf(whoamiReply(netip.MustParseAddrPort("203.0.113.7:0")).Details).IsValid(), "port 0 rejected")
	assert.False(t, observedOf(whoamiReply(netip.MustParseAddrPort("0.0.0.0:4242")).Details).IsValid(), "unspecified v4 rejected")
	assert.False(t, observedOf(whoamiReply(netip.MustParseAddrPort("[::]:4242")).Details).IsValid(), "unspecified v6 rejected")

	vpnNets := new(bart.Lite)
	vpnNets.Insert(netip.MustParsePrefix("198.51.100.0/24"))
	list := []netip.AddrPort{
		netip.MustParseAddrPort("100.64.0.1:4242"),    // CGNAT
		netip.MustParseAddrPort("100.127.255.1:4242"), // CGNAT upper end
		netip.MustParseAddrPort("198.51.100.5:4242"),  // inside VPN network
		netip.MustParseAddrPort("203.0.113.9:0"),      // port 0
		netip.MustParseAddrPort("0.0.0.0:4242"),       // unspecified
		whoPub,
	}
	gotV4, gotV6 := appendObserved(nil, nil, list, nil, vpnNets)
	assertIp4InArray(t, gotV4, whoPub)
	assert.Empty(t, gotV6)
}
