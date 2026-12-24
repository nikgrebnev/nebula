package nebula

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_StatusReport_NamesThePathEachPeerIsOn(t *testing.T) {
	pin := netip.MustParseAddr("10.0.0.2")
	relay := netip.MustParseAddr("10.0.0.6")
	remote := netip.MustParseAddrPort("192.0.2.5:4242")

	hosts := []ControlHostInfo{
		{
			VpnAddrs:       []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			CurrentRemote:  remote,
			RemoteAddrs:    []netip.AddrPort{remote},
			PinnedRelay:    pin,
			MessageCounter: 7,
		},
		{
			VpnAddrs:      []netip.Addr{netip.MustParseAddr("10.0.0.12")},
			CurrentRemote: remote,
		},
		{
			VpnAddrs:          []netip.Addr{netip.MustParseAddr("10.0.0.13")},
			CurrentRelaysToMe: []netip.Addr{relay},
		},
		{
			VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.14")},
		},
		{
			VpnAddrs:      []netip.Addr{netip.MustParseAddr("10.0.0.15")},
			CurrentRemote: remote,
			ForwardingFor: []netip.Addr{relay, pin},
		},
	}

	rep := buildStatusReport(hosts, "1.12.0-test", "5m0s", true, false)

	assert.Equal(t, "relay 10.0.0.2 (measured)", rep.Peers[0].Path)
	assert.Equal(t, []string{"192.0.2.5:4242"}, rep.Peers[0].Remotes)
	assert.Equal(t, "direct", rep.Peers[1].Path)
	assert.Equal(t, "relay 10.0.0.6", rep.Peers[2].Path)
	assert.Equal(t, "unknown", rep.Peers[3].Path)

	assert.Equal(t, 5, rep.Counts.Peers)
	assert.Equal(t, 2, rep.Counts.Direct)
	assert.Equal(t, 2, rep.Counts.Relayed)
	assert.Equal(t, 1, rep.Counts.Pinned)
	assert.Equal(t, 2, rep.Counts.RelaysThroughMe)
	assert.True(t, rep.AmRelay)
	assert.False(t, rep.AmLighthouse)
}

func Test_StatusReport_SurvivesJson(t *testing.T) {
	rep := buildStatusReport([]ControlHostInfo{
		{
			VpnAddrs:      []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			CurrentRemote: netip.MustParseAddrPort("192.0.2.5:4242"),
		},
	}, "v", "1s", false, true)

	b, err := json.Marshal(rep)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "relaysToMe")
	assert.NotContains(t, string(b), "pinnedRelay")

	var back statusReport
	require.NoError(t, json.Unmarshal(b, &back))
	assert.Equal(t, rep.Counts, back.Counts)
	assert.Equal(t, "direct", back.Peers[0].Path)
}

func Test_RelayState_ForwardingIsNotTheSameAsUsingARelay(t *testing.T) {
	// Forwarding halves and terminal relays live in separate address maps so
	// they never overwrite each other even when sharing the same PeerAddr, and
	// CopyForwardingPeers counts only relays we actually forward.
	carried := netip.MustParseAddr("10.0.0.31")
	viaMe := netip.MustParseAddr("10.0.0.32")
	toMe := netip.MustParseAddr("10.0.0.11")

	rs := &RelayState{
		relayForByAddr: map[netip.Addr]*Relay{},
		relayForByIdx:  map[uint32]*Relay{},
	}
	rs.InsertRelay(carried, 1, &Relay{Type: ForwardingType, LocalIndex: 1, PeerAddr: carried, State: Established})
	rs.InsertRelay(viaMe, 2, &Relay{Type: ForwardingType, LocalIndex: 2, PeerAddr: viaMe, State: Established})
	rs.InsertRelay(toMe, 3, &Relay{Type: TerminalType, LocalIndex: 3, PeerAddr: toMe, State: Established})
	// Same PeerAddr as carried, but TerminalType: both must coexist cleanly.
	rs.InsertRelay(carried, 4, &Relay{Type: TerminalType, LocalIndex: 4, PeerAddr: carried, State: Established})

	fwd := rs.CopyForwardingPeers()
	assert.Len(t, fwd, 2, "only forwarded peers count as traffic this host carries")
	assert.ElementsMatch(t, []netip.Addr{carried, viaMe}, fwd)
	assert.NotContains(t, fwd, toMe, "being the far end of a relay is not forwarding it")
	assert.Len(t, rs.CopyRelayForIps(), 3, "deduplicated union holds all three distinct peers")
	assert.Len(t, rs.CopyAllRelayFor(), 4, "all four distinct relay records coexist")
}

func Test_StatusReport_CarriesPathNumbers(t *testing.T) {
	relay := netip.MustParseAddr("10.0.0.9")
	hosts := []ControlHostInfo{
		{
			VpnAddrs:          []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			CurrentRelaysToMe: []netip.Addr{relay},
			Paths: []ControlPathStat{
				{HaveRtt: true, RttMs: 3.1},
				{Via: relay, Current: true, HaveRtt: true, RttMs: 12.3, LossPct: 10, AgeS: 4},
			},
		},
		{
			VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.12")},
			Paths:    []ControlPathStat{{Current: true, LossPct: 100}},
		},
	}
	rep := buildStatusReport(hosts, "v", "1s", false, false)

	p := rep.Peers[0]
	require.NotNil(t, p.RttMs)
	require.NotNil(t, p.LossPct)
	assert.Equal(t, 12.3, *p.RttMs)
	assert.Equal(t, 10.0, *p.LossPct)
	require.Len(t, p.Paths, 2)
	assert.Equal(t, "direct", p.Paths[0].Via)
	assert.Equal(t, "10.0.0.9", p.Paths[1].Via)

	assert.Nil(t, rep.Peers[1].RttMs, "all rounds lost: loss but no rtt")
	require.NotNil(t, rep.Peers[1].LossPct)
	assert.Equal(t, 100.0, *rep.Peers[1].LossPct)
}

func Test_StatusReport_UnmeasuredPeerHasNoRtt(t *testing.T) {
	rep := buildStatusReport([]ControlHostInfo{{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")}}}, "v", "1s", false, false)
	w := httptest.NewRecorder()
	require.NoError(t, writeStatusJSON(w, rep))
	body := w.Body.String()
	for _, k := range []string{"rttMs", "lossPct", "paths"} {
		assert.NotContains(t, body, `"`+k+`"`)
	}
}

func Test_StatusServer_ConfigValidationAndReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("status:\n  listen: not-a-host-port\n"))
	_, err := newStatusServerFromConfig(context.Background(), l, c, nil, "v")
	assert.Error(t, err)

	c2 := config.NewC(l)
	require.NoError(t, c2.LoadString("status:\n  listen: 127.0.0.1:4280\n"))
	s, err := newStatusServerFromConfig(context.Background(), l, c2, nil, "v")
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:4280", s.listen)

	res := c2.ReloadConfigString("status:\n  listen: bad\n")
	require.NoError(t, res.Err)
	assert.True(t, res.Failed)

	res = c2.ReloadConfigString("status:\n  listen: 127.0.0.1:4281\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.True(t, res.RestartRequired)
}

func Test_StatusServer_ReflectsRenamedPhoneName(t *testing.T) {
	l := test.NewLogger()
	now := time.Now().UTC().Truncate(time.Second)
	root, rootPriv, subCA, subPriv, pool := makeSubCATestChain(t, now)

	phoneIP := netip.MustParseAddr("10.99.0.174")
	phoneCert, phoneFp := signPhoneLeafCert(t, subCA, subPriv, "phone-174", phoneIP, now.Add(-time.Minute), now.Add(24*time.Hour))
	phoneCC, err := pool.VerifyCertificateChain(now, phoneCert, subCA)
	require.NoError(t, err)

	srvIP := netip.MustParseAddr("10.99.0.20")
	srvCert := signRootLeafCert(t, root, rootPriv, "srv-alpha", srvIP, []string{"servers"}, now)
	srvCC, err := pool.VerifyCertificateChain(now, srvCert, nil)
	require.NoError(t, err)

	hm := NewHostMapFromConfig(l, config.NewC(l))
	hm.Lock()
	hm.Hosts[phoneIP] = &HostInfo{vpnAddrs: []netip.Addr{phoneIP}, ConnectionState: &ConnectionState{peerCert: phoneCC}}
	hm.Hosts[srvIP] = &HostInfo{vpnAddrs: []netip.Addr{srvIP}, ConnectionState: &ConnectionState{peerCert: srvCC}}
	hm.Unlock()

	reg, err := newPhoneRegistry(l, PhoneVpnConfig{Enabled: true}, nil, nil)
	require.NoError(t, err)
	reg.nowFn = func() time.Time { return now }
	require.NoError(t, reg.RegisterPhone(PhoneRecord{
		Fingerprint: strings.ToLower(phoneFp),
		Name:        "phone-174",
		IP:          phoneIP.String(),
		CreatedAt:   now.Unix(),
		ExpiresAt:   now.Add(24 * time.Hour).Unix(),
	}))
	_, err = reg.RenamePhone(phoneFp, "Travel Phone")
	require.NoError(t, err)

	s := &statusServer{
		l:       l,
		c:       config.NewC(l),
		started: now,
		ctrl:    &Control{f: &Interface{hostMap: hm, phoneRegistry: reg}},
	}
	rep := s.report()
	byIP := make(map[string]string, len(rep.Peers))
	for _, p := range rep.Peers {
		if len(p.VpnAddrs) > 0 {
			byIP[p.VpnAddrs[0].String()] = p.Name
		}
	}
	assert.Equal(t, "Travel Phone", byIP[phoneIP.String()])
	assert.Equal(t, "srv-alpha", byIP[srvIP.String()])
}
