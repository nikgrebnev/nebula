package nebula

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testRosterEntry(vpn string, v4 []string, v6 []string) *LighthouseEntry {
	e := &LighthouseEntry{Vpn: netAddrToProtoAddr(netip.MustParseAddr(vpn))}
	for _, a := range v4 {
		ap := netip.MustParseAddrPort(a)
		e.V4AddrPorts = append(e.V4AddrPorts, netAddrToProtoV4AddrPort(ap.Addr(), ap.Port()))
	}
	for _, a := range v6 {
		ap := netip.MustParseAddrPort(a)
		e.V6AddrPorts = append(e.V6AddrPorts, netAddrToProtoV6AddrPort(ap.Addr(), ap.Port()))
	}
	return e
}

func rosterView(e *LighthouseEntry) (netip.Addr, []netip.AddrPort, []netip.AddrPort) {
	var v4, v6 []netip.AddrPort
	for _, a := range e.V4AddrPorts {
		v4 = append(v4, protoV4AddrPortToNetAddrPort(a))
	}
	for _, a := range e.V6AddrPorts {
		v6 = append(v6, protoV6AddrPortToNetAddrPort(a))
	}
	return protoAddrToNetAddr(e.Vpn), v4, v6
}

func Test_Roster_RoundTrip(t *testing.T) {
	in := []*LighthouseEntry{
		testRosterEntry("10.1.0.1", []string{"192.0.2.1:4242"}, nil),
		testRosterEntry("10.1.0.2", []string{"192.0.2.2:4242"}, []string{"[2001:db8::2]:4243"}),
		testRosterEntry("10.1.0.3", nil, nil),
	}
	m := NebulaMeta{Type: NebulaMeta_HostUpdateNotificationAck, Details: &NebulaMetaDetails{OldVpnAddr: 42, Roster: in}}
	b, err := m.Marshal()
	require.NoError(t, err)

	var out NebulaMeta
	require.NoError(t, out.Unmarshal(b))
	assert.Equal(t, NebulaMeta_HostUpdateNotificationAck, out.Type)
	assert.Equal(t, uint32(42), out.Details.OldVpnAddr)
	require.Len(t, out.Details.Roster, 3)
	for i := range in {
		wv, w4, w6 := rosterView(in[i])
		gv, g4, g6 := rosterView(out.Details.Roster[i])
		assert.Equal(t, wv, gv)
		assert.Equal(t, w4, g4)
		assert.Equal(t, w6, g6)
	}
}

func Test_Roster_FullFits(t *testing.T) {
	d := &NebulaMetaDetails{}
	for i := 0; i < rosterMaxEntries; i++ {
		e := &LighthouseEntry{Vpn: netAddrToProtoAddr(netip.AddrFrom4([4]byte{10, 200, 255, byte(i + 1)}))}
		for j := 0; j < rosterMaxAddrs; j++ {
			// Large values: worst-case varint widths.
			e.V4AddrPorts = append(e.V4AddrPorts, netAddrToProtoV4AddrPort(netip.AddrFrom4([4]byte{185, 51, 63, byte(200 + j)}), 65000))
		}
		d.Roster = append(d.Roster, e)
	}
	size := 0
	for _, e := range d.Roster {
		size += e.Size() + 3
	}
	t.Logf("full roster field size: %d bytes (limit %d)", size, rosterMaxBytes)
	assert.LessOrEqual(t, size, rosterMaxBytes)
}

func Test_LightHouse_ResetMetaDropsRoster(t *testing.T) {
	lh := &LightHouse{l: test.NewLogger()}
	lhh := lh.NewRequestHandler()

	shared := []*LighthouseEntry{
		testRosterEntry("10.1.0.1", []string{"192.0.2.1:1"}, nil),
		testRosterEntry("10.1.0.2", []string{"192.0.2.2:2"}, nil),
	}
	want := []LighthouseEntry{*shared[0], *shared[1]}

	lhh.meta.Details.Roster = shared
	lhh.resetMeta()

	other := &NebulaMeta{Type: NebulaMeta_HostUpdateNotificationAck, Details: &NebulaMetaDetails{Roster: []*LighthouseEntry{
		testRosterEntry("10.9.0.1", []string{"198.51.100.1:9"}, nil),
		testRosterEntry("10.9.0.2", nil, nil),
		testRosterEntry("10.9.0.3", []string{"198.51.100.3:9"}, nil),
	}}}
	b, err := other.Marshal()
	require.NoError(t, err)
	require.NoError(t, lhh.meta.Unmarshal(b))

	assert.Equal(t, want[0], *shared[0])
	assert.Equal(t, want[1], *shared[1])
	require.Len(t, lhh.meta.Details.Roster, 3)
	assert.Equal(t, netip.MustParseAddr("10.9.0.1"), protoAddrToNetAddr(lhh.meta.Details.Roster[0].Vpn))

	lhh.resetMeta()
	assert.Nil(t, lhh.meta.Details.Roster)
}

func Test_Roster_UnknownFieldSkipped(t *testing.T) {
	// The same skipping is how a lm8 node survives field 15: its generated
	// code ignores unknown numbers, so lm8 nodes cope with a lm9 lighthouse ack.
	details := []byte{
		0x08, 0x2a, // OldVpnAddr (1) = 42
		0xa0, 0x01, 0x07, // field 20, varint 7
	}
	b := []byte{0x08, byte(NebulaMeta_HostUpdateNotificationAck), 0x12, byte(len(details))}
	b = append(b, details...)

	var m NebulaMeta
	require.NoError(t, m.Unmarshal(b))
	assert.Equal(t, NebulaMeta_HostUpdateNotificationAck, m.Type)
	assert.Equal(t, uint32(42), m.Details.OldVpnAddr)
}

func rosterNets() *bart.Lite {
	nt := new(bart.Lite)
	nt.Insert(netip.MustParsePrefix("10.1.0.0/24"))
	return nt
}

func rcfg(vpn string, addrs ...any) map[string]any {
	return map[string]any{"vpn": vpn, "addrs": addrs}
}

func Test_ParseRoster(t *testing.T) {
	var many []any
	for i := 1; i <= 17; i++ {
		many = append(many, rcfg(fmt.Sprintf("10.1.0.%d", i), "192.0.2.1:4242"))
	}
	var fat []any
	for i := 1; i <= 16; i++ {
		fat = append(fat, rcfg(fmt.Sprintf("10.1.0.%d", i),
			"[2001:db8::1]:4242", "[2001:db8::2]:4242", "[2001:db8::3]:4242", "[2001:db8::4]:4242"))
	}

	tests := []struct {
		name    string
		raw     any
		wantLen int
		wantErr bool
	}{
		{"no key", nil, 0, false},
		{"two good", []any{rcfg("10.1.0.1", "192.0.2.1:4242"), rcfg("10.1.0.2", "192.0.2.2:4242", "[2001:db8::2]:4243")}, 2, false},
		{"not a list", map[string]any{"vpn": "10.1.0.1"}, 0, true},
		{"entry not a map", []any{"10.1.0.1"}, 0, true},
		{"bad vpn", []any{rcfg("nope", "192.0.2.1:4242")}, 0, true},
		{"missing vpn", []any{map[string]any{"addrs": []any{"192.0.2.1:4242"}}}, 0, true},
		{"duplicate vpn", []any{rcfg("10.1.0.1", "192.0.2.1:4242"), rcfg("10.1.0.1", "192.0.2.2:4242")}, 0, true},
		{"outside network skipped", []any{rcfg("10.9.0.1", "192.0.2.1:4242"), rcfg("10.1.0.2", "192.0.2.2:4242")}, 1, false},
		{"hostname addr", []any{rcfg("10.1.0.1", "fi1:4242")}, 0, true},
		{"empty addrs", []any{rcfg("10.1.0.1")}, 0, true},
		{"five addrs", []any{rcfg("10.1.0.1", "192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1", "192.0.2.4:1", "192.0.2.5:1")}, 0, true},
		{"seventeen entries", many, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseRoster(test.NewLogger(), tc.raw, rosterNets())
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got, tc.wantLen)
		})
	}

	t.Run("order and families", func(t *testing.T) {
		got, err := parseRoster(test.NewLogger(), []any{
			rcfg("10.1.0.2", "192.0.2.2:4242", "[2001:db8::2]:4243"),
			rcfg("10.1.0.1", "192.0.2.1:4242"),
		}, rosterNets())
		require.NoError(t, err)
		v, v4, v6 := rosterView(got[0])
		assert.Equal(t, netip.MustParseAddr("10.1.0.2"), v)
		assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:4242")}, v4)
		assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::2]:4243")}, v6)
		v, _, _ = rosterView(got[1])
		assert.Equal(t, netip.MustParseAddr("10.1.0.1"), v)
	})

	t.Run("sixteen by four v6", func(t *testing.T) {
		got, err := parseRoster(test.NewLogger(), fat, rosterNets())
		size := 0
		for _, e := range got {
			size += e.Size() + 3
		}
		if err != nil {
			assert.Contains(t, err.Error(), "bytes")
			t.Logf("rejected: %v", err)
			return
		}
		t.Logf("fits, %d bytes", size)
	})
}

func rosterLH(t *testing.T, am bool, roster any) (*LightHouse, *config.C) {
	l := test.NewLogger()
	c := config.NewC(l)
	lhc := map[string]any{"am_lighthouse": am, "interval": "1s"}
	if roster != nil {
		lhc["roster"] = roster
	}
	c.Settings["lighthouse"] = lhc
	c.Settings["listen"] = map[string]any{"port": 4242}
	myVpnNet := netip.MustParsePrefix("10.1.0.1/24")
	nt := new(bart.Lite)
	nt.Insert(myVpnNet)
	cs := &CertState{myVpnNetworks: []netip.Prefix{myVpnNet}, myVpnNetworksTable: nt}
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	lh.ifce = &mockEncWriter{}
	return lh, c
}

func twoRoster() []any {
	return []any{rcfg("10.1.0.1", "192.0.2.1:4242"), rcfg("10.1.0.2", "192.0.2.2:4242")}
}

func Test_LightHouse_RosterReload(t *testing.T) {
	lh, c := rosterLH(t, true, twoRoster())
	require.Len(t, *lh.rosterOut.Load(), 2)

	c.ReloadConfigString("lighthouse:\n  am_lighthouse: true\n  interval: 1s\n  roster:\n    - {vpn: \"10.1.0.3\", addrs: [\"192.0.2.3:4242\"]}\nlisten:\n  port: 4242\n")
	got := *lh.rosterOut.Load()
	require.Len(t, got, 1)
	v, _, _ := rosterView(got[0])
	assert.Equal(t, netip.MustParseAddr("10.1.0.3"), v)

	err := c.ReloadConfigString("lighthouse:\n  am_lighthouse: true\n  interval: 1s\n  roster:\n    - {vpn: \"10.1.0.4\", addrs: [\"fi1:4242\"]}\nlisten:\n  port: 4242\n")
	_ = err
	got = *lh.rosterOut.Load()
	require.Len(t, got, 1)
	v, _, _ = rosterView(got[0])
	assert.Equal(t, netip.MustParseAddr("10.1.0.3"), v)
}

func Test_LightHouse_RosterIgnoredOnNode(t *testing.T) {
	lh, _ := rosterLH(t, false, twoRoster())
	assert.Nil(t, lh.rosterOut.Load())
}

func rosterUpdate(v1 bool, vpn netip.Addr, extra []*LighthouseEntry) []byte {
	req := &NebulaMeta{Type: NebulaMeta_HostUpdateNotification, Details: &NebulaMetaDetails{Roster: extra}}
	if v1 {
		b := vpn.As4()
		req.Details.OldVpnAddr = binary.BigEndian.Uint32(b[:])
	} else {
		req.Details.VpnAddr = netAddrToProtoAddr(vpn)
	}
	b, err := req.Marshal()
	if err != nil {
		panic(err)
	}
	return b
}

func ackWriter() *testEncWriter {
	f := NebulaMeta_HostUpdateNotificationAck
	return &testEncWriter{metaFilter: &f}
}

func Test_LightHouseHandler_AckCarriesRoster(t *testing.T) {
	for _, v1 := range []bool{true, false} {
		t.Run(fmt.Sprintf("v1=%v", v1), func(t *testing.T) {
			lh, _ := rosterLH(t, true, twoRoster())
			lhh := lh.NewRequestHandler()
			node := netip.MustParseAddr("10.1.0.50")
			w := ackWriter()
			lhh.HandleRequest(netip.MustParseAddrPort("192.0.2.50:4242"), []netip.Addr{node}, rosterUpdate(v1, node, nil), w)
			require.NotNil(t, w.lastReply.msg)
			assert.Equal(t, *lh.rosterOut.Load(), w.lastReply.msg.Details.Roster)
			assert.Len(t, w.lastReply.msg.Details.Roster, 2)
		})
	}
}

func Test_LightHouseHandler_AckWithoutRoster(t *testing.T) {
	lh, _ := rosterLH(t, true, nil)
	lhh := lh.NewRequestHandler()
	node := netip.MustParseAddr("10.1.0.50")
	w := ackWriter()
	lhh.HandleRequest(netip.MustParseAddrPort("192.0.2.50:4242"), []netip.Addr{node}, rosterUpdate(true, node, nil), w)
	require.NotNil(t, w.lastReply.msg)
	got, err := w.lastReply.msg.Marshal()
	require.NoError(t, err)
	b := node.As4()
	want, err := (&NebulaMeta{Type: NebulaMeta_HostUpdateNotificationAck, Details: &NebulaMetaDetails{OldVpnAddr: binary.BigEndian.Uint32(b[:])}}).Marshal()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func Test_LightHouseHandler_RosterNotCorrupted(t *testing.T) {
	lh, _ := rosterLH(t, true, twoRoster())
	lhh := lh.NewRequestHandler()
	node := netip.MustParseAddr("10.1.0.50")
	from := netip.MustParseAddrPort("192.0.2.50:4242")
	before := *lh.rosterOut.Load()
	want := append([]*LighthouseEntry(nil), before...)

	w := ackWriter()
	lhh.HandleRequest(from, []netip.Addr{node}, rosterUpdate(false, node, nil), w)
	assert.Len(t, w.lastReply.msg.Details.Roster, 2)

	alien := []*LighthouseEntry{
		testRosterEntry("10.1.0.91", []string{"198.51.100.1:1"}, nil),
		testRosterEntry("10.1.0.92", []string{"198.51.100.2:1"}, nil),
		testRosterEntry("10.1.0.93", []string{"198.51.100.3:1"}, nil),
	}
	lhh.HandleRequest(from, []netip.Addr{node}, rosterUpdate(false, node, alien), ackWriter())

	w = ackWriter()
	lhh.HandleRequest(from, []netip.Addr{node}, rosterUpdate(false, node, nil), w)
	require.Len(t, w.lastReply.msg.Details.Roster, 2)
	assert.Equal(t, want, w.lastReply.msg.Details.Roster)
	assert.Equal(t, want, *lh.rosterOut.Load())
}
