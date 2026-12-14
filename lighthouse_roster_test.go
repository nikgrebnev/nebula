package nebula

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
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
	// Protobuf decoders ignore unknown field numbers, so older nodes skip the
	// Roster field in HostUpdateNotificationAck without failing to parse.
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
		{"hostname addr", []any{rcfg("10.1.0.1", "lh.example:4242")}, 0, true},
		{"empty addrs", []any{rcfg("10.1.0.1")}, 0, true},
		{"five addrs", []any{rcfg("10.1.0.1", "192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1", "192.0.2.4:1", "192.0.2.5:1")}, 0, true},
		{"over max entries", many, 0, true},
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

	res := c.ReloadConfigString("lighthouse:\n  am_lighthouse: true\n  interval: 1s\n  roster:\n    - {vpn: \"10.1.0.3\", addrs: [\"192.0.2.3:4242\"]}\nlisten:\n  port: 4242\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	got := *lh.rosterOut.Load()
	require.Len(t, got, 1)
	v, _, _ := rosterView(got[0])
	assert.Equal(t, netip.MustParseAddr("10.1.0.3"), v)

	res = c.ReloadConfigString("lighthouse:\n  am_lighthouse: true\n  interval: 1s\n  roster:\n    - {vpn: \"10.1.0.4\", addrs: [\"lh.example:4242\"]}\nlisten:\n  port: 4242\n")
	require.NoError(t, res.Err)
	assert.True(t, res.Failed)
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

const (
	rosL1 = "10.1.0.2"
	rosL2 = "10.1.0.3"
	rosL3 = "10.1.0.4"
)

func rosterNodeYAML(group string, hosts ...string) string {
	h := ""
	sm := ""
	for _, a := range hosts {
		h += fmt.Sprintf("    - \"%s\"\n", a)
		sm += fmt.Sprintf("  \"%s\": [\"198.51.100.%s:4242\"]\n", a, a[len(a)-1:])
	}
	return "lighthouse:\n  interval: 1s\n  roster_group: \"" + group + "\"\n  hosts:\n" + h +
		"listen:\n  port: 4242\nstatic_host_map:\n" + sm
}

func rosterNode(t *testing.T, group string, hosts ...string) (*LightHouse, *config.C) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString(rosterNodeYAML(group, hosts...)))
	myVpnNet := netip.MustParsePrefix("10.1.0.1/24")
	nt := new(bart.Lite)
	nt.Insert(myVpnNet)
	cs := &CertState{myVpnNetworks: []netip.Prefix{myVpnNet}, myVpnNetworksTable: nt}
	lh, err := NewLightHouseFromConfig(t.Context(), l, c, cs, nil, nil)
	require.NoError(t, err)
	lh.ifce = &mockEncWriter{}
	return lh, c
}

func sendRoster(lh *LightHouse, from string, entries ...*LighthouseEntry) {
	b, err := (&NebulaMeta{Type: NebulaMeta_HostUpdateNotificationAck, Details: &NebulaMetaDetails{Roster: entries}}).Marshal()
	if err != nil {
		panic(err)
	}
	lh.NewRequestHandler().HandleRequest(netip.MustParseAddrPort("192.0.2.9:4242"), []netip.Addr{netip.MustParseAddr(from)}, b, &testEncWriter{})
}

// rosterAddrs lists what the node would dial for vpn, sorted.
func rosterAddrs(lh *LightHouse, vpn string) []string {
	lh.RLock()
	am := lh.addrMap[netip.MustParseAddr(vpn)]
	lh.RUnlock()
	var out []string
	for _, a := range am.CopyAddrs(nil) {
		out = append(out, a.String())
	}
	slices.Sort(out)
	return out
}

func rosterEntryOf(lh *LightHouse, vpn string) *rosterEntry {
	lh.roster.mu.Lock()
	defer lh.roster.mu.Unlock()
	return lh.roster.entries[netip.MustParseAddr(vpn)]
}

func Test_Roster_NodeAcceptsFromLighthouse(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1,
		testRosterEntry(rosL1, []string{"203.0.113.2:4242"}, nil),
		testRosterEntry(rosL2, []string{"203.0.113.3:4242", "203.0.113.4:4242"}, nil))
	assert.Equal(t, []string{"203.0.113.3:4242", "203.0.113.4:4242"}, rosterAddrs(lh, rosL2))
	assert.Equal(t, []string{"198.51.100.2:4242", "203.0.113.2:4242"}, rosterAddrs(lh, rosL1))
	e2, e1 := rosterEntryOf(lh, rosL2), rosterEntryOf(lh, rosL1)
	require.NotNil(t, e2)
	require.NotNil(t, e1)
	assert.Equal(t, rosterCandidate, e2.state)
	assert.Equal(t, rosterFromRoster, e2.source)
	assert.Equal(t, rosterActive, e1.state)
	assert.Equal(t, rosterFromConfig, e1.source)
	assert.NotContains(t, lh.GetLighthouses(), netip.MustParseAddr(rosL2))
}

func Test_Roster_NodeIgnoresNonLighthouse(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL3, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	assert.Nil(t, rosterEntryOf(lh, rosL2))
	assert.Nil(t, lh.addrMap[netip.MustParseAddr(rosL2)])
}

func Test_Roster_DisabledByDefault(t *testing.T) {
	lh, _ := rosterNode(t, "", rosL1)
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	assert.Nil(t, rosterEntryOf(lh, rosL2))
	assert.Nil(t, lh.addrMap[netip.MustParseAddr(rosL2)])
}

func Test_Roster_SkipsBadEntries(t *testing.T) {
	many := []*LighthouseEntry{}
	for i := 0; i < 20; i++ {
		many = append(many, testRosterEntry(fmt.Sprintf("10.1.0.%d", 100+i), []string{"203.0.113.9:4242"}, nil))
	}
	six := testRosterEntry(rosL2, []string{"203.0.113.1:1", "203.0.113.2:1", "203.0.113.3:1", "203.0.113.4:1"}, []string{"[2001:db8::1]:1", "[2001:db8::2]:1"})
	tests := []struct {
		name    string
		entries []*LighthouseEntry
		want    int
	}{
		{"nil vpn", []*LighthouseEntry{{V4AddrPorts: testRosterEntry(rosL2, []string{"203.0.113.1:1"}, nil).V4AddrPorts}}, 0},
		{"outside our network", []*LighthouseEntry{testRosterEntry("10.9.0.3", []string{"203.0.113.1:1"}, nil)}, 0},
		{"our own vpn", []*LighthouseEntry{testRosterEntry("10.1.0.1", []string{"203.0.113.1:1"}, nil)}, 0},
		{"twenty entries", many, rosterMaxEntries},
		{"no addrs kept", []*LighthouseEntry{testRosterEntry(rosL2, nil, nil)}, 1},
		{"six addrs", []*LighthouseEntry{six}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lh, _ := rosterNode(t, "lh", rosL1)
			sendRoster(lh, rosL1, tc.entries...)
			lh.roster.mu.Lock()
			assert.Len(t, lh.roster.entries, tc.want)
			lh.roster.mu.Unlock()
		})
	}
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1, six)
	assert.Len(t, rosterEntryOf(lh, rosL2).bySender[netip.MustParseAddr(rosL1)], rosterMaxAddrs)
}

func Test_Roster_SenderDropsEntry(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1, testRosterEntry(rosL1, nil, nil), testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	assert.Equal(t, []string{"203.0.113.3:4242"}, rosterAddrs(lh, rosL2))
	sendRoster(lh, rosL1, testRosterEntry(rosL1, nil, nil))
	assert.Empty(t, rosterAddrs(lh, rosL2))
}

func Test_Roster_UnionAcrossSenders(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1, rosL3)
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.1:1"}, nil))
	sendRoster(lh, rosL3, testRosterEntry(rosL2, []string{"203.0.113.2:1"}, nil))
	assert.Equal(t, []string{"203.0.113.1:1", "203.0.113.2:1"}, rosterAddrs(lh, rosL2))
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:1"}, nil))
	assert.Equal(t, []string{"203.0.113.2:1", "203.0.113.3:1"}, rosterAddrs(lh, rosL2))
}

func Test_Roster_AddrChangeForConfigLighthouse(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1, testRosterEntry(rosL1, []string{"203.0.113.77:4242"}, nil))
	assert.Equal(t, []string{"198.51.100.2:4242", "203.0.113.77:4242"}, rosterAddrs(lh, rosL1))
}

func Test_Roster_QueryReplyDoesNotClobber(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	reply := &NebulaMeta{Type: NebulaMeta_HostQueryReply, Details: &NebulaMetaDetails{VpnAddr: netAddrToProtoAddr(netip.MustParseAddr(rosL2))}}
	b, err := reply.Marshal()
	require.NoError(t, err)
	lh.NewRequestHandler().HandleRequest(netip.MustParseAddrPort("192.0.2.9:4242"), []netip.Addr{netip.MustParseAddr(rosL1)}, b, &testEncWriter{})
	assert.Equal(t, []string{"203.0.113.3:4242"}, rosterAddrs(lh, rosL2))
}

func Test_Roster_DeleteVpnAddrsKeepsRosterHost(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	other := netip.MustParseAddr("10.1.0.60")
	lh.Lock()
	lh.unlockedGetRemoteList([]netip.Addr{other})
	lh.Unlock()

	lh.DeleteVpnAddrs([]netip.Addr{netip.MustParseAddr(rosL2)})
	lh.DeleteVpnAddrs([]netip.Addr{other})
	lh.RLock()
	defer lh.RUnlock()
	assert.Contains(t, lh.addrMap, netip.MustParseAddr(rosL2))
	assert.NotContains(t, lh.addrMap, other)
}

func Test_Roster_GroupChangeForgets(t *testing.T) {
	lh, c := rosterNode(t, "lh", rosL1)
	sendRoster(lh, rosL1, testRosterEntry(rosL1, nil, nil), testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	require.NotEmpty(t, rosterAddrs(lh, rosL2))

	require.NoError(t, c.ReloadConfigString(rosterNodeYAML("", rosL1)).Err)
	assert.Nil(t, rosterEntryOf(lh, rosL2))
	assert.Empty(t, rosterAddrs(lh, rosL2))
	assert.Equal(t, []string{"198.51.100.2:4242"}, rosterAddrs(lh, rosL1))

	// Off now: a new roster changes nothing.
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	assert.Nil(t, rosterEntryOf(lh, rosL2))
}

func Test_Roster_AckOnLighthouseIgnored(t *testing.T) {
	lh, _ := rosterLH(t, true, nil)
	lh.roster.group = "lh"
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	assert.Empty(t, lh.roster.entries)
	assert.Empty(t, lh.addrMap)
}

// rosterTestWriter is an EncWriter with tunnels we set by hand.
type rosterTestWriter struct {
	mockEncWriter
	mu         sync.Mutex
	hosts      map[netip.Addr]*HostInfo
	handshakes map[netip.Addr]int
}

func newRosterTestWriter() *rosterTestWriter {
	return &rosterTestWriter{hosts: map[netip.Addr]*HostInfo{}, handshakes: map[netip.Addr]int{}}
}

func (w *rosterTestWriter) Handshake(a netip.Addr) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.handshakes[a]++
}

func (w *rosterTestWriter) GetHostInfo(a netip.Addr) *HostInfo {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hosts[a]
}

func (w *rosterTestWriter) tunnel(vpn string, group string) {
	a := netip.MustParseAddr(vpn)
	c, _, _, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Time{}, time.Time{}, nil, nil, nil)
	inv := map[string]struct{}{group: {}}
	hi := &HostInfo{ConnectionState: &ConnectionState{peerCert: &cert.CachedCertificate{Certificate: c, InvertedGroups: inv}}}
	w.mu.Lock()
	w.hosts[a] = hi
	w.mu.Unlock()
}

func (w *rosterTestWriter) count(vpn string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.handshakes[netip.MustParseAddr(vpn)]
}

// rosterTickNode is a node with L1 in the config that heard of L2 from L1.
func rosterTickNode(t *testing.T) (*LightHouse, *config.C, *rosterTestWriter) {
	lh, c := rosterNode(t, "lh", rosL1)
	w := newRosterTestWriter()
	lh.ifce = w
	sendRoster(lh, rosL1, testRosterEntry(rosL1, nil, nil), testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil))
	return lh, c, w
}

func lhStrings(lh *LightHouse) []string {
	var out []string
	for _, a := range lh.GetLighthouses() {
		out = append(out, a.String())
	}
	return out
}

func Test_Roster_TickHandshakesCandidate(t *testing.T) {
	lh, _, w := rosterTickNode(t)
	t0 := time.Now()
	lh.rosterTick(t0)
	assert.Equal(t, 1, w.count(rosL2))
	lh.rosterTick(t0.Add(5 * time.Second))
	assert.Equal(t, 1, w.count(rosL2))
	lh.rosterTick(t0.Add(31 * time.Second))
	assert.Equal(t, 2, w.count(rosL2))
	assert.Equal(t, 0, w.count(rosL1), "config lighthouses are not probed")
}

func Test_Roster_TickPromotesWithGroup(t *testing.T) {
	lh, _, w := rosterTickNode(t)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(time.Now())
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
	assert.True(t, lh.IsLighthouseAddr(netip.MustParseAddr(rosL2)))
	assert.Equal(t, rosterActive, rosterEntryOf(lh, rosL2).state)
	assert.Equal(t, 0, w.count(rosL2))
}

type warnCounter struct {
	slog.Handler
	mu sync.Mutex
	n  int
}

func (h *warnCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h *warnCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		h.mu.Lock()
		h.n++
		h.mu.Unlock()
	}
	return nil
}

func Test_Roster_TickRejectsWithoutGroup(t *testing.T) {
	lh, _, w := rosterTickNode(t)
	wc := &warnCounter{}
	lh.l = slog.New(wc)
	w.tunnel(rosL2, "front")
	now := time.Now()
	lh.rosterTick(now)
	lh.rosterTick(now.Add(5 * time.Second))
	assert.Equal(t, rosterRejected, rosterEntryOf(lh, rosL2).state)
	assert.Empty(t, rosterAddrs(lh, rosL2))
	assert.Equal(t, []string{rosL1}, lhStrings(lh))
	assert.Equal(t, 1, wc.n)
	assert.True(t, rosterEntryOf(lh, rosL2).logged)
}

func Test_Roster_RejectedPromotedLater(t *testing.T) {
	lh, _, w := rosterTickNode(t)
	w.tunnel(rosL2, "front")
	now := time.Now()
	lh.rosterTick(now)
	require.Equal(t, rosterRejected, rosterEntryOf(lh, rosL2).state)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(now.Add(5 * time.Second))
	assert.Equal(t, rosterActive, rosterEntryOf(lh, rosL2).state)
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
	assert.Equal(t, []string{"203.0.113.3:4242"}, rosterAddrs(lh, rosL2), "addresses come back")
}

func Test_Roster_AcceptsRosterFromPromoted(t *testing.T) {
	lh, _, w := rosterTickNode(t)
	sendRoster(lh, rosL2, testRosterEntry(rosL3, []string{"203.0.113.5:4242"}, nil))
	assert.Nil(t, rosterEntryOf(lh, rosL3), "candidate is not trusted yet")
	w.tunnel(rosL2, "lh")
	lh.rosterTick(time.Now())
	sendRoster(lh, rosL2, testRosterEntry(rosL3, []string{"203.0.113.5:4242"}, nil))
	require.NotNil(t, rosterEntryOf(lh, rosL3))
	assert.Equal(t, []string{"203.0.113.5:4242"}, rosterAddrs(lh, rosL3))
}

func Test_Roster_HostsReloadKeepsLearned(t *testing.T) {
	lh, c, w := rosterTickNode(t)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(time.Now())
	require.NoError(t, c.ReloadConfigString(rosterNodeYAML("lh", rosL1, rosL3)).Err)
	assert.Equal(t, []string{rosL1, rosL3, rosL2}, lhStrings(lh))
}

func Test_Roster_HostsReloadLearnedBecomesConfig(t *testing.T) {
	lh, c, w := rosterTickNode(t)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(time.Now())
	require.NoError(t, c.ReloadConfigString(rosterNodeYAML("lh", rosL1, rosL2)).Err)
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
	assert.Equal(t, rosterFromConfig, rosterEntryOf(lh, rosL2).source)
}

func Test_Roster_HostsReloadDropsConfigLighthouse(t *testing.T) {
	lh, c, w := rosterTickNode(t)
	require.NoError(t, c.ReloadConfigString(rosterNodeYAML("lh")).Err)
	assert.Empty(t, lhStrings(lh))
	assert.Equal(t, rosterCandidate, rosterEntryOf(lh, rosL1).state)
	assert.Equal(t, rosterCandidate, rosterEntryOf(lh, rosL2).state)
	w.tunnel(rosL2, "lh")
	w.tunnel(rosL1, "lh")
	lh.rosterTick(time.Now().Add(time.Second))
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
}

func Test_Roster_GroupOffDemotes(t *testing.T) {
	lh, c, w := rosterTickNode(t)
	w.tunnel(rosL2, "lh")
	lh.rosterTick(time.Now())
	require.Len(t, lh.GetLighthouses(), 2)
	require.NoError(t, c.ReloadConfigString(rosterNodeYAML("", rosL1)).Err)
	assert.Equal(t, []string{rosL1}, lhStrings(lh))
}

func Test_Roster_TickWithoutInterface(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	lh.ifce = nil
	assert.NotPanics(t, func() { lh.rosterTick(time.Now()) })
}

func Test_Roster_TickConcurrentWithAck(t *testing.T) {
	lh, _, w := rosterTickNode(t)
	w.tunnel(rosL2, "lh")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			sendRoster(lh, rosL1, testRosterEntry(rosL1, nil, nil), testRosterEntry(rosL2, []string{fmt.Sprintf("203.0.113.3:%d", 4000+i%3)}, nil))
		}
	}()
	go func() {
		defer wg.Done()
		now := time.Now()
		for i := 0; i < 200; i++ {
			lh.rosterTick(now.Add(time.Duration(i) * time.Second))
		}
	}()
	wg.Wait()
	assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
}

func rosterViewByVpn(v []ControlLighthouse) []string {
	var out []string
	for _, e := range v {
		out = append(out, e.VpnAddr.String()+"/"+e.Source+"/"+e.State)
	}
	return out
}

func Test_Roster_View(t *testing.T) {
	now := time.Now()

	// Block off: no view at all.
	off, _ := rosterNode(t, "", rosL1)
	assert.Nil(t, off.rosterView(now))

	// A lighthouse has no roster block.
	lhm, _ := rosterLH(t, true, nil)
	assert.Nil(t, lhm.rosterView(now))

	// Config lighthouse, no rosters yet.
	lh, _ := rosterNode(t, "lh", rosL1)
	v := lh.rosterView(now)
	require.Len(t, v, 1)
	assert.Equal(t, ControlLighthouse{VpnAddr: netip.MustParseAddr(rosL1), Source: "config", State: "active", LastSeenS: -1}, v[0])

	// L1 lists L2 (candidate), L3 (promoted), L4 (rejected).
	const rosL4 = "10.1.0.5"
	w := newRosterTestWriter()
	lh.ifce = w
	sendRoster(lh, rosL1,
		testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil),
		testRosterEntry(rosL3, []string{"203.0.113.4:4242"}, nil),
		testRosterEntry(rosL4, []string{"203.0.113.5:4242"}, nil))
	w.tunnel(rosL3, "lh")
	w.tunnel(rosL4, "front")
	lh.rosterTick(now)
	// L2 still has no tunnel: the tick only starts a handshake.
	// acceptRoster stamps wall time; pin it so the age is exact.
	lh.roster.mu.Lock()
	lh.roster.entries[netip.MustParseAddr(rosL3)].lastSeen = now
	lh.roster.mu.Unlock()
	v = lh.rosterView(now.Add(3 * time.Second))
	assert.Equal(t, []string{
		rosL1 + "/config/active", rosL3 + "/roster/active",
		rosL2 + "/roster/candidate", rosL4 + "/roster/rejected",
	}, rosterViewByVpn(v))
	assert.Equal(t, []netip.Addr{netip.MustParseAddr(rosL1)}, v[1].From)
	assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.4:4242")}, v[1].Addrs)
	assert.Equal(t, int64(3), v[1].LastSeenS)
	assert.Equal(t, int64(-1), lh.rosterView(now)[0].LastSeenS, "L1 never sent itself")

	// An entry from the cache has no sender.
	lh.roster.mu.Lock()
	lh.roster.entries[netip.MustParseAddr(rosL2)].source = rosterFromCache
	lh.roster.entries[netip.MustParseAddr(rosL2)].bySender = map[netip.Addr][]netip.AddrPort{
		rosterCacheSender: {netip.MustParseAddrPort("203.0.113.3:4242")}}
	lh.roster.mu.Unlock()
	for _, e := range lh.rosterView(now) {
		if e.VpnAddr.String() == rosL2 {
			assert.Equal(t, "cache", e.Source)
			assert.Empty(t, e.From)
			assert.Len(t, e.Addrs, 1)
		}
	}
}

func Test_Roster_Metrics(t *testing.T) {
	m := newRosterMetrics()
	promoted, rejected, received := m.promoted.Count(), m.rejected.Count(), m.received.Count()

	lh, _, w := rosterTickNode(t)
	sendRoster(lh, rosL1, testRosterEntry(rosL2, []string{"203.0.113.3:4242"}, nil), testRosterEntry(rosL3, []string{"203.0.113.4:4242"}, nil))
	w.tunnel(rosL2, "lh")
	w.tunnel(rosL3, "front")
	now := time.Now()
	lh.rosterTick(now)
	lh.rosterTick(now.Add(5 * time.Second))

	assert.Equal(t, promoted+1, m.promoted.Count())
	assert.Equal(t, rejected+1, m.rejected.Count(), "one rejection, counted once")
	assert.Equal(t, received+2, m.received.Count())
	assert.Equal(t, int64(1), m.learned.Value())
	assert.Equal(t, int64(0), m.candidates.Value())
}

type verifyingRosterWriter struct {
	*rosterTestWriter
	certValid bool
}

func (w *verifyingRosterWriter) verifyCachedCert(_ time.Time, _ *cert.CachedCertificate) bool {
	return w.certValid
}

// Test_Roster_ActiveLearnedDemotedOnCertChange verifies that an already active
// learned lighthouse is demoted when its cert loses the roster group or fails
// CA/blocklist verification.
func Test_Roster_ActiveLearnedDemotedOnCertChange(t *testing.T) {
	t.Run("loses roster group", func(t *testing.T) {
		lh, _, w := rosterTickNode(t)
		w.tunnel(rosL2, "lh")
		t0 := time.Now()
		lh.rosterTick(t0)
		require.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))

		w.tunnel(rosL2, "front")
		lh.rosterTick(t0.Add(5 * time.Second))
		assert.Equal(t, []string{rosL1}, lhStrings(lh))
		assert.Equal(t, rosterRejected, rosterEntryOf(lh, rosL2).state)
	})

	t.Run("fails CA or blocklist verification", func(t *testing.T) {
		lh, _, base := rosterTickNode(t)
		vw := &verifyingRosterWriter{rosterTestWriter: base, certValid: true}
		lh.ifce = vw
		vw.tunnel(rosL2, "lh")
		t0 := time.Now()
		lh.rosterTick(t0)
		require.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))

		vw.certValid = false
		lh.rosterTick(t0.Add(5 * time.Second))
		assert.Equal(t, []string{rosL1}, lhStrings(lh))
		assert.Equal(t, rosterRejected, rosterEntryOf(lh, rosL2).state)
	})
}

// Test_Roster_ExpirySelfAttestationAndCutoff verifies that self-attestation
// cannot keep a decommissioned lighthouse alive past 24h while other lighthouses
// omit it, and that being cut off from all other lighthouses forgets nothing.
func Test_Roster_ExpirySelfAttestationAndCutoff(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	l1, l2 := netip.MustParseAddr(rosL1), netip.MustParseAddr(rosL2)

	t.Run("self-attestation does not prevent 24h expiry", func(t *testing.T) {
		lh, _, w := rosterTickNode(t)
		w.tunnel(rosL2, "lh")
		lh.acceptRoster(l1, []rosterRecord{
			{vpn: l1},
			{vpn: l2, addrs: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.3:4242")}},
		}, t0)
		lh.rosterTick(t0)
		require.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))

		// L2 keeps attesting to itself, while L1 stops listing L2.
		tLate := t0.Add(rosterExpire + time.Minute)
		lh.acceptRoster(l2, []rosterRecord{{vpn: l2, addrs: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.3:4242")}}}, tLate)
		lh.acceptRoster(l1, []rosterRecord{{vpn: l1}}, tLate)
		lh.rosterTick(tLate)
		assert.Nil(t, rosterEntryOf(lh, rosL2), "L2 must expire when only self-attesting")
		assert.Equal(t, []string{rosL1}, lhStrings(lh))
	})

	t.Run("cut off forgets nothing", func(t *testing.T) {
		lh, _, w := rosterTickNode(t)
		w.tunnel(rosL2, "lh")
		lh.acceptRoster(l1, []rosterRecord{
			{vpn: l1},
			{vpn: l2, addrs: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.3:4242")}},
		}, t0)
		lh.rosterTick(t0)
		require.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))

		// 48h pass with no fresh rosters from any other lighthouse.
		lh.rosterTick(t0.Add(48 * time.Hour))
		assert.NotNil(t, rosterEntryOf(lh, rosL2), "cut-off node must not forget learned lighthouses")
		assert.Equal(t, []string{rosL1, rosL2}, lhStrings(lh))
	})
}

// Test_Roster_StartupDoesNotClobberCache verifies initial config loading leaves
// roster.dirty false so startup does not overwrite a cached roster before ticks.
func Test_Roster_StartupDoesNotClobberCache(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	lh.roster.mu.Lock()
	dirty := lh.roster.dirty
	lh.roster.mu.Unlock()
	assert.False(t, dirty, "initial load must not mark roster dirty")
}

// Test_Roster_MemoryCapAndDuplicateDedup verifies roster entries are bounded
// by rosterCacheMaxItems and duplicate VPN addresses in one ack are deduped.
func Test_Roster_MemoryCapAndDuplicateDedup(t *testing.T) {
	lh, _ := rosterNode(t, "lh", rosL1)
	recs := lh.parseRosterRecords([]*LighthouseEntry{
		testRosterEntry(rosL2, []string{"203.0.113.2:4242"}, nil),
		testRosterEntry(rosL2, []string{"203.0.113.9:4242"}, nil),
	})
	require.Len(t, recs, 1, "duplicate VPN in one roster ack must be deduped")
	assert.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:4242")}, recs[0].addrs)

	t0 := time.Now()
	l1 := netip.MustParseAddr(rosL1)
	for i := 0; i < rosterCacheMaxItems+20; i++ {
		vpn := netip.AddrFrom4([4]byte{10, 1, byte(i / 250), byte(i%250 + 1)})
		lh.acceptRoster(l1, []rosterRecord{{vpn: vpn}}, t0)
	}
	lh.roster.mu.Lock()
	n := len(lh.roster.entries)
	lh.roster.mu.Unlock()
	assert.LessOrEqual(t, n, rosterCacheMaxItems)
}
