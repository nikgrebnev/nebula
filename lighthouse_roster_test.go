package nebula

import (
	"net/netip"
	"testing"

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
