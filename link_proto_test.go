package nebula

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testLinks(n int, v6 bool) []*LinkEntry {
	out := make([]*LinkEntry, n)
	for i := range out {
		mk := func(k int) *Addr {
			if v6 {
				return netAddrToProtoAddr(netip.MustParseAddr(fmt.Sprintf("2001:db8::%x:%x", k, i+1)))
			}
			return netAddrToProtoAddr(netip.MustParseAddr(fmt.Sprintf("10.%d.0.%d", k, i+1)))
		}
		out[i] = &LinkEntry{Peer: mk(1), Via: mk(2),
			RttUs: 4_000_000_000, LossPermille: 1000, AgeS: 600, Active: i%2 == 0}
	}
	return out
}

func roundTrip(t *testing.T, m *NebulaMeta) *NebulaMeta {
	b, err := m.Marshal()
	require.NoError(t, err)
	out := &NebulaMeta{}
	require.NoError(t, out.Unmarshal(b))
	return out
}

func Test_LinkProto_RoundTrip(t *testing.T) {
	origin := netAddrToProtoAddr(netip.MustParseAddr("10.1.0.5"))
	links := []*LinkEntry{
		{Peer: netAddrToProtoAddr(netip.MustParseAddr("10.1.0.6")), RttUs: 1200, LossPermille: 5, AgeS: 3, Active: true},
		{Peer: netAddrToProtoAddr(netip.MustParseAddr("10.1.0.7")), Via: netAddrToProtoAddr(netip.MustParseAddr("10.1.0.2")), RttUs: 9000},
	}
	for _, tc := range []struct {
		name  string
		typ   NebulaMeta_MessageType
		flags uint32
	}{
		{"report", NebulaMeta_LinkReport, linkFlagAmRelay | linkFlagLowMTU},
		{"forward", NebulaMeta_LinkReportForward, linkFlagAmRelay},
		{"map_push", NebulaMeta_MapPush, linkFlagAmRelay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &NebulaMeta{Type: tc.typ, Details: &NebulaMetaDetails{Links: links, Seq: 77, Origin: origin, Flags: tc.flags, OriginName: "node-a"}}
			out := roundTrip(t, in)
			assert.Equal(t, tc.typ, out.Type)
			assert.Equal(t, in.Details.Links, out.Details.Links)
			assert.Equal(t, uint64(77), out.Details.Seq)
			assert.Equal(t, origin, out.Details.Origin)
			assert.Equal(t, tc.flags, out.Details.Flags)
			assert.Equal(t, "node-a", out.Details.OriginName)
		})
	}
}

func logChunks(t *testing.T, chunks [][]*LinkEntry, seq uint64, flags uint32) {
	origin := netAddrToProtoAddr(netip.MustParseAddr("10.1.0.5"))
	for i, c := range chunks {
		m := &NebulaMeta{Type: NebulaMeta_LinkReport, Details: &NebulaMetaDetails{Links: c, Seq: seq, Origin: origin, Flags: flags}}
		b, err := m.Marshal()
		require.NoError(t, err)
		t.Logf("chunk %d: %d entries, %d bytes", i, len(c), len(b))
		assert.LessOrEqual(t, len(b), linkReportMaxBytes+linkReportMaxHeader)
	}
}

func Test_LinkProto_FullReportFits(t *testing.T) {
	chunks := chunkBySize(testLinks(24, false), linkReportMaxEntries, linkReportMaxBytes)
	require.NotEmpty(t, chunks)
	logChunks(t, chunks, uint64(time.Now().UnixNano()), 3)
}

func Test_LinkProto_V6ReportSplits(t *testing.T) {
	chunks := chunkBySize(testLinks(24, true), linkReportMaxEntries, linkReportMaxBytes)
	assert.GreaterOrEqual(t, len(chunks), 2)
	logChunks(t, chunks, uint64(time.Now().UnixNano()), 3)
}

type sized int

func (s sized) Size() int { return int(s) }

func Test_ChunkBySize(t *testing.T) {
	rep := func(n, v int) []sized {
		o := make([]sized, n)
		for i := range o {
			o[i] = sized(v)
		}
		return o
	}
	lens := func(c [][]sized) []int {
		var o []int
		for _, x := range c {
			o = append(o, len(x))
		}
		return o
	}
	tests := []struct {
		name     string
		in       []sized
		max, by  int
		wantLens []int
	}{
		{"empty", nil, 24, 1000, nil},
		{"one", rep(1, 10), 24, 1000, []int{1}},
		{"exactly 24", rep(24, 10), 24, 1000, []int{24}},
		{"25", rep(25, 10), 24, 1000, []int{24, 1}},
		{"bytes first", rep(10, 97), 24, 400, []int{4, 4, 2}},
		{"heavy middle", []sized{10, 10, 5000, 10}, 24, 1000, []int{2, 1, 1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := chunkBySize(tc.in, tc.max, tc.by)
			assert.Equal(t, tc.wantLens, lens(got))
			var flat []sized
			for _, c := range got {
				assert.NotEmpty(t, c)
				flat = append(flat, c...)
			}
			if len(tc.in) > 0 {
				assert.Equal(t, tc.in, flat)
			}
		})
	}
}

func Test_LightHouse_ResetMetaClearsLinkFields(t *testing.T) {
	lh := &LightHouse{l: test.NewLogger()}
	lhh := lh.NewRequestHandler()
	full := &NebulaMeta{Type: NebulaMeta_LinkReportForward, Details: &NebulaMetaDetails{
		Links: testLinks(2, false), Seq: 9, Flags: 3, OriginName: "peer-a",
		Origin: netAddrToProtoAddr(netip.MustParseAddr("10.1.0.5")),
	}}
	b, err := full.Marshal()
	require.NoError(t, err)
	require.NoError(t, lhh.resetMeta().Unmarshal(b))
	require.Len(t, lhh.meta.Details.Links, 2)
	first := lhh.meta.Details.Origin
	require.NotNil(t, first)
	firstCopy := *first

	empty := &NebulaMeta{Type: NebulaMeta_HostQuery, Details: &NebulaMetaDetails{VpnAddr: netAddrToProtoAddr(netip.MustParseAddr("10.1.0.9"))}}
	b, err = empty.Marshal()
	require.NoError(t, err)
	require.NoError(t, lhh.resetMeta().Unmarshal(b))
	d := lhh.meta.Details
	assert.Empty(t, d.Links)
	assert.Zero(t, d.Seq)
	assert.Nil(t, d.Origin)
	assert.Zero(t, d.Flags)
	assert.Empty(t, d.OriginName)
	assert.Equal(t, firstCopy, *first)
}

func Test_LinkProto_UnknownFieldSkipped(t *testing.T) {
	vpn := netAddrToProtoAddr(netip.MustParseAddr("10.1.0.9"))
	vb, err := vpn.Marshal()
	require.NoError(t, err)
	details := append([]byte{0x32, byte(len(vb))}, vb...)
	details = append(details, 0xa0, 0x01, 0x05)
	raw := append([]byte{0x08, 0x01, 0x12, byte(len(details))}, details...)
	m := &NebulaMeta{}
	require.NoError(t, m.Unmarshal(raw))
	assert.Equal(t, NebulaMeta_HostQuery, m.Type)
	assert.Equal(t, netip.MustParseAddr("10.1.0.9"), protoAddrToNetAddr(m.Details.VpnAddr))
}

func Test_ProtoAddrOptional(t *testing.T) {
	for _, a := range []netip.Addr{{}, netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("2001:db8::7")} {
		p := protoAddrOrNil(a)
		if !a.IsValid() {
			assert.Nil(t, p)
		} else {
			assert.NotNil(t, p)
		}
		assert.Equal(t, a, protoAddrOrZero(p), "addr %v", a)
	}
}
