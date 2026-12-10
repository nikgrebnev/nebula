package nebula

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_StatusReport_NamesThePathEachPeerIsOn(t *testing.T) {
	pin := netip.MustParseAddr("10.0.0.2")
	relay := netip.MustParseAddr("10.0.0.6")
	remote := netip.MustParseAddrPort("192.0.2.5:4242")

	hosts := []ControlHostInfo{
		// A measured pin is the path, even though a direct remote exists: that
		// is exactly what the send path does, and reporting "direct" here would
		// be a lie that hides the whole point of path probing.
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			CurrentRemote: remote, PinnedRelay: pin, MessageCounter: 7},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.12")},
			CurrentRemote: remote},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.13")},
			CurrentRelaysToMe: []netip.Addr{relay}},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.14")}},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.15")},
			CurrentRemote: remote, ForwardingFor: []netip.Addr{relay, pin}},
	}

	rep := buildStatusReport(hosts, "1.11.1-test", "5m0s", true, false, nil, nil, nil)

	assert.Equal(t, "relay 10.0.0.2 (measured)", rep.Peers[0].Path)
	assert.Equal(t, "direct", rep.Peers[1].Path)
	assert.Equal(t, "relay 10.0.0.6", rep.Peers[2].Path)
	assert.Equal(t, "unknown", rep.Peers[3].Path, "a peer with no remote and no relay is not on a path")

	assert.Equal(t, 5, rep.Counts.Peers)
	assert.Equal(t, 2, rep.Counts.Direct)
	assert.Equal(t, 2, rep.Counts.Relayed, "the unknown peer counts as neither")
	assert.Equal(t, 1, rep.Counts.Pinned)
	assert.Equal(t, 2, rep.Counts.RelaysThroughMe)
	assert.True(t, rep.AmRelay)
	assert.False(t, rep.AmLighthouse)
}

func Test_StatusReport_SurvivesJson(t *testing.T) {
	// The endpoint's whole reason to exist is being read by a machine, so the
	// report has to round-trip. Empty relay lists must not appear at all: a
	// reader that sees "relaysToMe": null learns nothing and has to guess.
	rep := buildStatusReport([]ControlHostInfo{
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			CurrentRemote: netip.MustParseAddrPort("192.0.2.5:4242")},
	}, "v", "1s", false, true, nil, nil, nil)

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
	// relayForByAddr holds both kinds: relays where this host FORWARDS somebody
	// else's traffic, and relays where it is the far end. Counting the mix as
	// "traffic I carry" reported a node with am_relay: false as carrying 64
	// pairs, which is how this was found.
	carried := netip.MustParseAddr("10.0.0.31")
	viaMe := netip.MustParseAddr("10.0.0.32")
	toMe := netip.MustParseAddr("10.0.0.11")

	rs := &RelayState{relayForByAddr: map[netip.Addr]*Relay{
		carried: {Type: ForwardingType, PeerAddr: carried, State: Established},
		viaMe:   {Type: ForwardingType, PeerAddr: viaMe, State: Established},
		toMe:    {Type: TerminalType, PeerAddr: toMe, State: Established},
	}}

	fwd := rs.CopyForwardingPeers()
	assert.Len(t, fwd, 2, "only forwarded peers count as traffic this host carries")
	assert.NotContains(t, fwd, toMe, "being the far end of a relay is not carrying it")
	assert.Len(t, rs.CopyRelayForIps(), 3, "the mixed list still holds all three")
}

func Test_StatusReport_CarriesPathNumbers(t *testing.T) {
	relay := netip.MustParseAddr("10.0.0.9")
	hosts := []ControlHostInfo{{
		VpnAddrs:          []netip.Addr{netip.MustParseAddr("10.0.0.11")},
		CurrentRelaysToMe: []netip.Addr{relay},
		Paths: []ControlPathStat{
			{HaveRtt: true, RttMs: 3.1},
			{Via: relay, Current: true, HaveRtt: true, RttMs: 12.3, LossPct: 10, AgeS: 4},
		},
	}, {
		VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.12")},
		Paths:    []ControlPathStat{{Current: true, LossPct: 100}},
	}}
	rep := buildStatusReport(hosts, "v", "1s", false, false, nil, nil, nil)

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
	rep := buildStatusReport([]ControlHostInfo{{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")}}}, "v", "1s", false, false, nil, nil, nil)
	w := httptest.NewRecorder()
	require.NoError(t, writeStatusJSON(w, rep))
	body := w.Body.String()
	for _, k := range []string{"rttMs", "lossPct", "paths"} {
		assert.NotContains(t, body, `"`+k+`"`)
	}
}

func Test_StatusReport_Lighthouses(t *testing.T) {
	lhs := []ControlLighthouse{{VpnAddr: netip.MustParseAddr("10.0.0.2"), Source: "config", State: "active", LastSeenS: -1}}
	with, err := json.Marshal(buildStatusReport(nil, "v", "1s", false, false, lhs, nil, nil))
	require.NoError(t, err)
	assert.Contains(t, string(with), `"lighthouses"`)
	assert.Contains(t, string(with), `"lastSeenS":-1`)

	without, err := json.Marshal(buildStatusReport(nil, "v", "1s", false, false, nil, nil, nil))
	require.NoError(t, err)
	assert.NotContains(t, string(without), "lighthouses")
}

func Test_BuildStatusReport_Detours(t *testing.T) {
	b, x := netip.MustParseAddr("10.128.0.21"), netip.MustParseAddr("10.128.0.20")
	tests := []struct {
		name    string
		detours []ControlDetour
		want    bool
	}{
		{"with detours", []ControlDetour{{Target: b, Relay: x, CostUs: 2000}}, true},
		{"empty", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := json.Marshal(buildStatusReport(nil, "v", "1s", false, false, nil, tc.detours, nil))
			require.NoError(t, err)
			assert.Equal(t, tc.want, strings.Contains(string(out), `"detours"`))
			assert.NotContains(t, string(out), `"chain"`)
		})
	}
}

func Test_StatusReport_Chains(t *testing.T) {
	r1, r2 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	hosts := []ControlHostInfo{
		// A pin that is a chain says so, and the path list names the second relay.
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")},
			PinnedRelay: r1, PinnedChainNext: r2,
			Paths: []ControlPathStat{{Via: r1, Chain: r2, Current: true, HaveRtt: true, RttMs: 40}}},
		// A relay that carries two chain links on the tunnel to this peer.
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.12")}, ChainsThroughMe: 2},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.13")}, ChainsThroughMe: 1},
		{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.14")}, PinnedRelay: r1},
	}
	rep := buildStatusReport(hosts, "v", "1s", true, false, nil, nil, nil)

	assert.Equal(t, "relay 10.0.0.2 → 10.0.0.3 (chain)", rep.Peers[0].Path)
	assert.Equal(t, "10.0.0.3", rep.Peers[0].PinnedChainNext)
	require.Len(t, rep.Peers[0].Paths, 1)
	assert.Equal(t, "10.0.0.2", rep.Peers[0].Paths[0].Via)
	assert.Equal(t, "10.0.0.3", rep.Peers[0].Paths[0].Chain)
	require.NotNil(t, rep.Peers[0].RttMs)
	assert.Equal(t, 40.0, *rep.Peers[0].RttMs)

	assert.Equal(t, 2, rep.Peers[1].ChainsThroughMe)
	assert.Equal(t, 3, rep.Counts.ChainsThroughMe, "the sum over peers")
	assert.Equal(t, "relay 10.0.0.2 (measured)", rep.Peers[3].Path, "a plain pin is unchanged")
	assert.Empty(t, rep.Peers[3].PinnedChainNext)

	// Old readers see the old fields unchanged, and the new ones only when set.
	b, err := json.Marshal(rep)
	require.NoError(t, err)
	var raw struct {
		Peers  []map[string]any `json:"peers"`
		Counts map[string]any   `json:"counts"`
	}
	require.NoError(t, json.Unmarshal(b, &raw))
	_, has := raw.Peers[3]["pinnedChainNext"]
	assert.False(t, has)
	_, has = raw.Peers[3]["chainsThroughMe"]
	assert.False(t, has)
	assert.Equal(t, "10.0.0.2", raw.Peers[3]["pinnedRelay"])
	_, has = buildStatusJSONCounts(t, buildStatusReport(hosts[3:], "v", "1s", false, false, nil, nil, nil))["chainsThroughMe"]
	assert.False(t, has, "no chain, no new key in counts")
}

func buildStatusJSONCounts(t *testing.T, rep statusReport) map[string]any {
	t.Helper()
	b, err := json.Marshal(rep.Counts)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

func Test_ControlPathStatCurrentFollowsPinnedChain(t *testing.T) {
	r1, r2 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	hi := newChainTestHost("10.0.0.11")
	hi.pinPath(r1, r2)
	assert.Equal(t, r2, hi.PinnedChainNext())
	k, ok := hi.currentPathKey()
	require.True(t, ok)
	assert.Equal(t, pathKey{relay: r1, chainNext: r2}, k)

	hi.pinRelay(r1)
	assert.False(t, hi.PinnedChainNext().IsValid(), "a plain pin drops the chain")
	hi.pinPath(r1, r2)
	hi.pinRelay(netip.Addr{})
	assert.False(t, hi.PinnedChainNext().IsValid(), "clearing the pin clears the chain")
	assert.False(t, hi.PinnedRelay().IsValid())

	prev, next := newChainTestHost("10.0.0.11"), newChainTestHost("10.0.0.11")
	prev.pinPath(r1, r2)
	carryPathPreference(prev, next)
	assert.Equal(t, r2, next.PinnedChainNext(), "a rehandshake carries the chain with the pin")
}

func Test_StatusReport_Uplinks(t *testing.T) {
	without, err := json.Marshal(buildStatusReport(nil, "v", "1s", false, false, nil, nil, nil))
	require.NoError(t, err)
	assert.NotContains(t, string(without), "uplinks", "a node without listen.uplinks shows no key")

	ups := []ControlUplink{
		{Index: 0, Name: "wan1", Local: netip.MustParseAddrPort("0.0.0.0:4242")},
		{Index: 1, Name: "wan2", Local: netip.MustParseAddrPort("0.0.0.0:4243"), Mark: 0x5b,
			Observed: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.7:4243")}},
	}
	with, err := json.Marshal(buildStatusReport(nil, "v", "1s", false, false, nil, nil, ups))
	require.NoError(t, err)
	var back struct {
		Uplinks []statusUplink `json:"uplinks"`
	}
	require.NoError(t, json.Unmarshal(with, &back))
	assert.Equal(t, []statusUplink{
		{Index: 0, Name: "wan1", Local: "0.0.0.0:4242", Mark: ""},
		{Index: 1, Name: "wan2", Local: "0.0.0.0:4243", Mark: "0x5b", Observed: []string{"203.0.113.7:4243"}},
	}, back.Uplinks)
	assert.Equal(t, 1, strings.Count(string(with), `"observed"`), "an uplink nobody observed shows no key")
}

// Test_StatusReport_PathUplink: the uplink of a direct path is shown on the
// path and on the peer, and uplink 0 is left out so a node without uplinks
// reports exactly what it did before. A relayed peer has no uplink of its own.
func Test_StatusReport_PathUplink(t *testing.T) {
	remote := netip.MustParseAddrPort("192.0.2.5:4242")
	relay := netip.MustParseAddr("10.0.0.9")
	hosts := []ControlHostInfo{{
		VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.11")}, CurrentRemote: remote, CurrentUplink: 1,
		Paths: []ControlPathStat{{HaveRtt: true, RttMs: 9}, {Uplink: 1, Current: true, HaveRtt: true, RttMs: 3}},
	}, {
		VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.12")}, CurrentRemote: remote,
		Paths: []ControlPathStat{{Current: true, HaveRtt: true, RttMs: 3}},
	}, {
		VpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.13")}, CurrentRemote: remote, CurrentUplink: 1, PinnedRelay: relay,
	}}
	rep := buildStatusReport(hosts, "v", "1s", false, false, nil, nil, nil)

	assert.Equal(t, uint32(1), rep.Peers[0].Uplink)
	assert.Equal(t, []uint32{0, 1}, []uint32{rep.Peers[0].Paths[0].Uplink, rep.Peers[0].Paths[1].Uplink})
	require.NotNil(t, rep.Peers[0].RttMs)
	assert.Equal(t, 3.0, *rep.Peers[0].RttMs, "the current path is the one on uplink 1")
	assert.Zero(t, rep.Peers[2].Uplink, "a relayed peer is not on an uplink of ours")

	js, err := json.Marshal(rep.Peers[1])
	require.NoError(t, err)
	assert.NotContains(t, string(js), "uplink", "uplink 0 is left out")
	js, err = json.Marshal(rep.Peers[0])
	require.NoError(t, err)
	assert.Equal(t, 2, strings.Count(string(js), `"uplink":1`), "on the peer and on its path")
	assert.Contains(t, string(js), `"path":"direct"`, "path keeps its values")

	w := httptest.NewRecorder()
	require.NoError(t, writeStatusHTML(w, rep))
	assert.Equal(t, 1, strings.Count(w.Body.String(), "direct / uplink 1"))
}

// Test_ControlPathStatsUplink: each direct path carries its uplink from the
// key, and Current marks the one the tunnel sends through.
func Test_ControlPathStatsUplink(t *testing.T) {
	t0 := time.Unix(1000, 0)
	hi := hostWithStats("10.0.0.11", map[pathKey]pathStat{
		{}:          statRTT(t0, 9*time.Millisecond, "."),
		{uplink: 1}: statRTT(t0, 3*time.Millisecond, "."),
	})
	hi.remote.Store(&remoteVia{addr: netip.MustParseAddrPort("192.0.2.5:4242"), uplink: 1})

	got := controlPathStats(hi, t0)
	require.Len(t, got, 2)
	assert.Equal(t, []uint8{0, 1}, []uint8{got[0].Uplink, got[1].Uplink})
	assert.Equal(t, []bool{false, true}, []bool{got[0].Current, got[1].Current})
}
