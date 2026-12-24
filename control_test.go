package nebula

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestControl_GetHostInfoByVpnIp(t *testing.T) {
	//TODO: CERT-V2 with multiple certificate versions we have a problem with this test
	// Some certs versions have different characteristics and each version implements their own Copy() func
	// which means this is not a good place to test for exposing memory
	l := test.NewLogger()
	// Special care must be taken to re-use all objects provided to the hostmap and certificate in the expectedInfo object
	// To properly ensure we are not exposing core memory to the caller
	hm := newHostMap(l)
	hm.preferredRanges.Store(&[]netip.Prefix{})

	remote1 := netip.MustParseAddrPort("0.0.0.100:4444")
	remote2 := netip.MustParseAddrPort("[1:2:3:4:5:6:7:8]:4444")

	ipNet := net.IPNet{
		IP:   remote1.Addr().AsSlice(),
		Mask: net.IPMask{255, 255, 255, 0},
	}

	ipNet2 := net.IPNet{
		IP:   remote2.Addr().AsSlice(),
		Mask: net.IPMask{255, 255, 255, 0},
	}

	remotes := NewRemoteList([]netip.Addr{netip.IPv4Unspecified()}, nil)
	remotes.unlockedPrependV4(netip.IPv4Unspecified(), netAddrToProtoV4AddrPort(remote1.Addr(), remote1.Port()))
	remotes.unlockedPrependV6(netip.IPv4Unspecified(), netAddrToProtoV6AddrPort(remote2.Addr(), remote2.Port()))

	vpnIp, ok := netip.AddrFromSlice(ipNet.IP)
	assert.True(t, ok)

	crt := &dummyCert{}
	hi := &HostInfo{
		ConnectionState: &ConnectionState{
			peerCert: &cert.CachedCertificate{Certificate: crt},
		},
		remoteIndexId: 200,
		localIndexId:  201,
		vpnAddrs:      []netip.Addr{vpnIp},
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hi.SetRemotes(remotes)
	hi.remote.Store(&remoteVia{addr: remote1})
	hm.unlockedAddHostInfo(hi, &Interface{})

	vpnIp2, ok := netip.AddrFromSlice(ipNet2.IP)
	assert.True(t, ok)

	hi2 := &HostInfo{
		ConnectionState: &ConnectionState{
			peerCert: nil,
		},
		remoteIndexId: 200,
		localIndexId:  201,
		vpnAddrs:      []netip.Addr{vpnIp2},
		relayState: RelayState{
			relays:         nil,
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	hi2.SetRemotes(remotes)
	hi2.remote.Store(&remoteVia{addr: remote1})
	hm.unlockedAddHostInfo(hi2, &Interface{})

	c := Control{
		state: StateReady,
		f: &Interface{
			hostMap: hm,
		},
		l: test.NewLogger(),
	}

	thi := c.GetHostInfoByVpnAddr(vpnIp, false)

	expectedInfo := ControlHostInfo{
		VpnAddrs:               []netip.Addr{vpnIp},
		LocalIndex:             201,
		RemoteIndex:            200,
		RemoteAddrs:            []netip.AddrPort{remote2, remote1},
		Cert:                   crt.Copy(),
		MessageCounter:         0,
		CurrentRemote:          remote1,
		CurrentRelaysToMe:      []netip.Addr{},
		CurrentRelaysThroughMe: []netip.Addr{},
		ForwardingFor:          []netip.Addr{},
	}

	// Make sure we don't have any unexpected fields
	assertFields(t, []string{"VpnAddrs", "LocalIndex", "RemoteIndex", "RemoteAddrs", "Cert", "MessageCounter", "CurrentRemote", "CurrentUplink", "CurrentRelaysToMe", "CurrentRelaysThroughMe", "ForwardingFor", "PinnedRelay", "PinnedChainNext", "ChainsThroughMe", "Paths", "Bulk"}, thi)
	assert.Equal(t, &expectedInfo, thi)
	test.AssertDeepCopyEqual(t, &expectedInfo, thi)

	// Make sure we don't panic if the host info doesn't have a cert yet
	assert.NotPanics(t, func() {
		thi = c.GetHostInfoByVpnAddr(vpnIp2, false)
	})
}

func assertFields(t *testing.T, expected []string, actualStruct any) {
	val := reflect.ValueOf(actualStruct).Elem()
	fields := make([]string, val.NumField())
	for i := 0; i < val.NumField(); i++ {
		fields[i] = val.Type().Field(i).Name
	}

	assert.Equal(t, expected, fields)
}

// alwaysAllowV4/V6 are check funcs that accept every entry (including nil pointers),
// letting us inject a nil *V4AddrPort/*V6AddrPort into a RemoteList's reported cache
// the same way a malformed proto message off the wire could.
func alwaysAllowV4(netip.Addr, *V4AddrPort) bool { return true }
func alwaysAllowV6(netip.Addr, *V6AddrPort) bool { return true }

// TestGetRelays_SkipsNilRelayAddrs proves GetRelays tolerates nil entries in the
// RelayVpnAddrs proto slice (which protoAddrToNetAddr would nil-deref on) and still
// returns the valid relays, including the legacy OldRelayVpnAddrs.
func TestGetRelays_SkipsNilRelayAddrs(t *testing.T) {
	good := netip.MustParseAddr("10.0.0.9")

	d := &NebulaMetaDetails{
		OldRelayVpnAddrs: []uint32{0x0a000001}, // 10.0.0.1
		RelayVpnAddrs: []*Addr{
			nil,
			netAddrToProtoAddr(good),
			nil,
		},
	}

	var relays []netip.Addr
	require.NotPanics(t, func() { relays = d.GetRelays() })

	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("10.0.0.1"),
		good,
	}, relays)
}

// TestGetRelays_AllNil ensures an all-nil RelayVpnAddrs slice yields no relays and no panic.
func TestGetRelays_AllNil(t *testing.T) {
	d := &NebulaMetaDetails{RelayVpnAddrs: []*Addr{nil, nil}}
	var relays []netip.Addr
	require.NotPanics(t, func() { relays = d.GetRelays() })
	assert.Empty(t, relays)
}

// TestRemoteList_CopyCache_SkipsNilReported proves CopyCache skips nil reported
// pointers (v4 and v6) instead of nil-dereferencing them in protoV*AddrPortToNetAddrPort.
func TestRemoteList_CopyCache_SkipsNilReported(t *testing.T) {
	owner := netip.MustParseAddr("10.0.0.1")
	rl := NewRemoteList([]netip.Addr{owner}, nil)

	rl.unlockedSetV4(owner, owner, []*V4AddrPort{
		nil,
		newIp4AndPortFromString("1.2.3.4:5"),
		nil,
	}, alwaysAllowV4)

	rl.unlockedSetV6(owner, owner, []*V6AddrPort{
		nil,
		newIp6AndPortFromString("[1::1]:6"),
		nil,
	}, alwaysAllowV6)

	var cm *CacheMap
	require.NotPanics(t, func() { cm = rl.CopyCache() })

	c := (*cm)[owner.String()]
	require.NotNil(t, c)
	assert.ElementsMatch(t, []netip.AddrPort{
		netip.MustParseAddrPort("1.2.3.4:5"),
		netip.MustParseAddrPort("[1::1]:6"),
	}, c.Reported)
}

// TestRemoteList_Rebuild_SkipsNilReported drives unlockedCollect (via Rebuild) with
// nil reported entries and confirms only the valid addresses survive, with no panic.
func TestRemoteList_Rebuild_SkipsNilReported(t *testing.T) {
	owner := netip.MustParseAddr("10.0.0.1")
	rl := NewRemoteList([]netip.Addr{owner}, nil)

	rl.unlockedSetV4(owner, owner, []*V4AddrPort{
		nil,
		newIp4AndPortFromString("1.2.3.4:5"),
	}, alwaysAllowV4)
	rl.unlockedSetV6(owner, owner, []*V6AddrPort{
		newIp6AndPortFromString("[1::1]:6"),
		nil,
	}, alwaysAllowV6)

	require.NotPanics(t, func() { rl.Rebuild([]netip.Prefix{}) })

	assert.ElementsMatch(t, []netip.AddrPort{
		netip.MustParseAddrPort("1.2.3.4:5"),
		netip.MustParseAddrPort("[1::1]:6"),
	}, rl.addrs)
}

// newRelayControl marshals a NebulaControl the way it arrives on the wire so we can feed
// it through HandleControlMsg's unmarshal + validate path.
func newRelayControl(t *testing.T, typ NebulaControl_MessageType, from, to *Addr) []byte {
	t.Helper()
	msg := &NebulaControl{
		Type:          typ,
		RelayFromAddr: from,
		RelayToAddr:   to,
	}
	b, err := msg.Marshal()
	require.NoError(t, err)
	return b
}

// TestRelayManager_HandleControlMsg_NilRelayAddrs verifies the validation block added to
// HandleControlMsg: CreateRelay{Request,Response} carrying a nil RelayFromAddr or
// RelayToAddr are dropped with a debug log rather than nil-dereferencing downstream.
func TestRelayManager_HandleControlMsg_NilRelayAddrs(t *testing.T) {
	good := netAddrToProtoAddr(netip.MustParseAddr("10.0.0.9"))

	cases := []struct {
		name    string
		typ     NebulaControl_MessageType
		from    *Addr
		to      *Addr
		wantLog string // debug substring expected, "" == expect no drop log
	}{
		{"request nil from", NebulaControl_CreateRelayRequest, nil, good, "nil RelayFromAddr"},
		{"request nil to", NebulaControl_CreateRelayRequest, good, nil, "nil RelayToAddr"},
		{"request both nil", NebulaControl_CreateRelayRequest, nil, nil, "nil RelayFromAddr"},
		{"response nil from", NebulaControl_CreateRelayResponse, nil, good, "nil RelayFromAddr"},
		{"response nil to", NebulaControl_CreateRelayResponse, good, nil, "nil RelayToAddr"},
		// A non-relay control type is not subject to the relay-addr validation and must
		// pass through it untouched (the final switch simply no-ops on it).
		{"unrelated type nil addrs", NebulaControl_None, nil, nil, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := test.NewLoggerWithOutputAndLevel(&buf, slog.LevelDebug)
			rm := &relayManager{l: l, hostmap: newHostMap(l)}
			rm.useRelays.Store(true)

			f := &Interface{l: l}
			h := &HostInfo{vpnAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}, localIndexId: 1}

			d := newRelayControl(t, tc.typ, tc.from, tc.to)

			require.NotPanics(t, func() { rm.HandleControlMsg(h, d, f) })

			if tc.wantLog == "" {
				assert.NotContains(t, buf.String(), "nil Relay")
			} else {
				assert.Contains(t, buf.String(), tc.wantLog)
			}
		})
	}
}

func Test_ControlPathStats_MatchedFallback(t *testing.T) {
	t0 := time.Unix(1000, 0)
	r1 := netip.MustParseAddr("10.0.0.3")
	hop2 := netip.MustParseAddr("10.0.0.4")
	hop3 := netip.MustParseAddr("10.0.0.5")

	// Unpinned relay-only peer: currentPathKey returns {relay: r1} without chainNext.
	hi := hostWithStats("10.0.0.9", map[pathKey]pathStat{
		{}:                            statRTT(t0, 50*time.Millisecond, "."),
		{relay: r1, chainNext: hop2}: statRTT(t0, 10*time.Millisecond, "."),
		{relay: r1, chainNext: hop3}: statRTT(t0, 12*time.Millisecond, "."),
	})
	hi.relayState.InsertRelayTo(r1)

	stats := controlPathStats(hi, t0)
	require.Len(t, stats, 3)
	currentCount := 0
	for _, ps := range stats {
		if ps.Current {
			currentCount++
			assert.Equal(t, r1, ps.Via)
			assert.True(t, ps.Chain.IsValid())
		}
	}
	assert.Equal(t, 1, currentCount, "exactly one snapshot sharing cur.relay should be marked current")

	// When an exact {relay: r1} snapshot exists, only that exact path is current.
	exactHi := hostWithStats("10.0.0.10", map[pathKey]pathStat{
		{relay: r1}:                  statRTT(t0, 15*time.Millisecond, "."),
		{relay: r1, chainNext: hop2}: statRTT(t0, 10*time.Millisecond, "."),
	})
	exactHi.relayState.InsertRelayTo(r1)

	exactStats := controlPathStats(exactHi, t0)
	require.Len(t, exactStats, 2)
	assert.True(t, exactStats[0].Current)
	assert.False(t, exactStats[0].Chain.IsValid())
	assert.False(t, exactStats[1].Current)
	assert.True(t, exactStats[1].Chain.IsValid())
}

func TestControl_MobileStatus_ExitHopPathAndJSON(t *testing.T) {
	now := time.Now()
	l := test.NewLogger()
	hm := newHostMap(l)

	relayKnownIP := netip.MustParseAddr("10.42.0.2")
	relayChainHop2MapIP := netip.MustParseAddr("10.42.0.3")
	relayUnknownIP := netip.MustParseAddr("10.42.0.9")

	exitDirectIP := netip.MustParseAddr("10.42.0.10")
	exitSingleHopIP := netip.MustParseAddr("10.42.0.11")
	exitChainIP := netip.MustParseAddr("10.42.0.12")
	exitUnknownHopIP := netip.MustParseAddr("10.42.0.13")
	exitColdIP := netip.MustParseAddr("10.42.0.14")

	// Known relay in hostMap with certificate name.
	relayKnownHI := &HostInfo{
		vpnAddrs: []netip.Addr{relayKnownIP},
		ConnectionState: &ConnectionState{
			peerCert: &cert.CachedCertificate{Certificate: &dummyCert{name: "relay-eu"}},
		},
	}
	relayKnownHI.relayState.InsertRelay(exitSingleHopIP, 201, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 201, PeerAddr: exitSingleHopIP,
	})
	relayKnownHI.relayState.InsertRelay(exitChainIP, 202, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 202, PeerAddr: exitChainIP, ChainNext: relayChainHop2MapIP,
	})
	hm.Hosts[relayKnownIP] = relayKnownHI

	// Relay without cert name in hostMap (name unknown -> via_name omitted, chain falls back to IP).
	relayUnknownHI := &HostInfo{vpnAddrs: []netip.Addr{relayUnknownIP}}
	relayUnknownHI.relayState.InsertRelay(exitUnknownHopIP, 203, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 203, PeerAddr: exitUnknownHopIP, ChainNext: netip.MustParseAddr("10.42.0.99"),
	})
	hm.Hosts[relayUnknownIP] = relayUnknownHI

	// Second hop relay name supplied via linkMap (nodeMap) even without a direct hostMap tunnel.
	lm := newLinkMap()
	lm.rows[relayChainHop2MapIP] = &linkRow{
		seq:     1,
		updated: now,
		name:    "relay-us",
		entries: map[linkKey]linkSample{
			{peer: exitChainIP}: {seq: 1, rttUs: 25000, at: now},
		},
	}

	// 1. Direct exit with 12.5% loss (1 lost of 8 rounds -> roundTenth = 12.5%).
	directHI := hostWithStats(exitDirectIP.String(), map[pathKey]pathStat{
		{uplink: 1}: statRTT(now, 14*time.Millisecond, ".......X"),
	})
	directHI.ConnectionState = &ConnectionState{
		peerCert: &cert.CachedCertificate{Certificate: &dummyCert{name: "exit-direct"}},
	}
	directHI.remote.Store(&remoteVia{addr: netip.MustParseAddrPort("1.2.3.4:4242"), uplink: 1})
	hm.Hosts[exitDirectIP] = directHI

	// 2. Single-hop relayed exit via known relay ("relay-eu").
	singleHopHI := &HostInfo{
		vpnAddrs: []netip.Addr{exitSingleHopIP},
		ConnectionState: &ConnectionState{
			peerCert: &cert.CachedCertificate{Certificate: &dummyCert{name: "exit-single"}},
		},
	}
	singleHopHI.relayState.InsertRelayTo(relayKnownIP)
	hm.Hosts[exitSingleHopIP] = singleHopHI

	// 3. Multi-hop chained exit: relay-eu -> relay-us (linkMap name).
	chainHI := hostWithStats(exitChainIP.String(), map[pathKey]pathStat{
		{relay: relayKnownIP, chainNext: relayChainHop2MapIP}: statRTT(now, 33*time.Millisecond, "....X"),
	})
	chainHI.ConnectionState = &ConnectionState{
		peerCert: &cert.CachedCertificate{Certificate: &dummyCert{name: "exit-chain"}},
	}
	chainHI.relayState.InsertRelayTo(relayKnownIP)
	chainHI.pinPath(relayKnownIP, relayChainHop2MapIP)
	hm.Hosts[exitChainIP] = chainHI

	// 4. Multi-hop chained exit where neither relay has a known friendly name -> fallback to IP in chain, via_name omitted.
	unknownHopHI := &HostInfo{
		vpnAddrs: []netip.Addr{exitUnknownHopIP},
		ConnectionState: &ConnectionState{
			peerCert: &cert.CachedCertificate{Certificate: &dummyCert{name: "exit-unknown-via"}},
		},
	}
	unknownHopHI.relayState.InsertRelayTo(relayUnknownIP)
	hm.Hosts[exitUnknownHopIP] = unknownHopHI

	ifce := &Interface{
		hostMap:    hm,
		myVpnAddrs: []netip.Addr{netip.MustParseAddr("10.42.0.1")},
		lightHouse: &LightHouse{nodeMap: lm},
	}
	ec, err := newExitClientForInterface(l, nil, ifce, ExitClientConfig{
		Exits: []netip.Addr{exitDirectIP, exitSingleHopIP, exitChainIP, exitUnknownHopIP, exitColdIP},
	})
	require.NoError(t, err)
	ifce.exitClient = ec

	c := &Control{state: StateStarted, f: ifce, l: l}
	snap := c.MobileStatus()
	require.Len(t, snap.Exits, 5)

	// Verify struct values.
	assert.Equal(t, MobileExitStatus{
		IP:        exitDirectIP.String(),
		Name:      "exit-direct",
		Healthy:   true,
		RTTMs:     14,
		Selected:  true,
		HasTunnel: true,
		Direct:    true,
		LossPct:   12.5,
	}, snap.Exits[0])

	assert.Equal(t, MobileExitStatus{
		IP:        exitSingleHopIP.String(),
		Name:      "exit-single",
		Healthy:   true,
		Selected:  false,
		HasTunnel: true,
		Direct:    false,
		Via:       relayKnownIP.String(),
		ViaName:   "relay-eu",
	}, snap.Exits[1])

	assert.Equal(t, MobileExitStatus{
		IP:        exitChainIP.String(),
		Name:      "exit-chain",
		Healthy:   true,
		RTTMs:     33,
		Selected:  false,
		HasTunnel: true,
		Direct:    false,
		Via:       relayKnownIP.String(),
		ViaName:   "relay-eu",
		Chain:     []string{"relay-eu", "relay-us"},
		LossPct:   20,
	}, snap.Exits[2])

	assert.Equal(t, MobileExitStatus{
		IP:        exitUnknownHopIP.String(),
		Name:      "exit-unknown-via",
		Healthy:   true,
		Selected:  false,
		HasTunnel: true,
		Direct:    false,
		Via:       relayUnknownIP.String(),
		ViaName:   "",
		Chain:     []string{relayUnknownIP.String(), "10.42.0.99"},
	}, snap.Exits[3])

	assert.Equal(t, MobileExitStatus{
		IP:        exitColdIP.String(),
		Healthy:   true,
		HasTunnel: false,
		Direct:    false,
	}, snap.Exits[4])

	// Verify MobileStatusJSON exact JSON field names and omitempty behavior.
	raw := c.MobileStatusJSON()
	var parsed struct {
		Exits []map[string]any `json:"exits"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	require.Len(t, parsed.Exits, 5)

	// Direct exit: has_tunnel=true, direct=true, loss_pct=12.5, via/via_name/chain omitted.
	assert.Equal(t, true, parsed.Exits[0]["has_tunnel"])
	assert.Equal(t, true, parsed.Exits[0]["direct"])
	assert.Equal(t, 12.5, parsed.Exits[0]["loss_pct"])
	assert.NotContains(t, parsed.Exits[0], "via")
	assert.NotContains(t, parsed.Exits[0], "via_name")
	assert.NotContains(t, parsed.Exits[0], "chain")

	// Single-hop relay: via & via_name present, chain & loss_pct omitted.
	assert.Equal(t, true, parsed.Exits[1]["has_tunnel"])
	assert.Equal(t, false, parsed.Exits[1]["direct"])
	assert.Equal(t, relayKnownIP.String(), parsed.Exits[1]["via"])
	assert.Equal(t, "relay-eu", parsed.Exits[1]["via_name"])
	assert.NotContains(t, parsed.Exits[1], "chain")
	assert.NotContains(t, parsed.Exits[1], "loss_pct")

	// Multi-hop chain: via, via_name, chain, loss_pct all present.
	assert.Equal(t, true, parsed.Exits[2]["has_tunnel"])
	assert.Equal(t, false, parsed.Exits[2]["direct"])
	assert.Equal(t, relayKnownIP.String(), parsed.Exits[2]["via"])
	assert.Equal(t, "relay-eu", parsed.Exits[2]["via_name"])
	assert.Equal(t, []any{"relay-eu", "relay-us"}, parsed.Exits[2]["chain"])
	assert.Equal(t, 20.0, parsed.Exits[2]["loss_pct"])

	// Unknown relay name: via present, via_name omitted, chain uses IP fallbacks.
	assert.Equal(t, relayUnknownIP.String(), parsed.Exits[3]["via"])
	assert.NotContains(t, parsed.Exits[3], "via_name")
	assert.Equal(t, []any{relayUnknownIP.String(), "10.42.0.99"}, parsed.Exits[3]["chain"])

	// Cold exit: has_tunnel=false, direct=false explicitly serialized.
	assert.Equal(t, false, parsed.Exits[4]["has_tunnel"])
	assert.Equal(t, false, parsed.Exits[4]["direct"])
	assert.NotContains(t, parsed.Exits[4], "via")
	assert.NotContains(t, parsed.Exits[4], "chain")
	assert.NotContains(t, parsed.Exits[4], "loss_pct")
}
