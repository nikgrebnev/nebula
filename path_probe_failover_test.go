package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnswerTestRequestRelayedPathProbe(t *testing.T) {
	peerAddr := netip.MustParseAddr("10.128.0.10")
	relayAddr := netip.MustParseAddr("10.128.0.2")
	directRemote := netip.MustParseAddrPort("203.0.113.10:4242")
	relayRemote := netip.MustParseAddrPort("198.51.100.2:4242")
	probeHdr := header.H{Type: header.Test, Subtype: header.TestRequest}
	probePayload := pathProbePayload(42, 1)

	newPair := func(t *testing.T) (*ConnectionState, *ConnectionState) {
		t.Helper()
		initR, respR := runTestHandshake(t)
		ciInit, err := newConnectionStateFromResult(initR)
		require.NoError(t, err)
		ciResp, err := newConnectionStateFromResult(respR)
		require.NoError(t, err)
		return ciInit, ciResp
	}

	t.Run("echoes relayed path probe via arriving relay even when active path is direct", func(t *testing.T) {
		ciPeerTx, ciPeerRx := newPair(t)
		ciRelayTx, ciRelayRx := newPair(t)

		conn := &writeRecConn{}
		l := test.NewLogger()
		hm := newHostMap(l)
		f := &Interface{
			l:              l,
			hostMap:        hm,
			writers:        []udp.Conn{conn},
			uplinks:        []UplinkConn{{Conn: conn}},
			messageMetrics: newMessageMetricsOnlyRecvError(),
		}
		f.connectionManager = &connectionManager{
			l:             l,
			intf:          f,
			hostMap:       hm,
			relayUsed:     map[uint32]struct{}{},
			relayUsedLock: &sync.RWMutex{},
		}

		relayHI := &HostInfo{
			vpnAddrs:        []netip.Addr{relayAddr},
			localIndexId:    10,
			remoteIndexId:   11,
			ConnectionState: ciRelayTx,
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		relayHI.SetRemoteVia(relayRemote, 0)
		termRelay := &Relay{
			Type:        TerminalType,
			State:       Established,
			LocalIndex:  501,
			RemoteIndex: 601,
			PeerAddr:    peerAddr,
		}
		relayHI.relayState.InsertRelay(peerAddr, termRelay.LocalIndex, termRelay)

		// Intentionally omit relayAddr from peerHI.relayState: the responder
		// must still reply via via.relayHI using the established terminal relay
		// on via.relayHI even if peerHI only tracks a direct remote.
		peerHI := &HostInfo{
			vpnAddrs:        []netip.Addr{peerAddr},
			localIndexId:    20,
			remoteIndexId:   21,
			ConnectionState: ciPeerTx,
		}
		peerHI.SetRemoteVia(directRemote, 0)
		peerHI.markOut(0)

		via := ViaSender{
			UdpAddr:   relayRemote,
			relayHI:   relayHI,
			relay:     termRelay,
			IsRelayed: true,
		}

		f.answerTestRequest(peerHI, via, &probeHdr, probePayload, make([]byte, 12), make([]byte, 0, mtu))

		require.Len(t, conn.to, 1)
		assert.Equal(t, relayRemote, conn.to[0], "relayed path probe reply must go to relay remote, not broken direct remote")

		// Verify outer relay framing and inner encrypted TestReply payload.
		pkt := append([]byte(nil), conn.data[0]...)
		var outerH header.H
		require.NoError(t, outerH.Parse(pkt))
		assert.Equal(t, header.Message, outerH.Type)
		assert.Equal(t, header.MessageRelay, outerH.Subtype)
		assert.Equal(t, termRelay.RemoteIndex, outerH.RemoteIndex)
		require.NoError(t, ciRelayRx.VerifyRelay(l, outerH.MessageCounter, pkt, make([]byte, 12)))

		inner := pkt[header.Len : len(pkt)-ciRelayRx.dKey.Overhead()]
		var innerH header.H
		require.NoError(t, innerH.Parse(inner))
		assert.Equal(t, header.Test, innerH.Type)
		assert.Equal(t, header.TestReply, innerH.Subtype)
		assert.Equal(t, peerHI.remoteIndexId, innerH.RemoteIndex)

		plain, err := ciPeerRx.Decrypt(l, innerH.MessageCounter, inner, make([]byte, 12))
		require.NoError(t, err)
		assert.Equal(t, probePayload, plain)
	})

	t.Run("non-probe relayed test request still replies via active direct path", func(t *testing.T) {
		ciPeerTx, _ := newPair(t)
		ciRelayTx, _ := newPair(t)

		conn := &writeRecConn{}
		l := test.NewLogger()
		f := &Interface{l: l, writers: []udp.Conn{conn}, uplinks: []UplinkConn{{Conn: conn}}}
		f.connectionManager = &connectionManager{l: l, intf: f, relayUsed: map[uint32]struct{}{}, relayUsedLock: &sync.RWMutex{}}

		relayHI := &HostInfo{
			vpnAddrs:        []netip.Addr{relayAddr},
			ConnectionState: ciRelayTx,
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		relayHI.SetRemoteVia(relayRemote, 0)
		termRelay := &Relay{Type: TerminalType, State: Established, LocalIndex: 502, RemoteIndex: 602, PeerAddr: peerAddr}
		relayHI.relayState.InsertRelay(peerAddr, termRelay.LocalIndex, termRelay)

		peerHI := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}, ConnectionState: ciPeerTx}
		peerHI.SetRemoteVia(directRemote, 0)
		peerHI.markOut(0)

		via := ViaSender{UdpAddr: relayRemote, relayHI: relayHI, relay: termRelay, IsRelayed: true}
		f.answerTestRequest(peerHI, via, &probeHdr, []byte{}, make([]byte, 12), make([]byte, 0, mtu))

		require.Len(t, conn.to, 1)
		assert.Equal(t, directRemote, conn.to[0])
	})

	t.Run("falls back to active path when arriving relay has no established terminal relay for peer", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			setup func(relayHI *HostInfo)
		}{
			{
				name:  "missing relay entry",
				setup: func(*HostInfo) {},
			},
			{
				name: "disestablished terminal relay",
				setup: func(relayHI *HostInfo) {
					relayHI.relayState.InsertRelay(peerAddr, 503, &Relay{
						Type: TerminalType, State: Disestablished, LocalIndex: 503, RemoteIndex: 603, PeerAddr: peerAddr,
					})
				},
			},
			{
				name: "forwarding relay instead of terminal",
				setup: func(relayHI *HostInfo) {
					relayHI.relayState.InsertRelay(peerAddr, 504, &Relay{
						Type: ForwardingType, State: Established, LocalIndex: 504, RemoteIndex: 604, PeerAddr: peerAddr,
					})
				},
			},
			{
				name: "relay tunnel has no direct remote",
				setup: func(relayHI *HostInfo) {
					relayHI.remote.Store(nil)
					relayHI.relayState.InsertRelay(peerAddr, 505, &Relay{
						Type: TerminalType, State: Established, LocalIndex: 505, RemoteIndex: 605, PeerAddr: peerAddr,
					})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ciPeerTx, _ := newPair(t)
				ciRelayTx, _ := newPair(t)

				conn := &writeRecConn{}
				l := test.NewLogger()
				f := &Interface{l: l, writers: []udp.Conn{conn}, uplinks: []UplinkConn{{Conn: conn}}}
				f.connectionManager = &connectionManager{l: l, intf: f, relayUsed: map[uint32]struct{}{}, relayUsedLock: &sync.RWMutex{}}

				relayHI := &HostInfo{
					vpnAddrs:        []netip.Addr{relayAddr},
					ConnectionState: ciRelayTx,
					relayState: RelayState{
						relayForByAddr: map[netip.Addr]*Relay{},
						relayForByIdx:  map[uint32]*Relay{},
					},
				}
				relayHI.SetRemoteVia(relayRemote, 0)
				tc.setup(relayHI)

				peerHI := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}, ConnectionState: ciPeerTx}
				peerHI.SetRemoteVia(directRemote, 0)
				peerHI.markOut(0)

				via := ViaSender{UdpAddr: relayRemote, relayHI: relayHI, IsRelayed: true}
				f.answerTestRequest(peerHI, via, &probeHdr, probePayload, make([]byte, 12), make([]byte, 0, mtu))

				require.Len(t, conn.to, 1)
				assert.Equal(t, directRemote, conn.to[0])
			})
		}
	})
}

func TestCarryPathPreferencePreservesRelaysOnDirectUpgrade(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	f := &Interface{l: l, hostMap: hm}

	peerAddr := netip.MustParseAddr("10.128.0.20")
	relayA := netip.MustParseAddr("10.128.0.2")
	relayB := netip.MustParseAddr("10.128.0.3")
	t0 := time.Now().Add(-2 * time.Minute)

	relayHI := &HostInfo{
		vpnAddrs:     []netip.Addr{relayA},
		localIndexId: 1,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	relayHI.relayState.InsertRelay(peerAddr, 100, &Relay{
		Type: TerminalType, State: Established, LocalIndex: 100, PeerAddr: peerAddr,
	})
	hm.unlockedAddHostInfo(relayHI, f)

	// Relay-only prev tunnel with attached relays (including an invalid entry
	// and a self-peer IP that must be filtered out).
	prev := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	prev.relayState.InsertRelayTo(relayA)
	prev.relayState.InsertRelayTo(relayB)
	prev.relayState.InsertRelayTo(peerAddr)
	prev.relayState.InsertRelayTo(netip.Addr{})
	prev.pinRelay(relayA)
	prev.relayDirectTries = 3
	prev.relayDirectLastAt = t0

	// Recovered direct tunnel (directOnly upgrade).
	next := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
	next.SetRemoteVia(netip.MustParseAddrPort("203.0.113.20:4242"), 0)

	carryPathPreference(prev, next)

	assert.False(t, next.PinnedRelay().IsValid(), "relay-only pin must be cleared on direct upgrade")
	assert.Equal(t, uint8(0), next.relayDirectTries, "relayDirectTries must reset on direct upgrade")
	assert.True(t, next.relayDirectLastAt.IsZero(), "relayDirectLastAt must reset on direct upgrade")
	assert.Equal(t, []netip.Addr{relayA, relayB}, next.relayState.CopyRelayIps(), "prev relays must be preserved while filtering invalid/self entries")

	// Preserving relays in next.relayState must keep unpinned data traffic 100% direct.
	gotRelayHI, gotRelay := f.relayForSending(next)
	assert.Nil(t, gotRelayHI, "unpinned direct tunnel must send data direct")
	assert.Nil(t, gotRelay)
}

func TestProbeCandidatesPeerAnnouncedRelays(t *testing.T) {
	l := test.NewLogger()
	myAddr := netip.MustParseAddr("10.128.0.1")
	peerAddr := netip.MustParseAddr("10.128.0.20")
	establishedRelay := netip.MustParseAddr("10.128.0.2")
	unestablishedRelay := netip.MustParseAddr("10.128.0.3")

	newSetup := func(useRelays bool) (*connectionManager, *HostInfo, *HostInfo, *HostInfo) {
		hm := newHostMap(l)
		rm := &relayManager{l: l, hostmap: hm}
		rm.useRelays.Store(useRelays)
		rm.sendControl = func(*Interface, *HostInfo, []byte) {}

		myTable := new(bart.Lite)
		myTable.Insert(netip.PrefixFrom(myAddr, myAddr.BitLen()))

		f := &Interface{
			l:               l,
			hostMap:         hm,
			relayManager:    rm,
			myVpnAddrs:      []netip.Addr{myAddr},
			myVpnAddrsTable: myTable,
		}
		cm := &connectionManager{l: l, intf: f, hostMap: hm}

		rEstHI := &HostInfo{
			vpnAddrs:     []netip.Addr{establishedRelay},
			localIndexId: 1,
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		rEstHI.SetRemoteVia(netip.MustParseAddrPort("198.51.100.2:4242"), 0)
		rEstHI.relayState.InsertRelay(peerAddr, 100, &Relay{
			Type: TerminalType, State: Established, LocalIndex: 100, PeerAddr: peerAddr,
		})
		hm.unlockedAddHostInfo(rEstHI, f)

		rAskHI := &HostInfo{
			vpnAddrs:     []netip.Addr{unestablishedRelay},
			localIndexId: 2,
			relayState: RelayState{
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
			ConnectionState: &ConnectionState{
				peerCert: &cert.CachedCertificate{Certificate: &dummyCert{version: cert.Version2}},
			},
		}
		rAskHI.SetRemoteVia(netip.MustParseAddrPort("198.51.100.3:4242"), 0)
		hm.unlockedAddHostInfo(rAskHI, f)

		rl := NewRemoteList([]netip.Addr{peerAddr}, nil)
		rl.unlockedSetRelay(myAddr, []netip.Addr{establishedRelay, unestablishedRelay, myAddr, peerAddr})

		peer := &HostInfo{vpnAddrs: []netip.Addr{peerAddr}}
		peer.SetRemotes(rl)
		return cm, peer, rEstHI, rAskHI
	}

	t.Run("use_relays enabled discovers established relay and requests missing peer-announced relay", func(t *testing.T) {
		cm, peer, _, rAskHI := newSetup(true)

		got := cm.probeCandidates(peer, time.Now())
		assert.Equal(t, []netip.Addr{establishedRelay}, got)
		assert.True(t, peer.relayState.hasRelay(establishedRelay), "established peer-announced relay must be attached to peer")

		req, ok := rAskHI.relayState.QueryRelayForByIp(peerAddr)
		require.True(t, ok, "missing peer-announced relay must trigger askForRelay")
		assert.Equal(t, Requested, req.State)
	})

	t.Run("use_relays disabled ignores peer-announced relays", func(t *testing.T) {
		cm, peer, _, rAskHI := newSetup(false)

		got := cm.probeCandidates(peer, time.Now())
		assert.Empty(t, got)
		assert.False(t, peer.relayState.hasRelay(establishedRelay))
		_, ok := rAskHI.relayState.QueryRelayForByIp(peerAddr)
		assert.False(t, ok)
	})
}

// TestDirectOnlyRecoveryBrokenDirectImmediateRelayFailover exercises Bugs A+B+C
// together: a relay-only tunnel recovers direct via directOnly, the direct path
// immediately blackholes, and emergency path probing fails over to the relay in
// a single round without waiting for tunnelCheck state:dead.
func TestDirectOnlyRecoveryBrokenDirectImmediateRelayFailover(t *testing.T) {
	l := test.NewLogger()

	addrA := netip.MustParseAddr("10.128.0.10")
	addrB := netip.MustParseAddr("10.128.0.20")
	addrR := netip.MustParseAddr("10.128.0.2")
	udpA := netip.MustParseAddrPort("203.0.113.10:4242")
	udpB := netip.MustParseAddrPort("203.0.113.20:4242")
	udpR := netip.MustParseAddrPort("198.51.100.2:4242")

	newPair := func() (*ConnectionState, *ConnectionState) {
		initR, respR := runTestHandshake(t)
		ciInit, err := newConnectionStateFromResult(initR)
		require.NoError(t, err)
		ciResp, err := newConnectionStateFromResult(respR)
		require.NoError(t, err)
		ciInit.peerCert = nil
		ciResp.peerCert = nil
		return ciInit, ciResp
	}

	newNode := func(self netip.Addr) (*Interface, *connectionManager, *writeRecConn) {
		c := config.NewC(l)
		require.NoError(t, c.LoadString(`
timers:
  connection_alive_interval: 5
  pending_deletion_interval: 15
  path_probe_interval: 30s
  path_probe_margin: 10ms
  bulk_probe_interval: 0s
`))
		conn := &writeRecConn{}
		hm := newHostMap(l)
		cm, err := newConnectionManagerFromConfig(l, c, hm, NewPunchyFromConfig(l, c, conn))
		require.NoError(t, err)
		rm := &relayManager{l: l, hostmap: hm}
		rm.useRelays.Store(true)
		lh := newTestLighthouse()
		lh.remoteAllowList.Store(&RemoteAllowList{})
		noRelays := []netip.Addr{}
		lh.relaysForMe.Store(&noRelays)

		myVpnTable := new(bart.Lite)
		myVpnTable.Insert(netip.PrefixFrom(self, self.BitLen()))
		vpnNetTable := new(bart.Lite)
		vpnNetTable.Insert(netip.MustParsePrefix("10.128.0.0/24"))

		f := &Interface{
			l:                  l,
			hostMap:            hm,
			connectionManager:  cm,
			relayManager:       rm,
			lightHouse:         lh,
			myVpnAddrs:         []netip.Addr{self},
			myVpnAddrsTable:    myVpnTable,
			myVpnNetworksTable: vpnNetTable,
			writers:            []udp.Conn{conn},
			uplinks:            []UplinkConn{{Conn: conn}},
			messageMetrics:     newMessageMetricsOnlyRecvError(),
		}
		cm.intf = f
		return f, cm, conn
	}

	nodeA, cmA, connA := newNode(addrA)
	nodeB, _, connB := newNode(addrB)

	// Relay tunnels: A<->R and B<->R.
	ciAR, ciRA := newPair()
	ciBR, ciRB := newPair()

	const (
		aLocalRelayIdx uint32 = 1001
		rToAIdx        uint32 = 2001
		bLocalRelayIdx uint32 = 3001
		rToBIdx        uint32 = 4001
	)

	relayOnA := &HostInfo{
		vpnAddrs:        []netip.Addr{addrR},
		localIndexId:    1,
		remoteIndexId:   2,
		ConnectionState: ciAR,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	relayOnA.SetRemoteVia(udpR, 0)
	relayOnA.relayState.InsertRelay(addrB, aLocalRelayIdx, &Relay{
		Type: TerminalType, State: Established, LocalIndex: aLocalRelayIdx, RemoteIndex: rToAIdx, PeerAddr: addrB,
	})
	nodeA.hostMap.Lock()
	nodeA.hostMap.unlockedAddHostInfo(relayOnA, nodeA)
	nodeA.hostMap.Relays[aLocalRelayIdx] = relayOnA
	nodeA.hostMap.Unlock()

	relayOnB := &HostInfo{
		vpnAddrs:        []netip.Addr{addrR},
		localIndexId:    3,
		remoteIndexId:   4,
		ConnectionState: ciBR,
		relayState: RelayState{
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	relayOnB.SetRemoteVia(udpR, 0)
	relayOnB.relayState.InsertRelay(addrA, bLocalRelayIdx, &Relay{
		Type: TerminalType, State: Established, LocalIndex: bLocalRelayIdx, RemoteIndex: rToBIdx, PeerAddr: addrA,
	})
	nodeB.hostMap.Lock()
	nodeB.hostMap.unlockedAddHostInfo(relayOnB, nodeB)
	nodeB.hostMap.Relays[bLocalRelayIdx] = relayOnB
	nodeB.hostMap.Unlock()

	// Step 1: Initial relay-only tunnels prevA and prevB via R.
	ciPrevA, ciPrevB := newPair()
	prevA := &HostInfo{vpnAddrs: []netip.Addr{addrB}, localIndexId: 10, remoteIndexId: 20, ConnectionState: ciPrevA}
	prevA.relayState.InsertRelayTo(addrR)
	prevA.pinRelay(addrR)
	prevA.relayDirectTries = 2
	nodeA.hostMap.Lock()
	nodeA.hostMap.unlockedAddHostInfo(prevA, nodeA)
	nodeA.hostMap.Unlock()

	prevB := &HostInfo{vpnAddrs: []netip.Addr{addrA}, localIndexId: 20, remoteIndexId: 10, ConnectionState: ciPrevB}
	prevB.relayState.InsertRelayTo(addrR)
	nodeB.hostMap.Lock()
	nodeB.hostMap.unlockedAddHostInfo(prevB, nodeB)
	nodeB.hostMap.Unlock()

	// Step 2: directOnly recovery completes on both A and B.
	ciNextA, ciNextB := newPair()
	nextA := &HostInfo{vpnAddrs: []netip.Addr{addrB}, localIndexId: 30, remoteIndexId: 40, ConnectionState: ciNextA}
	nextA.SetRemoteVia(udpB, 0)
	nextA.SetRemotes(NewRemoteList([]netip.Addr{addrB}, nil))
	nodeA.hostMap.Lock()
	carryPathPreference(prevA, nextA)
	nodeA.hostMap.unlockedAddHostInfo(nextA, nodeA)
	nodeA.hostMap.Unlock()

	nextB := &HostInfo{vpnAddrs: []netip.Addr{addrA}, localIndexId: 40, remoteIndexId: 30, ConnectionState: ciNextB}
	nextB.SetRemoteVia(udpA, 0)
	nextB.SetRemotes(NewRemoteList([]netip.Addr{addrA}, nil))
	nodeB.hostMap.Lock()
	carryPathPreference(prevB, nextB)
	nodeB.hostMap.unlockedAddHostInfo(nextB, nodeB)
	nodeB.hostMap.Unlock()

	require.False(t, nextA.PinnedRelay().IsValid())
	require.Equal(t, []netip.Addr{addrR}, nextA.relayState.CopyRelayIps())
	hiCheck, _ := nodeA.relayForSending(nextA)
	require.Nil(t, hiCheck, "freshly recovered direct tunnel must send data direct")

	// Step 3: Direct path breaks immediately. Traffic on A goes silent (out=true, in=false).
	t0 := time.Now()
	nextA.lastProbeAt = t0 // Routine probe not due; forces emergency failover path.
	nextA.markOut(0)

	// Drain any earlier writes, then run A's traffic check at t0+5s.
	connA.to, connA.data = nil, nil
	connB.to, connB.data = nil, nil
	checkTime := t0.Add(5 * time.Second)
	cmA.doTrafficCheck(nextA.localIndexId, []byte{}, make([]byte, 12), make([]byte, 0, mtu), checkTime)

	require.True(t, nextA.hasInFlightProbe(), "emergency probe must open immediately when direct dies")

	// Helper to simulate relay R forwarding a MessageRelay packet from src to dst.
	forwardViaRelay := func(pkt []byte, rxCS, txCS *ConnectionState, expectIdx, dstIdx uint32) []byte {
		buf := append([]byte(nil), pkt...)
		var h header.H
		require.NoError(t, h.Parse(buf))
		require.Equal(t, header.Message, h.Type)
		require.Equal(t, header.MessageRelay, h.Subtype)
		require.Equal(t, expectIdx, h.RemoteIndex)
		require.NoError(t, rxCS.VerifyRelay(l, h.MessageCounter, buf, make([]byte, 12)))

		inner := buf[header.Len : len(buf)-rxCS.dKey.Overhead()]
		c, ok := txCS.NextMessageCounter()
		require.True(t, ok)
		out := make([]byte, header.Len+len(inner), header.Len+len(inner)+txCS.eKey.Overhead())
		header.Encode(out[:0], header.Version, header.Message, header.MessageRelay, dstIdx, c)
		copy(out[header.Len:], inner)
		enc, err := txCS.eKey.EncryptDanger(out, out, nil, c, make([]byte, 12))
		require.NoError(t, err)
		return enc
	}

	// Step 4: Drop all direct packets (to udpB); deliver only packets sent to relay udpR.
	var relayedToB [][]byte
	for i, dst := range connA.to {
		if dst == udpR {
			relayedToB = append(relayedToB, connA.data[i])
		}
	}
	require.Len(t, relayedToB, 1, "emergency probe must transmit a relay leg to R")

	// Relay R forwards A's probe to B, and B processes it via readOutsidePackets.
	rxcB := &rxContext{
		h:            &header.H{},
		nb:           make([]byte, 12),
		scratch:      make([]byte, mtu),
		hostmapCache: map[uint32]*HostInfo{},
	}
	pktAtB := forwardViaRelay(relayedToB[0], ciRA, ciRB, rToAIdx, bLocalRelayIdx)
	nodeB.readOutsidePackets(ViaSender{UdpAddr: udpR}, pktAtB, rxcB)

	// Bug A: B must reply over relay R (udpR), NOT over A's broken direct remote (udpA).
	require.Len(t, connB.to, 1)
	assert.Equal(t, udpR, connB.to[0], "B must echo relayed path probe back through R")

	// Relay R forwards B's TestReply back to A.
	rxcA := &rxContext{
		h:            &header.H{},
		nb:           make([]byte, 12),
		scratch:      make([]byte, mtu),
		hostmapCache: map[uint32]*HostInfo{},
	}
	pktAtA := forwardViaRelay(connB.data[0], ciRB, ciRA, rToBIdx, aLocalRelayIdx)
	nodeA.readOutsidePackets(ViaSender{UdpAddr: udpR}, pktAtA, rxcA)

	// Relayed probe reply must NOT falsely clear silence on the broken direct path.
	assert.False(t, nextA.hasInboundTraffic(), "relayed probe reply must not mask dead direct path")

	// Step 5: At emergencyProbeWakeup (well before pendingDeletionInterval), A
	// judges the probe and pins relay R immediately without tearing down nextA.
	judgeTime := checkTime.Add(emergencyProbeWakeup)
	cmA.doTrafficCheck(nextA.localIndexId, []byte{}, make([]byte, 12), make([]byte, 0, mtu), judgeTime)

	assert.Equal(t, addrR, nextA.PinnedRelay(), "emergency probe must immediately pin relay R")
	assert.Equal(t, nextA, nodeA.hostMap.QueryVpnAddr(addrB), "tunnel must stay alive without waiting for state:dead")
	gotRelayHI, gotRelay := nodeA.relayForSending(nextA)
	require.NotNil(t, gotRelayHI)
	assert.Equal(t, relayOnA, gotRelayHI)
	assert.Equal(t, aLocalRelayIdx, gotRelay.LocalIndex)
}
