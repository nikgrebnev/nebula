package nebula

import (
	"net/netip"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/handshake"
	"github.com/slackhq/nebula/handshake/fragment"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/noiseutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// awaitMsg4TestHandshake returns a hybrid initiator's handshake with target that has read msg2: its flight is msg3,
// bound to a path that records what it is given.
func awaitMsg4TestHandshake(t *testing.T, hm *HandshakeManager, target netip.Addr) (*kemInitiator, *[][]byte) {
	t.Helper()
	msg := make([]byte, header.Len, header.Len+100)
	header.Encode(msg, header.Version, header.Handshake, header.HandshakeIX1MLKEM, 7, 3)
	msg = append(msg, make([]byte, 100)...)

	var sent [][]byte
	hs := testInitiator(hm, target)
	hs.hostinfo.localIndexId = 99
	hs.machine = testMachine(t, true)
	hs.counter = 1
	hs.timer = 1
	hs.phase = kemAwaitMsg4
	fl, err := newFlight(msg, 99, func(p []byte) error {
		sent = append(sent, p)
		return nil
	})
	require.NoError(t, err)
	hs.flight = fl
	addTestInitiator(hm, hs)
	return hs, &sent
}

// The message an initiator wrote after its first is what its tries send, by the one path it is bound to, for as many
// tries as a first message gets.
func TestRetrySendsMsg3(t *testing.T) {
	hm, conn := newFragTestManager(t)
	target := netip.MustParseAddr("10.0.0.2")
	hs, sent := awaitMsg4TestHandshake(t, hm, target)
	try := kemRetry{hs: hs, timer: hs.timer}

	hm.kem.retry(try)
	n := len(*sent)
	require.Positive(t, n)
	for _, p := range *sent {
		var h header.H
		require.NoError(t, h.Parse(p))
		assert.Equal(t, header.HandshakeIX1MLKEM, h.Subtype)
		assert.Equal(t, uint32(7), h.RemoteIndex)
		assert.Equal(t, uint64(3), h.MessageCounter)
		fh, _, err := fragment.Parse(p[header.Len:])
		require.NoError(t, err)
		assert.Equal(t, uint32(99), fh.FragID)
	}
	assert.Empty(t, conn.take(), "it goes nowhere else")
	assert.Equal(t, int64(2), hs.counter)
	assert.Equal(t, 1, testCountTimerWheelEntries(hm.kem.retryTimer), "and is tried again later")

	// New addresses from a lighthouse are no use to a message bound to a path, and do not cost it a try.
	hm.kem.trigger(target)
	assert.Len(t, *sent, n)
	assert.Equal(t, int64(2), hs.counter)

	// The try that was just used is not the handshake's next one.
	hm.kem.retry(try)
	assert.Len(t, *sent, n)
	assert.Equal(t, int64(2), hs.counter)

	hs.counter = hm.config.retries
	hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
	assert.Len(t, *sent, n)
	assert.Nil(t, hm.kem.initiator(target), "out of tries, it is given up")
	assert.Nil(t, hm.kem.pending(99))
	assert.Equal(t, kemEnded, hs.phase)
	assert.Zero(t, pendingIndexes(hm))

	// Nor is a try of a handshake that ended.
	hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
	assert.Len(t, *sent, n)
}

// awaitingMsg4HybridInitiator drives a real HandshakeIX1MLKEM initiator Machine through msg2->msg3,
// leaving it waiting for msg4 before deriving transport keys.
func awaitingMsg4HybridInitiator(t *testing.T) (*handshake.Machine, *handshake.Machine, []byte) {
	t.Helper()
	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	pool := cert_test.NewTestCAPool(ca)
	verify := func(c cert.Certificate, issuer cert.Certificate) (*cert.CachedCertificate, error) {
		return pool.VerifyCertificateChain(time.Now(), c, issuer)
	}

	makeCred := func(name, cidr string) *handshake.Credential {
		c, _, privPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, name, time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix(cidr)}, nil, nil)
		privKey, _, _, err := cert.UnmarshalPrivateKeyFromPEM(privPEM)
		require.NoError(t, err)
		cred, err := handshake.NewCredential(c, privKey, noiseutil.CipherAESGCM)
		require.NoError(t, err)
		return cred
	}

	initCred := makeCred("initiator", "10.0.0.1/24")
	respCred := makeCred("responder", "10.0.0.2/24")

	initM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return initCred }, verify, func() (uint32, error) { return 99, nil }, true, header.HandshakeIX1MLKEM)
	require.NoError(t, err)
	respM, err := handshake.NewMachine(cert.Version2, func(cert.Version) *handshake.Credential { return respCred }, verify, func() (uint32, error) { return 7, nil }, false, header.HandshakeIX1MLKEM)
	require.NoError(t, err)

	msg1, err := initM.Initiate(nil)
	require.NoError(t, err)
	msg2, res, err := respM.ProcessPacket(nil, msg1)
	require.NoError(t, err)
	require.Nil(t, res)
	msg3, res, err := initM.ProcessPacket(nil, msg2)
	require.NoError(t, err)
	require.Nil(t, res, "initiator must wait for msg4 before deriving transport keys")
	return initM, respM, msg3
}

// An initiator waiting for msg4 has no tunnel: it stays pending, out of the main hostmap, until msg4 reads. If msg4
// never arrives the handshake is given up without touching a tunnel that was already there.
func TestAwaitingMsg4(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")
	via := ViaSender{UdpAddr: netip.MustParseAddrPort("192.0.2.1:4242")}
	awaiting := func(t *testing.T) (*HandshakeManager, *kemInitiator, *[][]byte) {
		hm, _ := newFragTestManager(t)
		hm.f.hostMap = hm.mainHostMap
		hm.f.lightHouse = hm.lightHouse
		hs, sent := awaitMsg4TestHandshake(t, hm, target)
		hs.machine, _, _ = awaitingMsg4HybridInitiator(t)
		return hm, hs, sent
	}

	t.Run("out of tries without an existing tunnel marks ECMP down", func(t *testing.T) {
		hm, hs, sent := awaiting(t)
		require.True(t, hm.ecmpGateways.isUp(target))
		before := hm.metricTimedOut.Count()
		hs.counter = hm.config.retries
		hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
		assert.Nil(t, hm.kem.initiator(target))
		assert.Nil(t, hm.kem.pending(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.False(t, hm.ecmpGateways.isUp(target), "ECMP gateway marked down when no active tunnel remains")
		assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
		assert.Nil(t, hs.packetStore)
		assert.Empty(t, *sent)
	})

	t.Run("out of tries preserves an existing healthy tunnel and ECMP gateway state", func(t *testing.T) {
		hm, hs, sent := awaiting(t)
		require.True(t, hm.ecmpGateways.isUp(target))

		existing := &HostInfo{
			vpnAddrs:        []netip.Addr{target},
			localIndexId:    100,
			remoteIndexId:   200,
			ConnectionState: &ConnectionState{window: NewBits(ReplayWindow)},
		}
		existing.SetRemotes(hm.lightHouse.QueryCache([]netip.Addr{target}))
		hm.mainHostMap.Lock()
		hm.mainHostMap.unlockedAddHostInfo(existing, hm.f)
		hm.mainHostMap.Unlock()

		hs.counter = hm.config.retries
		hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})

		assert.Nil(t, hm.kem.initiator(target))
		assert.Nil(t, hm.kem.pending(99))
		assert.Nil(t, hm.mainHostMap.QueryIndex(99))
		assert.Same(t, existing, hm.mainHostMap.QueryVpnAddr(target), "existing tunnel remains active")
		assert.True(t, hm.ecmpGateways.isUp(target), "ECMP gateway stays up while existing tunnel is active")
		assert.Empty(t, *sent)
	})

	t.Run("only msg4 is read", func(t *testing.T) {
		hm, hs, _ := awaiting(t)
		deliver := func(counter uint64) {
			pkt := header.Encode(make([]byte, header.Len+50), header.Version, header.Handshake, header.HandshakeIX1MLKEM, 99, counter)
			var h header.H
			require.NoError(t, h.Parse(pkt))
			hm.HandleIncoming(via, pkt, &h)
		}
		// A late copy of msg2, by another path say, is not what the handshake waits for.
		deliver(2)
		// Something that claims to be msg4 and is not does not read, and costs nothing but the look.
		deliver(4)
		assert.Same(t, hs, hm.kem.pending(99))
		assert.Equal(t, kemAwaitMsg4, hs.phase)
		assert.False(t, hs.machine.Failed())
		assert.Nil(t, hm.mainHostMap.QueryVpnAddr(target))
	})

	t.Run("a tunnel torn down by hand ends the handshake", func(t *testing.T) {
		hm, hs, _ := awaiting(t)
		flight := hs.flight
		hm.DeleteHostInfo(hs.hostinfo)
		assert.Nil(t, hm.kem.initiator(target))
		assert.Nil(t, hm.kem.pending(99))
		assert.Equal(t, kemEnded, hs.phase)
		assert.False(t, flight.wantsRepair(), "repairs of its message are dropped")
	})
}

// A msg1 that can not be written yet, or at all, leaves the handshake pending without an index: every try starts
// over, and the handshake is given up when it has had its tries, as one that was never answered is. Giving up at
// once would have the next packet for the peer start it again.
func TestMsg1CanNotBeWritten(t *testing.T) {
	target := netip.MustParseAddr("10.0.0.2")

	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	c, _, keyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "me", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
	key, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
	require.NoError(t, err)
	cs, err := newCertState(cert.Version2, nil, c, false, curve, key, "aes")
	require.NoError(t, err)
	// A certificate too big for a handshake message: the Machine takes an index, then fails to write msg1.
	tooBig := *cs.v2Credential
	tooBig.Bytes = make([]byte, 70000)

	for name, state := range map[string]*CertState{
		"no certificate":           {initiatingVersion: cert.Version2},
		"a message noise will not": {initiatingVersion: cert.Version2, v2Credential: &tooBig},
	} {
		t.Run(name, func(t *testing.T) {
			hm, conn := newFragTestManager(t)
			hm.f.pki.cs.Store(state)
			hm.f.hostMap = hm.mainHostMap
			require.True(t, hm.ecmpGateways.isUp(target))
			before := hm.metricTimedOut.Count()

			hs := testInitiator(hm, target)
			addTestInitiator(hm, hs)
			for try := int64(1); try <= hm.config.retries; try++ {
				hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
				assert.Equal(t, try, hs.counter)
				assert.Same(t, hs, hm.kem.initiator(target), "the handshake stays pending")
				assert.Equal(t, kemIdle, hs.phase)
				assert.Nil(t, hs.machine)
				assert.Zero(t, pendingIndexes(hm), "holding no index")
				assert.Zero(t, hs.hostinfo.localIndexId)
			}
			assert.Equal(t, int(hm.config.retries), testCountTimerWheelEntries(hm.kem.retryTimer), "a try was set after each")
			assert.Empty(t, conn.take())

			hm.kem.retry(kemRetry{hs: hs, timer: hs.timer})
			assert.Nil(t, hm.kem.initiator(target), "out of tries, it is given up")
			assert.Equal(t, int64(1), hm.metricTimedOut.Count()-before)
			assert.False(t, hm.ecmpGateways.isUp(target))
		})
	}
}

// When remote_allow_list blocks direct UDP to some static lighthouses while
// allowing others, StartHandshake for a blocked lighthouse must immediately
// trigger StartRelays on attempt 1 (via hm.trigger) without delaying reachable
// lighthouses. Also verifies low try_interval (50ms) + retries (8) -> 1.8s cap.
func TestStartHandshake_BlockedLighthouseTriggersRelaysImmediately(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.mainHostMap.preferredRanges.Store(&[]netip.Prefix{})

	c := config.NewC(hm.l)
	require.NoError(t, c.LoadString(`
static_host_map:
  "10.0.0.10": ["198.51.100.10:4242"]
  "10.0.0.11": ["198.51.100.11:4242"]
  "10.0.0.12": ["198.51.100.12:4242"]
  "10.0.0.13": ["135.181.143.13:4242"]
  "10.0.0.14": ["77.234.200.14:4242"]
lighthouse:
  am_lighthouse: false
  hosts:
    - "10.0.0.10"
    - "10.0.0.11"
    - "10.0.0.12"
    - "10.0.0.13"
    - "10.0.0.14"
  remote_allow_list:
    0.0.0.0/0: true
    135.181.143.0/24: false
    77.234.200.0/26: false
relay:
  use_relays: true
  relays:
    - "10.0.0.10"
    - "10.0.0.11"
`))
	cs := hm.f.pki.getCertState()
	lh, err := newLightHouseFromConfig(t.Context(), hm.l, c, cs, nil, nil, nil, true)
	require.NoError(t, err)
	hm.lightHouse = lh
	hm.f.lightHouse = lh

	rm := NewRelayManager(t.Context(), hm.l, hm.mainHostMap, c)
	hm.f.relayManager = rm
	hm.f.myVpnAddrsTable = cs.myVpnAddrsTable

	reachableLH := netip.MustParseAddr("10.0.0.10")
	blockedLH := netip.MustParseAddr("10.0.0.13")

	// StartHandshake for a remote_allow_list-blocked lighthouse triggers immediately,
	// sends zero direct UDP packets to the blocked IP, and kicks off StartRelays on attempt 1
	// (initiating tunnels to the configured reachable relays 10.0.0.10 and 10.0.0.11).
	hm.StartHandshake(blockedLH, nil)
	select {
	case triggered := <-hm.trigger:
		assert.Equal(t, blockedLH, triggered)
		hm.ix.handleOutbound(ixRetry{vpnAddr: triggered}, true)
	default:
		t.Fatal("expected immediate hm.trigger for remote_allow_list-blocked static lighthouse")
	}
	assert.Empty(t, conn.take(), "blocked lighthouse must not send direct UDP packets")
	assert.True(t, hm.hasPendingVpnAddr(reachableLH),
		"StartRelays must kick in immediately on attempt 1 and initiate tunnel to relay 10.0.0.10")
	assert.True(t, hm.hasPendingVpnAddr(netip.MustParseAddr("10.0.0.11")),
		"StartRelays must kick in immediately on attempt 1 and initiate tunnel to relay 10.0.0.11")

	// Reachable lighthouses triggered by StartRelays (or StartHandshake) send direct msg1 immediately
	// without being blocked or delayed by the nodirect-covered lighthouses.
	select {
	case triggered := <-hm.trigger:
		assert.Equal(t, reachableLH, triggered)
		hm.ix.handleOutbound(ixRetry{vpnAddr: triggered}, true)
	default:
		t.Fatal("expected immediate hm.trigger for reachable static lighthouse")
	}
	assert.NotEmpty(t, conn.take(), "reachable lighthouse should send direct msg1 immediately on attempt 1")

	// Verify 50ms try_interval + 8 retries gives 1.8s handshake timeout cap.
	assert.Equal(t, 1800*time.Millisecond, hsTimeout(8, 50*time.Millisecond))
}

// A lighthouse with remote_allow_list blocking 77.234.200.0/26 and serve_allow_list
// allowing it must (a) store and serve 77.234.200.2:4242 to other peers, (b) send zero
// direct outbound IX/KEM handshake packets or punchy packets to 77.234.200.2:4242 itself,
// and (c) still fall back to relays immediately.
func TestServeAllowList_LighthouseServesButNeverSendsDirectOutboundToNodirectPeer(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.mainHostMap.preferredRanges.Store(&[]netip.Prefix{})

	c := config.NewC(hm.l)
	require.NoError(t, c.LoadString(`
listen:
  port: 4242
lighthouse:
  am_lighthouse: true
  remote_allow_list:
    0.0.0.0/0: true
    77.234.200.0/26: false
  serve_allow_list:
    0.0.0.0/0: true
    192.168.0.0/16: false
relay:
  use_relays: true
punchy:
  punch: true
`))
	cs := hm.f.pki.getCertState()
	lh, err := newLightHouseFromConfig(t.Context(), hm.l, c, cs, nil, nil, nil, true)
	require.NoError(t, err)
	hm.lightHouse = lh
	hm.f.lightHouse = lh
	hm.f.myVpnAddrsTable = cs.myVpnAddrsTable
	hm.f.relayManager = NewRelayManager(t.Context(), hm.l, hm.mainHostMap, c)

	peerVpn := netip.MustParseAddr("10.0.0.20")
	otherPeer := netip.MustParseAddr("10.0.0.30")
	relayVpn := netip.MustParseAddr("10.0.0.10")
	nodirectAP := netip.MustParseAddrPort("77.234.200.2:4242")

	// (a) Peer registers its 77.234.200.2:4242 address + relay with the lighthouse;
	// lighthouse stores it (via serve_allow_list) and serves it to another peer on HostQuery.
	lhh := lh.NewRequestHandler()
	w := &testEncWriter{}
	lhh.handleHostUpdateNotification(&NebulaMeta{
		Type: NebulaMeta_HostUpdateNotification,
		Details: &NebulaMetaDetails{
			VpnAddr:       netAddrToProtoAddr(peerVpn),
			V4AddrPorts:   []*V4AddrPort{netAddrToProtoV4AddrPort(nodirectAP.Addr(), nodirectAP.Port())},
			RelayVpnAddrs: []*Addr{netAddrToProtoAddr(relayVpn)},
		},
	}, []netip.Addr{peerVpn}, w)

	cached := lh.QueryCache([]netip.Addr{peerVpn})
	assert.Contains(t, cached.CopyAddrs(nil), nodirectAP, "lighthouse must store nodirect IP via serve_allow_list")
	var served []*V4AddrPort
	found, _, qerr := lh.queryAndPrepMessage(peerVpn, func(cc *cache) (int, error) {
		var m NebulaMeta
		m.Details = &NebulaMetaDetails{}
		lhh.coalesceAnswers(cert.Version2, cc, &m)
		served = m.Details.V4AddrPorts
		return 0, nil
	})
	require.NoError(t, qerr)
	require.True(t, found)
	require.Len(t, served, 1)
	assert.Equal(t, nodirectAP, protoV4AddrPortToNetAddrPort(served[0]), "lighthouse must serve nodirect IP to other peers like %s", otherPeer)

	// (b) + (c) Outbound IX handshake from this lighthouse to peerVpn must send ZERO
	// direct UDP packets to 77.234.200.2:4242 and immediately fall back to relayVpn.
	hm.StartHandshake(peerVpn, nil)
	hm.ix.handleOutbound(ixRetry{vpnAddr: peerVpn}, true)
	assert.Empty(t, conn.take(), "IX outbound handshake must filter remote_allow_list-blocked IP")
	assert.True(t, hm.hasPendingVpnAddr(relayVpn), "IX outbound handshake must immediately fall back to StartRelays")

	// Clean up IX pending handshake and verify KEM outbound broadcast also filters nodirectAP.
	hm.DeleteHostInfo(hm.QueryVpnAddr(peerVpn))
	hm.DeleteHostInfo(hm.QueryVpnAddr(relayVpn))

	ca, _, caKey, _ := cert_test.NewTestCaCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, time.Time{}, time.Time{}, nil, nil, nil)
	kemCert, _, kemKeyPEM, _ := cert_test.NewTestCert(cert.Version2, cert.Curve_Ed25519_MLKEM768_MLDSA65, ca, caKey, "lh", time.Time{}, time.Time{}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, nil, nil)
	kemKey, _, kemCurve, err := cert.UnmarshalPrivateKeyFromPEM(kemKeyPEM)
	require.NoError(t, err)
	kemCS, err := newCertState(cert.Version2, nil, kemCert, false, kemCurve, kemKey, "aes")
	require.NoError(t, err)
	hm.f.pki.cs.Store(kemCS)

	hm.StartHandshake(peerVpn, nil)
	hm.kem.trigger(peerVpn)
	assert.Empty(t, conn.take(), "KEM outbound handshake must filter remote_allow_list-blocked IP")
	assert.True(t, hm.hasPendingVpnAddr(relayVpn), "KEM outbound handshake must immediately fall back to StartRelays")

	// Punchy on this lighthouse must also never send direct UDP to nodirectAP.
	punchConn := &recordingConn{}
	p := NewPunchyFromConfig(hm.l, c, punchConn)
	p.Start(t.Context(), nil, hm.mainHostMap, lh)
	assert.Equal(t, 0, p.PunchPublicRemotes(cached), "PunchPublicRemotes must not punch nodirect IP")
	punchConn.mu.Lock()
	assert.Empty(t, punchConn.writes)
	punchConn.mu.Unlock()
}

// Regression test for P1: when relay.use_map appends a detour at hh.counter >= 3
// (mutating hh.lastRelays), a lighthouseTriggered wake with unchanged remotes and
// base relays must return early without sending duplicate packets or bumping hh.counter.
func TestIXHandleOutbound_UseMapDetourDoesNotCauseTriggerStorm(t *testing.T) {
	hm, conn := newFragTestManager(t)
	hm.mainHostMap.preferredRanges.Store(&[]netip.Prefix{})

	c := config.NewC(hm.l)
	require.NoError(t, c.LoadString(`
relay:
  use_relays: true
  use_map: true
`))
	rm := NewRelayManager(t.Context(), hm.l, hm.mainHostMap, c)
	hm.f.relayManager = rm
	hm.f.lightHouse = hm.lightHouse
	hm.f.myVpnAddrsTable = hm.f.pki.getCertState().myVpnAddrsTable

	peerVpn := netip.MustParseAddr("10.0.0.20")
	baseRelay := netip.MustParseAddr("10.0.0.10")
	detourRelay := netip.MustParseAddr("10.0.0.11")
	remoteAP := netip.MustParseAddrPort("198.51.100.20:4242")

	// Seed peer's remote list with one direct addr and one base relay, and seed a map detour.
	rl := hm.lightHouse.QueryCache([]netip.Addr{peerVpn})
	rl.unlockedSetV4(peerVpn, peerVpn, []*V4AddrPort{netAddrToProtoV4AddrPort(remoteAP.Addr(), remoteAP.Port())}, func(netip.Addr, *V4AddrPort) bool { return true })
	rl.unlockedSetRelay(peerVpn, []netip.Addr{baseRelay})
	hm.lightHouse.detours.Store(&detourSnap{
		at: time.Now(),
		by: map[netip.Addr][]detour{
			peerVpn: {{Relay: detourRelay, CostUs: 5000}},
		},
	})

	hm.StartHandshake(peerVpn, nil)
	hh := hm.ix.queryVpnIp(peerVpn)
	require.NotNil(t, hh)

	// Run 3 normal retry ticks so hh.counter reaches 3 and addMapRelays appends detourRelay to hh.lastRelays.
	for attempt := int64(1); attempt <= 3; attempt++ {
		hm.ix.handleOutbound(ixRetry{vpnAddr: peerVpn, attempt: hh.attempt}, false)
		assert.Equal(t, attempt, hh.counter)
		assert.NotEmpty(t, conn.take())
	}
	assert.Contains(t, hh.lastRelays, detourRelay, "use_map should have appended detourRelay at counter 3")
	assert.Equal(t, []netip.Addr{baseRelay}, hh.lastBaseRelays, "lastBaseRelays tracks non-detour relays")

	// Now simulate repeated lighthouseTriggered wakes with unchanged remotes & base relays.
	for range 3 {
		hm.ix.handleOutbound(ixRetry{vpnAddr: peerVpn}, true)
		assert.Equal(t, int64(3), hh.counter, "unchanged lighthouse trigger must not burn hh.counter")
		assert.Empty(t, conn.take(), "unchanged lighthouse trigger must not send duplicate packets")
	}
}
