package nebula

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_RelayDirectBackoff(t *testing.T) {
	base := 3 * time.Minute
	assert.Equal(t, 3*time.Minute, relayDirectBackoff(base, 0))
	assert.Equal(t, 6*time.Minute, relayDirectBackoff(base, 1))
	assert.Equal(t, 15*time.Minute, relayDirectBackoff(base, 2))
	assert.Equal(t, 30*time.Minute, relayDirectBackoff(base, 3))
	assert.Equal(t, 30*time.Minute, relayDirectBackoff(base, 9))
	// Large base caps at maxRelayDirectRetryBackoff.
	assert.Equal(t, 30*time.Minute, relayDirectBackoff(20*time.Minute, 1))
}

func Test_HasPublicRemote(t *testing.T) {
	peer := netip.MustParseAddr("10.0.0.35")
	owner := netip.MustParseAddr("10.0.0.1")
	allowAll := func(netip.Addr, *V4AddrPort) bool { return true }
	hi := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	assert.False(t, hasPublicRemote(hi))

	// Private-only remotes (e.g. peers whose public IPs are filtered out by
	// remote_allow_list) must return false.
	rl := NewRemoteList([]netip.Addr{peer}, nil)
	rl.unlockedSetV4(owner, peer, []*V4AddrPort{
		newIp4AndPortFromString("192.168.1.5:4242"),
	}, allowAll)
	hi.SetRemotes(rl)
	assert.False(t, hasPublicRemote(hi), "private LAN remote must not count as public")

	// Adding a public underlay address enables direct recovery.
	rl.unlockedSetV4(owner, peer, []*V4AddrPort{
		newIp4AndPortFromString("192.168.1.5:4242"),
		newIp4AndPortFromString("198.51.100.43:4242"),
	}, allowAll)
	assert.True(t, hasPublicRemote(hi), "public remote must be detected")
}

func Test_CarryPathPreference_RelayDirectState(t *testing.T) {
	relay := netip.MustParseAddr("10.0.0.1")
	peer := netip.MustParseAddr("10.0.0.35")
	t0 := time.Now().Add(-5 * time.Minute)

	prev := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	prev.pinRelay(relay)
	prev.relayDirectTries = 2
	prev.relayDirectLastAt = t0

	// Still relay-only: backoff state and pin are preserved.
	stillRelay := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	carryPathPreference(prev, stillRelay)
	assert.Equal(t, uint8(2), stillRelay.relayDirectTries)
	assert.Equal(t, t0, stillRelay.relayDirectLastAt)
	assert.Equal(t, relay, stillRelay.PinnedRelay())

	// Recovered direct: backoff state resets and relay-only pin is cleared so
	// the freshly established direct path is used immediately.
	recovered := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	recovered.SetRemotes(NewRemoteList([]netip.Addr{peer}, nil))
	recovered.SetRemote(netip.MustParseAddrPort("198.51.100.43:4242"))
	carryPathPreference(prev, recovered)
	assert.Equal(t, uint8(0), recovered.relayDirectTries)
	assert.True(t, recovered.relayDirectLastAt.IsZero())
	assert.False(t, recovered.PinnedRelay().IsValid())

	// When prev already had a direct remote and explicitly pinned a relay,
	// carrying to a new direct tunnel preserves the measured relay pin.
	prevWithDirect := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	prevWithDirect.SetRemotes(NewRemoteList([]netip.Addr{peer}, nil))
	prevWithDirect.SetRemote(netip.MustParseAddrPort("198.51.100.43:4242"))
	prevWithDirect.pinRelay(relay)
	nextWithDirect := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	nextWithDirect.SetRemotes(NewRemoteList([]netip.Addr{peer}, nil))
	nextWithDirect.SetRemote(netip.MustParseAddrPort("198.51.100.43:4242"))
	carryPathPreference(prevWithDirect, nextWithDirect)
	assert.Equal(t, relay, nextWithDirect.PinnedRelay())
}

func Test_MaybeRetryDirectForRelayOnly(t *testing.T) {
	l := test.NewLogger()
	myIP := netip.MustParseAddr("10.0.0.10")
	peerIP := netip.MustParseAddr("10.0.0.35")
	relayIP := netip.MustParseAddr("10.0.0.1")
	ownerIP := netip.MustParseAddr("10.0.0.1")
	allowAll := func(netip.Addr, *V4AddrPort) bool { return true }

	hm := newHostMap(l)
	lh := newTestLighthouse()
	hsm := NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	f := &Interface{
		l:                l,
		myVpnAddrs:       []netip.Addr{myIP},
		hostMap:          hm,
		lightHouse:       lh,
		handshakeManager: hsm,
	}
	cm := &connectionManager{l: l, intf: f, hostMap: hm}
	cm.relayDirectRetryInterval.Store(int64(3 * time.Minute))

	now := time.Now()
	mkHost := func(addr netip.Addr, hasPub, hasDirect bool) *HostInfo {
		hi := &HostInfo{
			vpnAddrs:      []netip.Addr{addr},
			pathCheckedAt: now.Add(-4 * time.Minute),
			relayState: RelayState{
				relays:         []netip.Addr{relayIP},
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		rl := NewRemoteList([]netip.Addr{addr}, nil)
		if hasPub {
			rl.unlockedSetV4(ownerIP, addr, []*V4AddrPort{
				newIp4AndPortFromString("198.51.100.43:4242"),
			}, allowAll)
		} else {
			rl.unlockedSetV4(ownerIP, addr, []*V4AddrPort{
				newIp4AndPortFromString("192.168.1.5:4242"),
			}, allowAll)
		}
		hi.SetRemotes(rl)
		if hasDirect {
			hi.SetRemote(netip.MustParseAddrPort("198.51.100.43:4242"))
		}
		return hi
	}

	// 1. Tunnel with direct remote is never touched.
	directHi := mkHost(peerIP, true, true)
	cm.maybeRetryDirectForRelayOnly(directHi, nil, nil, now)
	assert.Equal(t, uint8(0), directHi.relayDirectTries)

	// 2. Relay-only tunnel with private-only remotes queries lighthouse without
	//    starting a handshake, then immediately starts a directOnly handshake
	//    once the lighthouse cache receives a permitted public address.
	blindPeer := netip.MustParseAddr("10.0.0.40")
	blindHi := mkHost(blindPeer, false, false)
	cm.maybeRetryDirectForRelayOnly(blindHi, nil, nil, now)
	assert.Equal(t, uint8(1), blindHi.relayDirectTries)
	assert.True(t, blindHi.relayDirectPendingQuery)
	assert.False(t, hsm.hasPendingVpnAddr(blindPeer), "must not handshake before public IP arrives")
	assert.Equal(t, blindPeer, <-lh.queryChan)

	cached := lh.QueryCache([]netip.Addr{blindPeer})
	cached.unlockedSetV4(ownerIP, blindPeer, []*V4AddrPort{
		newIp4AndPortFromString("203.0.113.20:4242"),
	}, allowAll)
	cm.maybeRetryDirectForRelayOnly(blindHi, nil, nil, now.Add(5*time.Second))
	assert.Equal(t, uint8(1), blindHi.relayDirectTries)
	assert.False(t, blindHi.relayDirectPendingQuery)
	hh := hsm.ix.queryVpnIp(blindPeer)
	require.NotNil(t, hh, "must immediately re-handshake once lighthouse reply supplies public IP")
	assert.True(t, hh.directOnly.Load(), "relay-to-direct recovery handshake must run directOnly")

	// 3. Disabled interval (0) or explicit pathRecheckInterval skips recovery.
	cm.relayDirectRetryInterval.Store(0)
	disabledHi := mkHost(peerIP, true, false)
	cm.maybeRetryDirectForRelayOnly(disabledHi, nil, nil, now)
	assert.Equal(t, uint8(0), disabledHi.relayDirectTries)
	cm.relayDirectRetryInterval.Store(int64(3 * time.Minute))

	cm.pathRecheckInterval.Store(int64(5 * time.Minute))
	cm.maybeRetryDirectForRelayOnly(disabledHi, nil, nil, now)
	assert.Equal(t, uint8(0), disabledHi.relayDirectTries)
	cm.pathRecheckInterval.Store(0)

	// 4. Relay-only tunnel with public remote fires after base wait, then backs
	//    off to 2x (6m) before the next attempt.
	lh.QueryCache([]netip.Addr{peerIP}).unlockedSetV4(ownerIP, peerIP, []*V4AddrPort{
		newIp4AndPortFromString("198.51.100.43:4242"),
	}, allowAll)
	relayHi := mkHost(peerIP, true, false)
	cm.maybeRetryDirectForRelayOnly(relayHi, nil, nil, now)
	assert.Equal(t, uint8(1), relayHi.relayDirectTries)
	assert.Equal(t, now, relayHi.relayDirectLastAt)

	// 4m later (< 6m backoff) must not fire again.
	cm.maybeRetryDirectForRelayOnly(relayHi, nil, nil, now.Add(4*time.Minute))
	assert.Equal(t, uint8(1), relayHi.relayDirectTries)

	// 6m later while attempt 1's handshake is still pending must not fire again.
	cm.maybeRetryDirectForRelayOnly(relayHi, nil, nil, now.Add(6*time.Minute))
	assert.Equal(t, uint8(1), relayHi.relayDirectTries)

	// Once attempt 1's handshake times out/clears, 6m later fires attempt 2.
	if pendingHH := hsm.ix.queryVpnIp(peerIP); pendingHH != nil {
		hsm.ix.deleteOutbound(pendingHH)
	}
	cm.maybeRetryDirectForRelayOnly(relayHi, nil, nil, now.Add(6*time.Minute))
	assert.Equal(t, uint8(2), relayHi.relayDirectTries)
}

func Test_HandleDirectPunchRequest(t *testing.T) {
	assert.True(t, isDirectPunchPayload(directPunchPayload))
	assert.False(t, isDirectPunchPayload([]byte("OTHER")))
	assert.False(t, isDirectPunchPayload(nil))

	l := test.NewLogger()
	lh := newTestLighthouse()
	peer := netip.MustParseAddr("10.0.0.21")
	owner := netip.MustParseAddr("10.0.0.1")
	allowAll := func(netip.Addr, *V4AddrPort) bool { return true }

	ctr := metrics.NewCounter()
	p := &Punchy{l: l, punchConn: &udp.NoopConn{}, metricPunchyTx: ctr}
	p.punch.Store(true)
	f := &Interface{l: l, lightHouse: lh, connectionManager: &connectionManager{punchy: p}}

	// Private-only peer queues QueryServer and never punches.
	privHi := &HostInfo{vpnAddrs: []netip.Addr{peer}}
	cached := lh.QueryCache([]netip.Addr{peer})
	cached.unlockedSetV4(owner, peer, []*V4AddrPort{
		newIp4AndPortFromString("192.168.1.242:4242"),
	}, allowAll)
	t0 := time.Now()
	f.handleDirectPunchRequest(privHi, t0)
	assert.Equal(t, int64(0), ctr.Count())
	assert.Equal(t, peer, <-lh.queryChan)

	// Public remote gets punched after cooldown, and is rate-limited within 5s.
	cached.unlockedSetV4(owner, peer, []*V4AddrPort{
		newIp4AndPortFromString("192.168.1.242:4242"),
		newIp4AndPortFromString("198.51.100.89:4242"),
	}, allowAll)
	f.handleDirectPunchRequest(privHi, t0.Add(2*time.Second))
	assert.Equal(t, int64(0), ctr.Count(), "must honor 5s cooldown")

	f.handleDirectPunchRequest(privHi, t0.Add(6*time.Second))
	assert.Equal(t, int64(1), ctr.Count(), "must punch permitted public remote")
}

func Test_RelayDirectRetryIntervalConfigReload(t *testing.T) {
	l := test.NewLogger()
	c := config.NewC(l)
	require.NoError(t, c.LoadString("timers:\n  path_probe_interval: 30s\n"))
	cm, err := newConnectionManagerFromConfig(l, c, newHostMap(l), nil)
	require.NoError(t, err)
	assert.Equal(t, int64(defaultRelayDirectRetryInterval), cm.relayDirectRetryInterval.Load())

	// Explicit 0s disables automatic relay-only direct recovery.
	res := c.ReloadConfigString("timers:\n  path_probe_interval: 30s\n  relay_direct_retry_interval: 0s\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(0), cm.relayDirectRetryInterval.Load())

	// Explicit custom duration takes effect on HUP reload.
	res = c.ReloadConfigString("timers:\n  path_probe_interval: 30s\n  relay_direct_retry_interval: 5m\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(5*time.Minute), cm.relayDirectRetryInterval.Load())
}

func Test_MaybeRetryDirectForRelayOnly_PendingHandshakeNotClobbered(t *testing.T) {
	l := test.NewLogger()
	myIP := netip.MustParseAddr("10.0.0.10")
	peerIP := netip.MustParseAddr("10.0.0.35")
	relayIP := netip.MustParseAddr("10.0.0.1")
	ownerIP := netip.MustParseAddr("10.0.0.1")
	allowAll := func(netip.Addr, *V4AddrPort) bool { return true }

	hm := newHostMap(l)
	lh := newTestLighthouse()
	hsm := NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	f := &Interface{
		l:                l,
		myVpnAddrs:       []netip.Addr{myIP},
		hostMap:          hm,
		lightHouse:       lh,
		handshakeManager: hsm,
	}
	cm := &connectionManager{l: l, intf: f, hostMap: hm}
	cm.relayDirectRetryInterval.Store(int64(3 * time.Minute))

	now := time.Now()
	relayHi := &HostInfo{
		vpnAddrs:      []netip.Addr{peerIP},
		pathCheckedAt: now.Add(-4 * time.Minute),
		relayState: RelayState{
			relays:         []netip.Addr{relayIP},
			relayForByAddr: map[netip.Addr]*Relay{},
			relayForByIdx:  map[uint32]*Relay{},
		},
	}
	rl := NewRemoteList([]netip.Addr{peerIP}, nil)
	rl.unlockedSetV4(ownerIP, peerIP, []*V4AddrPort{
		newIp4AndPortFromString("198.51.100.43:4242"),
	}, allowAll)
	relayHi.SetRemotes(rl)

	// Start a normal (non-directOnly) IX handshake first.
	normalHI := hsm.StartHandshake(peerIP, nil)
	hh := hsm.ix.queryVpnIp(peerIP)
	require.NotNil(t, hh)
	require.False(t, hh.directOnly.Load())

	// A direct-recovery tick while a normal handshake is pending must return
	// early without bumping tries or flipping directOnly onto the normal attempt.
	cm.maybeRetryDirectForRelayOnly(relayHi, nil, nil, now)
	assert.Equal(t, uint8(0), relayHi.relayDirectTries)
	assert.True(t, relayHi.relayDirectLastAt.IsZero())
	assert.Same(t, hh, hsm.ix.queryVpnIp(peerIP))
	assert.False(t, hh.directOnly.Load(), "pending normal IX handshake must not become directOnly")

	// startHandshakeIfNew must also refuse to mutate an already-pending IX handshake.
	gotHI := hsm.startHandshakeIfNew(peerIP, func(cbHH *HandshakeHostInfo) {
		cbHH.directOnly.Store(true)
	})
	assert.Same(t, normalHI, gotHI)
	assert.False(t, hh.directOnly.Load(), "startHandshakeIfNew must not invoke callback on existing IX handshake")

	// Verify the same guard on KEM outbound handshakes.
	ca, _, initCS := newHybridPeers(t)
	kemHM, _ := newHybridTestManager(t, ca, initCS)
	kemNormalHI := kemHM.StartHandshake(peerIP, nil)
	hs := kemHM.kem.initiator(peerIP)
	require.NotNil(t, hs)
	require.False(t, hs.directOnly.Load())

	gotKemHI := kemHM.startHandshakeIfNew(peerIP, func(cbHH *HandshakeHostInfo) {
		cbHH.directOnly.Store(true)
	})
	assert.Same(t, kemNormalHI, gotKemHI)
	assert.False(t, hs.directOnly.Load(), "startHandshakeIfNew must not invoke callback on existing KEM handshake")
}

func Test_DirectOnly_ConcurrentAccess(t *testing.T) {
	l := test.NewLogger()
	myIP := netip.MustParseAddr("10.0.0.10")
	peerIP := netip.MustParseAddr("10.0.0.35")
	relayIP := netip.MustParseAddr("10.0.0.1")
	ownerIP := netip.MustParseAddr("10.0.0.1")
	allowAll := func(netip.Addr, *V4AddrPort) bool { return true }

	hm := newHostMap(l)
	lh := newTestLighthouse()
	hsm := NewHandshakeManager(l, hm, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	f := &Interface{
		l:                l,
		myVpnAddrs:       []netip.Addr{myIP},
		hostMap:          hm,
		lightHouse:       lh,
		handshakeManager: hsm,
	}
	hsm.f = f
	cm := &connectionManager{l: l, intf: f, hostMap: hm}
	cm.relayDirectRetryInterval.Store(int64(3 * time.Minute))

	// Exercise concurrent directOnly.Store(true) via StartHandshake callbacks
	// against directOnly.Load() in ix.relayEstablished and maybeRetryDirectForRelayOnly.
	hsm.StartHandshake(peerIP, nil)
	hh := hsm.ix.queryVpnIp(peerIP)
	require.NotNil(t, hh)
	hh.Lock()
	hh.stage0 = []byte("stage0")
	hh.Unlock()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				hsm.StartHandshake(peerIP, func(hh *HandshakeHostInfo) {
					hh.directOnly.Store(true)
				})
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				hsm.ix.relayEstablished(peerIP, relayIP, func([]byte) error { return nil })
			}
		}()
	}
	wg.Wait()

	// Exercise concurrent StartHandshake vs maybeRetryDirectForRelayOnly on fresh peers:
	// when StartHandshake starts a normal handshake before maybeRetryDirectForRelayOnly
	// runs, maybeRetryDirectForRelayOnly must never flip directOnly onto it.
	now := time.Now()
	for i := range 20 {
		addr := netip.AddrFrom4([4]byte{10, 0, 1, byte(i + 1)})
		relayHi := &HostInfo{
			vpnAddrs:      []netip.Addr{addr},
			pathCheckedAt: now.Add(-4 * time.Minute),
			relayState: RelayState{
				relays:         []netip.Addr{relayIP},
				relayForByAddr: map[netip.Addr]*Relay{},
				relayForByIdx:  map[uint32]*Relay{},
			},
		}
		rl := NewRemoteList([]netip.Addr{addr}, nil)
		rl.unlockedSetV4(ownerIP, addr, []*V4AddrPort{
			newIp4AndPortFromString("198.51.100.43:4242"),
		}, allowAll)
		relayHi.SetRemotes(rl)

		// Establish a normal handshake first, then race background recovery ticks against
		// relayEstablished / reads.
		hsm.StartHandshake(addr, nil)
		var peerWG sync.WaitGroup
		peerWG.Add(2)
		go func() {
			defer peerWG.Done()
			for range 20 {
				cm.maybeRetryDirectForRelayOnly(relayHi, nil, nil, now)
			}
		}()
		go func() {
			defer peerWG.Done()
			for range 20 {
				hsm.ix.relayEstablished(addr, relayIP, func([]byte) error { return nil })
			}
		}()
		peerWG.Wait()

		hh := hsm.ix.queryVpnIp(addr)
		require.NotNil(t, hh)
		assert.False(t, hh.directOnly.Load(), "normal pending handshake must remain non-directOnly")
	}
}
