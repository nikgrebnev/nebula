package nebula

import (
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/header"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_NewHandshakeManagerVpnIp(t *testing.T) {
	l := test.NewLogger()
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	ip := netip.MustParseAddr("172.1.1.2")

	preferredRanges := []netip.Prefix{localrange}
	mainHM := newHostMap(l)
	mainHM.preferredRanges.Store(&preferredRanges)

	lh := newTestLighthouse()

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	blah := NewHandshakeManager(l, mainHM, lh, &udp.NoopConn{}, defaultHandshakeConfig)
	blah.f = &Interface{handshakeManager: blah, pki: &PKI{}, l: l}
	blah.f.pki.cs.Store(cs)

	now := time.Now()
	blah.NextOutboundHandshakeTimerTick(now)

	i := blah.StartHandshake(ip, nil)
	i2 := blah.StartHandshake(ip, nil)
	assert.Same(t, i, i2)

	i.remotes = NewRemoteList([]netip.Addr{}, nil)

	// Adding something to pending should not affect the main hostmap
	assert.Empty(t, mainHM.Hosts)

	// Confirm they are in the pending index list
	assert.Contains(t, blah.vpnIps, ip)

	// Jump ahead `HandshakeRetries` ticks, offset by one to get the sleep logic right
	for i := 1; i <= DefaultHandshakeRetries+1; i++ {
		now = now.Add(time.Duration(i) * DefaultHandshakeTryInterval)
		blah.NextOutboundHandshakeTimerTick(now)
	}

	// Confirm they are still in the pending index list
	assert.Contains(t, blah.vpnIps, ip)

	// Tick 1 more time, a minute will certainly flush it out
	blah.NextOutboundHandshakeTimerTick(now.Add(time.Minute))

	// Confirm they have been removed
	assert.NotContains(t, blah.vpnIps, ip)
}

func testCountTimerWheelEntries(tw *LockingTimerWheel[netip.Addr]) (c int) {
	for _, i := range tw.t.wheel {
		n := i.Head
		for n != nil {
			c++
			n = n.Next
		}
	}
	return c
}

type mockEncWriter struct {
}

func (mw *mockEncWriter) SendMessageToVpnAddr(_ header.MessageType, _ header.MessageSubType, _ netip.Addr, _, _, _ []byte) {
	return
}

func (mw *mockEncWriter) SendVia(via *HostInfo, relay *Relay, ad, nb, out []byte, nocopy bool, q int) {
	return
}

func (mw *mockEncWriter) SendMessageToHostInfo(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _, _, _ []byte) {
	return
}

func (mw *mockEncWriter) Handshake(_ netip.Addr) {}

func (mw *mockEncWriter) GetHostInfo(_ netip.Addr) *HostInfo {
	return nil
}

func (mw *mockEncWriter) GetCertState() *CertState {
	return &CertState{initiatingVersion: cert.Version2}
}

func (mw *mockEncWriter) SendMessageToRemote(_ header.MessageType, _ header.MessageSubType, _ *HostInfo, _ netip.AddrPort, _ uint8, _, _, _ []byte) {
}

func TestValidatePeerCert(t *testing.T) {
	l := test.NewLogger()

	myNetwork := netip.MustParsePrefix("10.0.0.1/24")
	myAddrTable := new(bart.Lite)
	myAddrTable.Insert(netip.PrefixFrom(myNetwork.Addr(), myNetwork.Addr().BitLen()))
	myNetTable := new(bart.Lite)
	myNetTable.Insert(myNetwork.Masked())

	newHM := func() *HandshakeManager {
		hm := NewHandshakeManager(l, newHostMap(l), newTestLighthouse(), &udp.NoopConn{}, defaultHandshakeConfig)
		hm.f = &Interface{
			handshakeManager:   hm,
			pki:                &PKI{},
			l:                  l,
			myVpnAddrsTable:    myAddrTable,
			myVpnNetworksTable: myNetTable,
			lightHouse:         hm.lightHouse,
		}
		return hm
	}

	cached := func(networks ...netip.Prefix) *cert.CachedCertificate {
		return &cert.CachedCertificate{
			Certificate: &dummyCert{name: "peer", networks: networks},
		}
	}

	via := ViaSender{
		UdpAddr:   netip.MustParseAddrPort("198.51.100.7:4242"),
		IsRelayed: true, // skip the remote allow list (covered separately)
	}

	t.Run("addr inside our networks sets anyVpnAddrsInCommon", func(t *testing.T) {
		hm := newHM()
		// 10.0.0.2 falls inside our 10.0.0.0/24
		addrs, common, ok := hm.validatePeerCert(via, cached(netip.MustParsePrefix("10.0.0.2/24")))
		assert.True(t, ok)
		assert.True(t, common)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.2")}, addrs)
	})

	t.Run("addr outside our networks leaves anyVpnAddrsInCommon false", func(t *testing.T) {
		hm := newHM()
		addrs, common, ok := hm.validatePeerCert(via, cached(netip.MustParsePrefix("192.168.1.5/24")))
		assert.True(t, ok)
		assert.False(t, common)
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.168.1.5")}, addrs)
	})

	t.Run("any matching network is enough", func(t *testing.T) {
		hm := newHM()
		addrs, common, ok := hm.validatePeerCert(via, cached(
			netip.MustParsePrefix("192.168.1.5/24"),
			netip.MustParsePrefix("10.0.0.42/24"),
		))
		assert.True(t, ok)
		assert.True(t, common)
		assert.Len(t, addrs, 2)
	})

	t.Run("self-handshake is rejected", func(t *testing.T) {
		hm := newHM()
		// 10.0.0.1 is in myVpnAddrsTable
		addrs, common, ok := hm.validatePeerCert(via, cached(netip.MustParsePrefix("10.0.0.1/24")))
		assert.False(t, ok)
		assert.False(t, common)
		assert.Nil(t, addrs)
	})

	t.Run("cert with no networks is rejected", func(t *testing.T) {
		hm := newHM()
		addrs, common, ok := hm.validatePeerCert(via, cached())
		assert.False(t, ok)
		assert.False(t, common)
		assert.Nil(t, addrs)
	})
}

func TestHandleIncomingDispatch(t *testing.T) {
	l := test.NewLogger()

	newHM := func() *HandshakeManager {
		hm := NewHandshakeManager(l, newHostMap(l), newTestLighthouse(), &udp.NoopConn{}, defaultHandshakeConfig)
		hm.f = &Interface{
			handshakeManager: hm,
			pki:              &PKI{},
			l:                l,
		}
		return hm
	}

	via := ViaSender{
		UdpAddr:   netip.MustParseAddrPort("198.51.100.7:4242"),
		IsRelayed: true, // bypass remote allow list
	}

	// A packet body of zero length is fine for these tests: dispatch is
	// gated on header fields, and we assert that we never reach noise/cert
	// processing for any of the malformed shapes here.
	pkt := make([]byte, header.Len)

	t.Run("unsupported subtype dropped", func(t *testing.T) {
		hm := newHM()
		h := &header.H{Type: header.Handshake, Subtype: header.MessageSubType(99), MessageCounter: 1}
		hm.HandleIncoming(via, pkt, h)
		assert.Empty(t, hm.indexes, "no pending handshake should be created")
	})

	t.Run("stage-1 with non-zero RemoteIndex dropped", func(t *testing.T) {
		hm := newHM()
		h := &header.H{
			Type:           header.Handshake,
			Subtype:        header.HandshakeIXPSK0,
			RemoteIndex:    0xdeadbeef,
			MessageCounter: 1,
		}
		hm.HandleIncoming(via, pkt, h)
		assert.Empty(t, hm.indexes, "spoofed stage-1 must not create a pending machine")
	})

	t.Run("continuation with no matching pending index dropped", func(t *testing.T) {
		hm := newHM()
		h := &header.H{
			Type:           header.Handshake,
			Subtype:        header.HandshakeIXPSK0,
			RemoteIndex:    0xcafef00d,
			MessageCounter: 2,
		}
		hm.HandleIncoming(via, pkt, h)
		assert.Empty(t, hm.indexes, "orphan stage-2 must not create state")
	})
}

// writeRecConn is a udp.Conn that records the address of every WriteTo and
// can be told to fail. The embedded nil interface panics on anything else.
type writeRecConn struct {
	udp.Conn
	fail error
	to   []netip.AddrPort
	data [][]byte
}

func (c *writeRecConn) WriteTo(b []byte, addr netip.AddrPort) error {
	if c.fail != nil {
		return c.fail
	}
	c.to = append(c.to, addr)
	c.data = append(c.data, append([]byte(nil), b...))
	return nil
}

// remotesOf is a remote list holding exactly addrs. Each address is learned
// under an owner of its own: one owner keeps a single learned address.
func remotesOf(t *testing.T, addrs ...netip.AddrPort) *RemoteList {
	t.Helper()
	r := NewRemoteList([]netip.Addr{netip.MustParseAddr("172.1.1.2")}, nil)
	for i, a := range addrs {
		r.LearnRemote(netip.AddrFrom4([4]byte{172, 1, 1, byte(2 + i)}), a)
	}
	require.ElementsMatch(t, addrs, r.CopyAddrs(nil))
	return r
}

func TestSendStage0AllUplinks(t *testing.T) {
	a := netip.MustParseAddrPort("1.0.0.1:4242")
	b := netip.MustParseAddrPort("1.0.0.2:4242")
	broken := errors.New("network is unreachable")

	tests := []struct {
		name       string
		remotes    []netip.AddrPort
		fail0      error
		fail1      error
		wantSent   int
		wantWrites [2]int
		wantErrors int
	}{
		{"both uplinks take both addresses", []netip.AddrPort{a, b}, nil, nil, 2, [2]int{2, 2}, 0},
		{"one uplink down, addresses still sent", []netip.AddrPort{a, b}, broken, nil, 2, [2]int{0, 2}, 0},
		{"both uplinks down, one address", []netip.AddrPort{a}, broken, broken, 0, [2]int{0, 0}, 1},
		{"both uplinks down, two addresses", []netip.AddrPort{a, b}, broken, broken, 0, [2]int{0, 0}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, h := newCapturingPunchyLogger(t)
			c0 := &writeRecConn{fail: tt.fail0}
			c1 := &writeRecConn{fail: tt.fail1}
			hm := NewHandshakeManager(l, testHostMapNoRanges(l), newTestLighthouse(), c0, defaultHandshakeConfig)
			hm.SetUplinkConns([]udp.Conn{c0, c1})
			hi := &HostInfo{remotes: remotesOf(t, tt.remotes...)}

			sent := hm.sendStage0All(hi, []byte("stage0"), header.HandshakeIXPSK0, true, m{})

			assert.Len(t, sent, tt.wantSent)
			assert.Len(t, c0.to, tt.wantWrites[0])
			assert.Len(t, c1.to, tt.wantWrites[1])
			errs := 0
			for _, e := range h.entries {
				if e.Level == slog.LevelError {
					errs++
				}
			}
			// One Error per address no uplink took, never one per socket.
			assert.Equal(t, tt.wantErrors, errs)
		})
	}
}

func TestSendStage0WithoutUplinks(t *testing.T) {
	l := test.NewLogger()
	c0 := &writeRecConn{}
	hm := NewHandshakeManager(l, testHostMapNoRanges(l), newTestLighthouse(), c0, defaultHandshakeConfig)
	a := netip.MustParseAddrPort("1.0.0.1:4242")

	ok, err := hm.sendStage0([]byte("stage0"), a, header.HandshakeIXPSK0)
	require.True(t, ok)
	require.NoError(t, err)
	assert.Equal(t, []netip.AddrPort{a}, c0.to, "outside alone, as before uplinks")
}

// testHostMapNoRanges is a host map with an empty preferred range list set,
// which newHostMap leaves nil and GetPreferredRanges dereferences.
func testHostMapNoRanges(l *slog.Logger) *HostMap {
	hm := newHostMap(l)
	hm.preferredRanges.Store(&[]netip.Prefix{})
	return hm
}

// A pending handshake has to follow the lighthouse's remote list for its peer. The lighthouse drops that
// list when a tunnel to the peer closes, and what it learns afterwards goes to a new list; a handshake that
// stayed on the old one sent to no address at all until it timed out (the flake of
// TestRelayOverAStaleTerminalRelay: me had a pending handshake to the relay when the test closed their tunnel).
func TestHandshakeManagerRefreshRemotes(t *testing.T) {
	l := test.NewLogger()
	ip := netip.MustParseAddr("172.1.1.2")
	addr := netip.MustParseAddrPort("192.0.2.7:4242")

	lh := newTestLighthouse()
	// shouldAdd stays nil: the test lighthouse has no remote allow list to ask
	lh.addrMap[ip] = NewRemoteList([]netip.Addr{ip}, nil)
	hm := NewHandshakeManager(l, newHostMap(l), lh, &udp.NoopConn{}, defaultHandshakeConfig)
	hostinfo := &HostInfo{vpnAddrs: []netip.Addr{ip}}

	// the first call is how a pending hostinfo gets its list, later ones keep it while the lighthouse does
	hm.refreshRemotes(hostinfo, ip)
	first := hostinfo.remotes
	assert.Same(t, lh.addrMap[ip], first)
	hm.refreshRemotes(hostinfo, ip)
	assert.Same(t, first, hostinfo.remotes)

	// a tunnel to the peer closes: the lighthouse forgets the list
	lh.DeleteVpnAddrs([]netip.Addr{ip})
	assert.NotContains(t, lh.addrMap, ip)

	// and learns the peer's address again, into a new list
	lh.addrMap[ip] = NewRemoteList([]netip.Addr{ip}, nil)
	lh.addrMap[ip].Lock()
	lh.addrMap[ip].unlockedPrependV4(ip, netAddrToProtoV4AddrPort(addr.Addr(), addr.Port()))
	lh.addrMap[ip].Unlock()
	assert.Empty(t, first.CopyAddrs(nil), "the old list knows nothing of it")

	hm.refreshRemotes(hostinfo, ip)
	assert.Same(t, lh.addrMap[ip], hostinfo.remotes)
	assert.Equal(t, []netip.AddrPort{addr}, hostinfo.remotes.CopyAddrs(nil))
}
