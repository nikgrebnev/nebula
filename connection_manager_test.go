package nebula

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/rcrowley/go-metrics"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay/overlaytest"
	"github.com/slackhq/nebula/test"
	"github.com/slackhq/nebula/udp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestLighthouse() *LightHouse {
	lh := &LightHouse{
		l:         test.NewLogger(),
		addrMap:   map[netip.Addr]*RemoteList{},
		queryChan: make(chan netip.Addr, 10),
		// Nothing drains queryChan here, so an 11th query is dropped.
		queryDropped: metrics.NilCounter{},
	}
	lighthouses := []netip.Addr{}
	staticList := map[netip.Addr]struct{}{}

	lh.localAddrsFn = func(*LocalAllowList) []netip.Addr { return nil }
	lh.lighthouses.Store(&lighthouses)
	lh.staticList.Store(&staticList)

	return lh
}

func Test_NewConnectionManagerTest(t *testing.T) {
	l := test.NewLogger()
	//_, tuncidr, _ := net.ParseCIDR("1.1.1.1/24")
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	vpnIp := netip.MustParseAddr("172.1.1.2")
	preferredRanges := []netip.Prefix{localrange}

	// Very incomplete mock objects
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&preferredRanges)

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	lh := newTestLighthouse()
	ifce := &Interface{
		hostMap:          hostMap,
		inside:           &overlaytest.NoopTun{},
		outside:          &udp.NoopConn{},
		firewall:         &Firewall{},
		lightHouse:       lh,
		pki:              &PKI{},
		handshakeManager: NewHandshakeManager(l, hostMap, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		l:                l,
	}
	ifce.pki.cs.Store(cs)

	// Create manager
	conf := config.NewC(test.NewLogger())
	punchy := NewPunchyFromConfig(test.NewLogger(), conf, nil)
	nc, err := newConnectionManagerFromConfig(test.NewLogger(), conf, hostMap, punchy)
	require.NoError(t, err)
	nc.intf = ifce
	p := []byte("")
	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)

	// Add an ip we have established a connection w/ to hostmap
	hostinfo := &HostInfo{
		vpnAddrs:      []netip.Addr{vpnIp},
		localIndexId:  1099,
		remoteIndexId: 9901,
	}
	hostinfo.ConnectionState = &ConnectionState{
		myCert: &dummyCert{version: cert.Version1},
	}
	nc.hostMap.unlockedAddHostInfo(hostinfo, ifce)

	// We saw traffic out to vpnIp
	nc.Out(hostinfo)
	nc.In(hostinfo)
	assert.False(t, hostinfo.isPendingDeletion())
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
	assert.True(t, hostinfo.sentSinceCheck())
	assert.True(t, (hostinfo.state.Load()&stateIn != 0))

	// Do a traffic check tick, should not be pending deletion but should not have any in/out packets recorded
	nc.doTrafficCheck(hostinfo.localIndexId, p, nb, out, time.Now())
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))

	// Do another traffic check tick, this host should be pending deletion now
	nc.Out(hostinfo)
	assert.True(t, hostinfo.sentSinceCheck())
	nc.doTrafficCheck(hostinfo.localIndexId, p, nb, out, time.Now())
	assert.True(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])

	// Do a final traffic check tick, the host should now be removed
	nc.doTrafficCheck(hostinfo.localIndexId, p, nb, out, time.Now())
	assert.NotContains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs)
	assert.NotContains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
}

func Test_NewConnectionManagerTest2(t *testing.T) {
	l := test.NewLogger()
	//_, tuncidr, _ := net.ParseCIDR("1.1.1.1/24")
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	vpnIp := netip.MustParseAddr("172.1.1.2")
	preferredRanges := []netip.Prefix{localrange}

	// Very incomplete mock objects
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&preferredRanges)

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	lh := newTestLighthouse()
	ifce := &Interface{
		hostMap:          hostMap,
		inside:           &overlaytest.NoopTun{},
		outside:          &udp.NoopConn{},
		firewall:         &Firewall{},
		lightHouse:       lh,
		pki:              &PKI{},
		handshakeManager: NewHandshakeManager(l, hostMap, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		l:                l,
	}
	ifce.pki.cs.Store(cs)

	// Create manager
	conf := config.NewC(test.NewLogger())
	punchy := NewPunchyFromConfig(test.NewLogger(), conf, nil)
	nc, err := newConnectionManagerFromConfig(test.NewLogger(), conf, hostMap, punchy)
	require.NoError(t, err)
	nc.intf = ifce
	p := []byte("")
	nb := make([]byte, 12, 12)
	out := make([]byte, mtu)

	// Add an ip we have established a connection w/ to hostmap
	hostinfo := &HostInfo{
		vpnAddrs:      []netip.Addr{vpnIp},
		localIndexId:  1099,
		remoteIndexId: 9901,
	}
	hostinfo.ConnectionState = &ConnectionState{
		myCert: &dummyCert{version: cert.Version1},
	}
	nc.hostMap.unlockedAddHostInfo(hostinfo, ifce)

	// We saw traffic out to vpnIp
	nc.Out(hostinfo)
	nc.In(hostinfo)
	assert.True(t, (hostinfo.state.Load()&stateIn != 0))
	assert.True(t, hostinfo.sentSinceCheck())
	assert.False(t, hostinfo.isPendingDeletion())
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)

	// Do a traffic check tick, should not be pending deletion but should not have any in/out packets recorded
	nc.doTrafficCheck(hostinfo.localIndexId, p, nb, out, time.Now())
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))

	// Do another traffic check tick, this host should be pending deletion now
	nc.Out(hostinfo)
	nc.doTrafficCheck(hostinfo.localIndexId, p, nb, out, time.Now())
	assert.True(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])

	// We saw traffic, should no longer be pending deletion
	nc.In(hostinfo)
	nc.doTrafficCheck(hostinfo.localIndexId, p, nb, out, time.Now())
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])
}

func Test_NewConnectionManager_CounterLimits(t *testing.T) {
	l := test.NewLogger()
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	vpnIp := netip.MustParseAddr("172.1.1.2")
	preferredRanges := []netip.Prefix{localrange}

	// Very incomplete mock objects
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&preferredRanges)

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	lh := newTestLighthouse()
	ifce := &Interface{
		hostMap:          hostMap,
		inside:           &overlaytest.NoopTun{},
		outside:          &udp.NoopConn{},
		firewall:         &Firewall{},
		lightHouse:       lh,
		pki:              &PKI{},
		myVpnAddrs:       []netip.Addr{netip.MustParseAddr("172.1.1.1")}, // sorts below vpnIp so shouldSwapPrimary can proceed
		handshakeManager: NewHandshakeManager(l, hostMap, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		l:                l,
	}
	ifce.pki.cs.Store(cs)

	conf := config.NewC(test.NewLogger())
	punchy := NewPunchyFromConfig(test.NewLogger(), conf, nil)
	nc, err := newConnectionManagerFromConfig(test.NewLogger(), conf, hostMap, punchy)
	require.NoError(t, err)
	nc.intf = ifce

	hostinfo := &HostInfo{
		vpnAddrs:      []netip.Addr{vpnIp},
		localIndexId:  1099,
		remoteIndexId: 9901,
	}
	hostinfo.ConnectionState = &ConnectionState{
		myCert: &dummyCert{version: cert.Version1},
	}
	nc.hostMap.unlockedAddHostInfo(hostinfo, ifce)

	// Below the rehandshake threshold, no handshake is started
	hostinfo.ConnectionState.messageCounter.Store(RehandshakeAfterMessages - 1)
	nc.tryRehandshake(hostinfo)
	assert.Nil(t, ifce.handshakeManager.QueryVpnAddr(vpnIp))

	// A tunnel on its current cert would normally swap to primary
	assert.True(t, nc.shouldSwapPrimary(hostinfo))

	// At the rehandshake threshold, a new handshake is started
	hostinfo.ConnectionState.messageCounter.Store(RehandshakeAfterMessages)
	nc.tryRehandshake(hostinfo)
	assert.NotNil(t, ifce.handshakeManager.QueryVpnAddr(vpnIp))

	// An exhausted tunnel being rolled must never swap back to primary onto its spent key
	assert.False(t, nc.shouldSwapPrimary(hostinfo))

	// Still below the reject limit, the tunnel stays up
	nc.In(hostinfo)
	decision, _, _ := nc.makeTrafficDecision(hostinfo.localIndexId, time.Now())
	assert.Equal(t, tryRehandshake, decision)

	// At the reject limit, the tunnel is deleted locally without a doomed CloseTunnel notify
	hostinfo.ConnectionState.messageCounter.Store(RejectAfterMessages)
	decision, _, _ = nc.makeTrafficDecision(hostinfo.localIndexId, time.Now())
	assert.Equal(t, deleteTunnel, decision)
}

func Test_NewConnectionManager_DisconnectInactive(t *testing.T) {
	l := test.NewLogger()
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	vpnAddrs := []netip.Addr{netip.MustParseAddr("172.1.1.2")}
	preferredRanges := []netip.Prefix{localrange}

	// Very incomplete mock objects
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&preferredRanges)

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	lh := newTestLighthouse()
	ifce := &Interface{
		hostMap:          hostMap,
		inside:           &overlaytest.NoopTun{},
		outside:          &udp.NoopConn{},
		firewall:         &Firewall{},
		lightHouse:       lh,
		pki:              &PKI{},
		handshakeManager: NewHandshakeManager(l, hostMap, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		l:                l,
	}
	ifce.pki.cs.Store(cs)

	// Create manager
	conf := config.NewC(test.NewLogger())
	conf.Settings["tunnels"] = map[string]any{
		"drop_inactive": true,
	}
	punchy := NewPunchyFromConfig(test.NewLogger(), conf, nil)
	nc, err := newConnectionManagerFromConfig(test.NewLogger(), conf, hostMap, punchy)
	require.NoError(t, err)
	assert.True(t, nc.dropInactive.Load())
	nc.intf = ifce

	// Add an ip we have established a connection w/ to hostmap
	hostinfo := &HostInfo{
		vpnAddrs:      vpnAddrs,
		localIndexId:  1099,
		remoteIndexId: 9901,
	}
	hostinfo.ConnectionState = &ConnectionState{
		myCert: &dummyCert{version: cert.Version1},
	}
	nc.hostMap.unlockedAddHostInfo(hostinfo, ifce)

	// Do a traffic check tick, in and out should be cleared but should not be pending deletion
	nc.Out(hostinfo)
	nc.In(hostinfo)
	assert.True(t, hostinfo.sentSinceCheck())
	assert.True(t, (hostinfo.state.Load()&stateIn != 0))

	now := time.Now()
	decision, _, _ := nc.makeTrafficDecision(hostinfo.localIndexId, now)
	assert.Equal(t, tryRehandshake, decision)
	assert.Equal(t, now, hostinfo.lastUsed)
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))

	decision, _, _ = nc.makeTrafficDecision(hostinfo.localIndexId, now.Add(time.Second*5))
	assert.Equal(t, doNothing, decision)
	assert.Equal(t, now, hostinfo.lastUsed)
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))

	// Do another traffic check tick, should still not be pending deletion
	decision, _, _ = nc.makeTrafficDecision(hostinfo.localIndexId, now.Add(time.Second*10))
	assert.Equal(t, doNothing, decision)
	assert.Equal(t, now, hostinfo.lastUsed)
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])

	// Finally advance beyond the inactivity timeout
	decision, _, _ = nc.makeTrafficDecision(hostinfo.localIndexId, now.Add(time.Minute*10))
	assert.Equal(t, closeTunnel, decision)
	assert.Equal(t, now, hostinfo.lastUsed)
	assert.False(t, hostinfo.isPendingDeletion())
	assert.False(t, hostinfo.sentSinceCheck())
	assert.False(t, (hostinfo.state.Load()&stateIn != 0))
	assert.Contains(t, nc.hostMap.Indexes, hostinfo.localIndexId)
	assert.Contains(t, nc.hostMap.Hosts, hostinfo.vpnAddrs[0])
}

// Check if we can disconnect the peer.
// Validate if the peer's certificate is invalid (expired, etc.)
// Disconnect only if disconnectInvalid: true is set.
func Test_NewConnectionManagerTest_DisconnectInvalid(t *testing.T) {
	now := time.Now()
	l := test.NewLogger()

	vpncidr := netip.MustParsePrefix("172.1.1.1/24")
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	vpnIp := netip.MustParseAddr("172.1.1.2")
	preferredRanges := []netip.Prefix{localrange}
	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&preferredRanges)

	// Generate keys for CA and peer's cert.
	pubCA, privCA, _ := ed25519.GenerateKey(rand.Reader)
	tbs := &cert.TBSCertificate{
		Version:   1,
		Name:      "ca",
		IsCA:      true,
		NotBefore: now,
		NotAfter:  now.Add(1 * time.Hour),
		PublicKey: pubCA,
	}

	caCert, err := tbs.Sign(nil, cert.Curve_CURVE25519, privCA)
	require.NoError(t, err)
	ncp := cert.NewCAPool()
	require.NoError(t, ncp.AddCA(caCert))

	pubCrt, _, _ := ed25519.GenerateKey(rand.Reader)
	tbs = &cert.TBSCertificate{
		Version:   1,
		Name:      "host",
		Networks:  []netip.Prefix{vpncidr},
		NotBefore: now,
		NotAfter:  now.Add(60 * time.Second),
		PublicKey: pubCrt,
	}
	peerCert, err := tbs.Sign(caCert, cert.Curve_CURVE25519, privCA)
	require.NoError(t, err)

	cachedPeerCert, err := ncp.VerifyCertificate(now.Add(time.Second), peerCert)

	cs := &CertState{
		privateKey:   []byte{},
		v1Cert:       &dummyCert{},
		v1Credential: nil,
	}

	lh := newTestLighthouse()
	ifce := &Interface{
		hostMap:          hostMap,
		inside:           &overlaytest.NoopTun{},
		outside:          &udp.NoopConn{},
		firewall:         &Firewall{},
		lightHouse:       lh,
		handshakeManager: NewHandshakeManager(l, hostMap, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		l:                l,
		pki:              &PKI{},
	}
	ifce.pki.cs.Store(cs)
	ifce.pki.caPool.Store(ncp)
	ifce.disconnectInvalid.Store(true)

	// Create manager
	conf := config.NewC(test.NewLogger())
	punchy := NewPunchyFromConfig(test.NewLogger(), conf, nil)
	nc, err := newConnectionManagerFromConfig(test.NewLogger(), conf, hostMap, punchy)
	require.NoError(t, err)
	nc.intf = ifce
	ifce.connectionManager = nc

	hostinfo := &HostInfo{
		vpnAddrs: []netip.Addr{vpnIp},
		ConnectionState: &ConnectionState{
			myCert:   &dummyCert{},
			peerCert: cachedPeerCert,
		},
	}
	nc.hostMap.unlockedAddHostInfo(hostinfo, ifce)

	// Move ahead 45s.
	// Check if to disconnect with invalid certificate.
	// Should be alive.
	nextTick := now.Add(45 * time.Second)
	invalid := nc.isInvalidCertificate(nextTick, hostinfo)
	assert.False(t, invalid)

	// Move ahead 61s.
	// Check if to disconnect with invalid certificate.
	// Should be disconnected.
	nextTick = now.Add(61 * time.Second)
	invalid = nc.isInvalidCertificate(nextTick, hostinfo)
	assert.True(t, invalid)
}

type dummyCert struct {
	version        cert.Version
	curve          cert.Curve
	groups         []string
	isCa           bool
	issuer         string
	name           string
	networks       []netip.Prefix
	notAfter       time.Time
	notBefore      time.Time
	publicKey      []byte
	signature      []byte
	unsafeNetworks []netip.Prefix
}

func (d *dummyCert) Version() cert.Version {
	return d.version
}

func (d *dummyCert) Curve() cert.Curve {
	return d.curve
}

func (d *dummyCert) Groups() []string {
	return d.groups
}

func (d *dummyCert) IsCA() bool {
	return d.isCa
}

func (d *dummyCert) Issuer() string {
	return d.issuer
}

func (d *dummyCert) Name() string {
	return d.name
}

func (d *dummyCert) Networks() []netip.Prefix {
	return d.networks
}

func (d *dummyCert) NotAfter() time.Time {
	return d.notAfter
}

func (d *dummyCert) NotBefore() time.Time {
	return d.notBefore
}

func (d *dummyCert) PublicKey() []byte {
	return d.publicKey
}

func (d *dummyCert) MarshalPublicKeyPEM() []byte {
	return cert.MarshalPublicKeyToPEM(d.curve, d.publicKey)
}

func (d *dummyCert) Signature() []byte {
	return d.signature
}

func (d *dummyCert) UnsafeNetworks() []netip.Prefix {
	return d.unsafeNetworks
}

func (d *dummyCert) MarshalForHandshakes() ([]byte, error) {
	return nil, nil
}

func (d *dummyCert) Sign(curve cert.Curve, key []byte) error {
	return nil
}

func (d *dummyCert) CheckSignature(key []byte) bool {
	return true
}

func (d *dummyCert) Expired(t time.Time) bool {
	return false
}

func (d *dummyCert) CheckRootConstraints(signer cert.Certificate) error {
	return nil
}

func (d *dummyCert) VerifyPrivateKey(curve cert.Curve, key []byte) error {
	return nil
}

func (d *dummyCert) String() string {
	return ""
}

func (d *dummyCert) Marshal() ([]byte, error) {
	return nil, nil
}

func (d *dummyCert) MarshalPEM() ([]byte, error) {
	return nil, nil
}

func (d *dummyCert) Fingerprint() (string, error) {
	return "", nil
}

func (d *dummyCert) MarshalJSON() ([]byte, error) {
	return nil, nil
}

func (d *dummyCert) Copy() cert.Certificate {
	return d
}

func Test_NewConnectionManager_RejectsNonPositiveTimers(t *testing.T) {
	l := test.NewLogger()
	for _, k := range []string{"connection_alive_interval", "pending_deletion_interval"} {
		for _, v := range []int{0, -1} {
			conf := config.NewC(l)
			conf.Settings["timers"] = map[string]any{k: v}
			_, err := newConnectionManagerFromConfig(l, conf, newHostMap(l), NewPunchyFromConfig(l, conf, nil))
			require.ErrorContains(t, err, k)
		}
	}
}

// Test_ConnectionManager_PathRecheck verifies that timers.rehandshake_interval
// triggers periodic re-handshakes for aged tunnels and that only the lower VPN
// address in a pair drives it.
func Test_ConnectionManager_PathRecheck(t *testing.T) {
	l := test.NewLogger()
	localrange := netip.MustParsePrefix("10.1.1.1/24")
	preferredRanges := []netip.Prefix{localrange}

	hostMap := newHostMap(l)
	hostMap.preferredRanges.Store(&preferredRanges)

	cs := &CertState{
		initiatingVersion: cert.Version1,
		privateKey:        []byte{},
		v1Cert:            &dummyCert{version: cert.Version1},
		v1Credential:      nil,
	}

	lh := newTestLighthouse()
	ifce := &Interface{
		hostMap:          hostMap,
		inside:           &overlaytest.NoopTun{},
		outside:          &udp.NoopConn{},
		firewall:         &Firewall{},
		lightHouse:       lh,
		pki:              &PKI{},
		handshakeManager: NewHandshakeManager(l, hostMap, lh, &udp.NoopConn{}, defaultHandshakeConfig),
		l:                l,
	}
	ifce.pki.cs.Store(cs)
	ifce.myVpnAddrs = []netip.Addr{netip.MustParseAddr("172.1.1.1")}

	conf := config.NewC(l)
	punchy := NewPunchyFromConfig(l, conf, nil)
	nc, err := newConnectionManagerFromConfig(l, conf, hostMap, punchy)
	require.NoError(t, err)
	nc.intf = ifce
	nc.pathRecheckInterval.Store(int64(time.Minute))

	newPeer := func(addr string, stampAge time.Duration) *HostInfo {
		vpnIp := netip.MustParseAddr(addr)
		hi := &HostInfo{
			vpnAddrs:        []netip.Addr{vpnIp},
			ConnectionState: &ConnectionState{myCert: &dummyCert{version: cert.Version1}},
		}
		hi.pathCheckedAt = time.Now().Add(-stampAge)
		return hi
	}

	pending := func() int {
		n := 0
		nc.intf.handshakeManager.ForEachVpnAddr(func(_ *HostInfo) { n++ })
		return n
	}

	// A tunnel younger than the interval is left alone.
	nc.tryRehandshake(newPeer("172.1.1.9", time.Second))
	assert.Equal(t, 0, pending(), "a fresh tunnel must not be re-handshaked")

	// A peer whose vpn addr is below ours drives this pair.
	nc.tryRehandshake(newPeer("172.1.1.0", time.Hour))
	assert.Equal(t, 0, pending(), "the lower addressed side drives, we must stay quiet")

	// An aged tunnel to a higher addressed peer is ours to recheck.
	nc.tryRehandshake(newPeer("172.1.1.9", time.Hour))
	assert.Equal(t, 1, pending(), "an aged tunnel must be re-handshaked")

	// Turning the feature off stops it.
	nc.pathRecheckInterval.Store(0)
	nc.tryRehandshake(newPeer("172.1.1.8", time.Hour))
	assert.Equal(t, 1, pending(), "with the interval unset nothing new should start")
}

// Test_ConnectionManager_RehandshakeIntervalMustBeADuration verifies that a bare
// number (like "30" instead of "30m") logs a clear warning instead of silently
// disabling the feature, and marks config reload failed without clobbering a
// previously valid duration.
func Test_ConnectionManager_RehandshakeIntervalMustBeADuration(t *testing.T) {
	var logged bytes.Buffer
	l := test.NewLoggerWithOutput(&logged)

	conf := config.NewC(l)
	require.NoError(t, conf.LoadString("timers:\n  rehandshake_interval: 30\n"))

	nc, err := newConnectionManagerFromConfig(l, conf, newHostMap(l), NewPunchyFromConfig(l, conf, nil))
	require.NoError(t, err)
	assert.Zero(t, nc.pathRecheckInterval.Load())
	assert.Contains(t, logged.String(), "timers.rehandshake_interval is not a valid duration")

	// Valid duration reloads cleanly.
	logged.Reset()
	res := conf.ReloadConfigString("timers:\n  rehandshake_interval: 30m\n")
	require.NoError(t, res.Err)
	assert.False(t, res.Failed)
	assert.Equal(t, int64(30*time.Minute), nc.pathRecheckInterval.Load())
	assert.NotContains(t, logged.String(), "not a valid duration")

	// Invalid duration on reload reports Failed and keeps the previous valid value.
	logged.Reset()
	res = conf.ReloadConfigString("timers:\n  rehandshake_interval: 45\n")
	require.NoError(t, res.Err)
	assert.True(t, res.Failed)
	assert.Equal(t, int64(30*time.Minute), nc.pathRecheckInterval.Load())
	assert.Contains(t, logged.String(), "timers.rehandshake_interval is not a valid duration")
}

func Test_ConnectionManager_RebindRecoverySweepAbortsStaleProbeAndProbesIdleExit(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	lh := newTestLighthouse()
	lh.relaysForMe.Store(&[]netip.Addr{})
	exitIP := netip.MustParseAddr("10.42.0.10")

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitIP},
		},
		Logger: l,
	})
	require.NoError(t, err)

	conf := config.NewC(l)
	require.NoError(t, conf.LoadString("timers:\n  path_probe_interval: 20s\n"))
	punchy := NewPunchyFromConfig(l, conf, nil)
	cm, err := newConnectionManagerFromConfig(l, conf, hm, punchy)
	require.NoError(t, err)

	ifce := &Interface{
		l:                 l,
		hostMap:           hm,
		lightHouse:        lh,
		outside:           &udp.NoopConn{},
		writers:           []udp.Conn{&udp.NoopConn{}},
		exitClient:        ec,
		connectionManager: cm,
	}
	cm.intf = ifce

	now := time.Unix(1700006000, 0)
	hi := &HostInfo{
		vpnAddrs:        []netip.Addr{exitIP},
		localIndexId:    77,
		remoteIndexId:   88,
		ConnectionState: &ConnectionState{myCert: &dummyCert{version: cert.Version1}},
		lastUsed:        now.Add(-60 * time.Second), // idle well beyond 2*checkInterval
	}
	hi.SetRemote(netip.MustParseAddrPort("198.51.100.10:4242"))
	cm.probeRound.Store(5)
	// Simulate an in-flight pre-rebind probe round started 1s ago.
	hi.probe = &pathProbeState{
		round:   5,
		started: now.Add(-time.Second),
		legs:    []probeLeg{{uplink: 0}},
	}
	hi.lastProbeAt = now.Add(-time.Second)
	hm.unlockedAddHostInfo(hi, ifce)

	nb, out := make([]byte, 12), make([]byte, mtu)
	cm.runRebindRecoverySweep(nb, out, now)

	require.NotNil(t, hi.probe, "idle configured exit peer must start a fresh probe round on rebind")
	assert.Greater(t, hi.probe.round, uint64(5), "stale pre-rebind probe round must be aborted and replaced")
}

func Test_ConnectionManager_RebindRecoverySweepJudgesAndPinsRelayWithinPathProbeWait(t *testing.T) {
	l := test.NewLogger()
	hm := newHostMap(l)
	lh := newTestLighthouse()
	relayIP := netip.MustParseAddr("10.42.0.2")
	exitIP := netip.MustParseAddr("10.42.0.10")
	lh.relaysForMe.Store(&[]netip.Addr{relayIP})

	ec, err := newExitClient(exitClientOptions{
		Config: ExitClientConfig{
			DefaultEnabled: true,
			Exits:          []netip.Addr{exitIP},
		},
		Logger: l,
	})
	require.NoError(t, err)

	conf := config.NewC(l)
	require.NoError(t, conf.LoadString("timers:\n  path_probe_interval: 20s\n"))
	punchy := NewPunchyFromConfig(l, conf, nil)
	cm, err := newConnectionManagerFromConfig(l, conf, hm, punchy)
	require.NoError(t, err)

	ifce := &Interface{
		l:                 l,
		hostMap:           hm,
		lightHouse:        lh,
		outside:           &udp.NoopConn{},
		writers:           []udp.Conn{&udp.NoopConn{}},
		exitClient:        ec,
		connectionManager: cm,
	}
	cm.intf = ifce

	// Add established relay tunnel so probeCandidates includes relayIP.
	relayHi := &HostInfo{
		vpnAddrs:        []netip.Addr{relayIP},
		localIndexId:    55,
		remoteIndexId:   66,
		ConnectionState: &ConnectionState{myCert: &dummyCert{version: cert.Version1}},
	}
	relayHi.SetRemote(netip.MustParseAddrPort("198.51.100.2:4242"))
	hm.unlockedAddHostInfo(relayHi, ifce)

	hi := &HostInfo{
		vpnAddrs:        []netip.Addr{exitIP},
		localIndexId:    77,
		remoteIndexId:   88,
		ConnectionState: &ConnectionState{myCert: &dummyCert{version: cert.Version1}},
	}
	hi.SetRemote(netip.MustParseAddrPort("198.51.100.10:4242"))
	hm.unlockedAddHostInfo(hi, ifce)
	_, err = AddRelay(l, relayHi, hm, exitIP, nil, TerminalType, Established)
	require.NoError(t, err)

	now := time.Unix(1700007000, 0)
	nb, out := make([]byte, 12), make([]byte, mtu)
	// Anchor earlyProbeTimer wheel clock before rebind sweep.
	cm.runEarlyProbes(nb, out, now)

	cm.runRebindRecoverySweep(nb, out, now)
	require.NotNil(t, hi.probe)
	round := hi.probe.round
	// Relay leg (index 1) replies promptly; direct leg (index 0) is dead.
	hi.notePathProbeReply(pathProbePayload(round, 1), now.Add(25*time.Millisecond))

	// Advance earlyProbeTimer past pathProbeWait (3s) without waiting 10-20s.
	for step := 500 * time.Millisecond; step <= emergencyProbeWakeup+500*time.Millisecond; step += 500 * time.Millisecond {
		cm.runEarlyProbes(nb, out, now.Add(step))
	}

	assert.Equal(t, relayIP, hi.PinnedRelay(), "post-rebind probe must pin healthy relay within ~3.25s")
	assert.False(t, hi.isPendingDeletion(), "idle tunnel must not be marked pendingDeletion during fast rebind judgment")
}
